package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"sigilo/backend/internal/secretproto"
)

const secrets = "/api/v1/secrets"

var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, input, output *os.File) error {
	if len(args) == 1 {
		switch args[0] {
		case "-v", "--version", "version":
			_, err := fmt.Fprintln(output, "sigiloctl "+version)
			return err
		case "--help", "-h", "help":
			_, err := fmt.Fprint(output, generalHelp)
			return err
		}
	}
	if len(args) == 0 {
		_, err := fmt.Fprint(output, generalHelp)
		return err
	}
	if args[0] == "help" && len(args) == 2 {
		args = []string{args[1], "--help"}
	}
	command := args[0]
	switch command {
	case "create", "list", "get", "summary", "revoke", "consume":
	default:
		return errors.New("invalid arguments. Run sigiloctl --help for usage")
	}

	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	origin := flags.String("url", os.Getenv("SIGILO_ORIGIN"), "`URL` of the Sigilo server (HTTPS, no path or trailing slash; defaults to SIGILO_ORIGIN)")
	flags.Var(flags.Lookup("url").Value, "origin", "Sigilo `URL`, alias for --url")
	caFile := flags.String("ca-file", os.Getenv("SIGILO_CA_FILE"), "`FILE` containing the trusted CA in PEM format (or SIGILO_CA_FILE)")
	bearerFile := flags.String("bearer-file", "", "private `FILE` containing the bearer credential (or SIGILO_BEARER_FILE)")
	token := flags.String("token", "", "bearer credential `TOKEN` (or SIGILO_TOKEN)")
	var pipeOutput, public, showLink, jsonOutput bool
	var secret, cursor, expire, status string
	var limit int
	switch command {
	case "create":
		flags.BoolVar(&public, "public", false, "create a public link")
		flags.BoolVar(&showLink, "show-link", false, "allow the result on an interactive terminal")
		flags.BoolVar(&jsonOutput, "json", false, "include link, ID and expiration")
		flags.StringVar(&expire, "expire", "", "`DURATION` for which the link is valid (e.g. 30m or 2h, otherwise the server default)")
		flags.StringVar(&secret, "secret", "", "secret `TEXT` (defaults to stdin or a hidden prompt)")
		fallthrough
	case "consume":
		flags.BoolVar(&pipeOutput, "pipe-output", false, "allow the result on a protected output pipe")
	case "list":
		flags.IntVar(&limit, "limit", 25, "`COUNT` of links per page (1–100, default 25)")
		flags.StringVar(&cursor, "cursor", "", "`CURSOR` from the previous page using the same options")
		flags.StringVar(&status, "status", "", "filter by `STATE`: active, consumed, expired, revoked or unviewed")
	}
	short := addShortOptions(flags)
	flags.Usage = func() { printCommandHelp(flags, short) }
	parseArgs := args[1:]
	var id string
	if command == "get" || command == "revoke" {
		if len(parseArgs) > 0 && !strings.HasPrefix(parseArgs[0], "-") {
			id, parseArgs = parseArgs[0], parseArgs[1:]
		}
	}
	if err := flags.Parse(parseArgs); errors.Is(err, flag.ErrHelp) {
		flags.SetOutput(output)
		flags.Usage()
		return nil
	} else if err != nil {
		return fmt.Errorf("invalid arguments. Run sigiloctl %s --help for usage", command)
	}
	if (command == "get" || command == "revoke") && id == "" && flags.NArg() == 1 {
		id = flags.Arg(0)
	} else if flags.NArg() != 0 {
		return errors.New("invalid arguments. Run sigiloctl --help for usage")
	}
	if (command == "get" || command == "revoke") && !secretproto.ValidID(id) {
		return errors.New("pass a valid link ID")
	}
	if command == "list" && (limit < 1 || limit > 100) {
		return errors.New("limit must be between 1 and 100")
	}
	switch status {
	case "", "active", "consumed", "expired", "revoked", "unviewed":
	default:
		return errors.New("use -S or --status with active, consumed, expired, revoked or unviewed")
	}
	if !validOrigin(*origin) {
		return errors.New("set -u, --url, --origin or SIGILO_ORIGIN to the Sigilo HTTPS URL without a path or trailing slash")
	}

	var suppliedSecret, suppliedExpire bool
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "secret", "s":
			suppliedSecret = true
		case "expire", "e":
			suppliedExpire = true
		}
	})
	var ttl *int
	if suppliedExpire {
		seconds, err := parseExpiration(expire)
		if err != nil {
			return err
		}
		ttl = &seconds
	}
	switch command {
	case "create":
		if !(pipeOutput && isPipe(output) || showLink && term.IsTerminal(int(output.Fd()))) {
			return errors.New("use --show-link on a terminal or --pipe-output with a protected output pipe")
		}
		if !suppliedSecret && !isPipe(input) && !term.IsTerminal(int(input.Fd())) {
			return errors.New("provide --secret, a protected stdin pipe or an interactive terminal")
		}
	case "consume":
		if !pipeOutput || !isPipe(input) || !isPipe(output) {
			return errors.New("connect protected stdin and stdout pipes and explicitly enable --pipe-output")
		}
	}
	if *token != "" && *bearerFile != "" {
		return errors.New("choose --token or --bearer-file")
	}
	if *token == "" && *bearerFile == "" {
		*token = os.Getenv("SIGILO_TOKEN")
		if *token == "" {
			*bearerFile = os.Getenv("SIGILO_BEARER_FILE")
		}
	}
	api, err := newAPI(*origin, *caFile, *bearerFile, *token)
	if err != nil {
		return err
	}
	defer api.client.CloseIdleConnections()
	if command != "consume" && api.bearer == "" {
		return errors.New("provide a bearer credential with --token, SIGILO_TOKEN or --bearer-file")
	}

	switch command {
	case "create":
		var reader io.Reader = input
		if suppliedSecret {
			reader = strings.NewReader(secret)
		} else if term.IsTerminal(int(input.Fd())) {
			fmt.Fprint(os.Stderr, "Secret: ")
			text, err := term.ReadPassword(int(input.Fd()))
			fmt.Fprintln(os.Stderr)
			defer clear(text)
			if err != nil || ctx.Err() != nil {
				return errors.New("could not read secret")
			}
			reader = bytes.NewReader(text)
		}
		return api.create(ctx, reader, output, public, jsonOutput, ttl)
	case "consume":
		return api.consume(ctx, input, output)
	case "list":
		query := url.Values{"limit": {strconv.Itoa(limit)}}
		if status != "" {
			query.Set("status", status)
		}
		if cursor != "" {
			query.Set("cursor", cursor)
		}
		return api.readMetadata(ctx, secrets+"?"+query.Encode(), output, true)
	case "get":
		return api.readMetadata(ctx, secrets+"/"+id, output, false)
	case "summary":
		return api.readMetadata(ctx, secrets+"/summary", output, false)
	case "revoke":
		_, err := api.request(ctx, http.MethodDelete, secrets+"/"+id, nil, http.StatusNoContent)
		return err
	}
	return errors.New("invalid arguments. Run sigiloctl --help for usage")
}

func isPipe(file *os.File) bool {
	stat, err := file.Stat()
	return err == nil && stat.Mode()&os.ModeNamedPipe != 0
}

func validOrigin(raw string) bool {
	target, err := url.Parse(raw)
	return err == nil && target.Scheme == "https" && target.Hostname() != "" &&
		!strings.ContainsAny(raw, "?#") && raw == "https://"+target.Host && target.User == nil
}

type api struct {
	client *http.Client
	origin string
	bearer string
}

func newAPI(origin, caFile, bearerFile, bearer string) (*api, error) {
	var roots *x509.CertPool
	if caFile != "" {
		var err error
		roots, err = x509.SystemCertPool()
		if err != nil {
			return nil, errors.New("system CA bundle unavailable")
		}
		pem, err := os.ReadFile(caFile)
		if err != nil || !roots.AppendCertsFromPEM(pem) {
			return nil, errors.New("invalid CA bundle")
		}
	}
	if bearerFile != "" {
		var err error
		bearer, err = readBearer(bearerFile)
		if err != nil {
			return nil, err
		}
	}
	if bearer != "" && !validBearer([]byte(bearer)) {
		return nil, errors.New("invalid bearer credential")
	}
	return &api{origin: origin, bearer: bearer, client: &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13},
			DisableKeepAlives: true,
		},
	}}, nil
}

func readBearer(path string) (string, error) {
	const max = 8192
	rejected := errors.New("invalid bearer credential file")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() > max+1 {
		return "", rejected
	}
	file, err := os.Open(path)
	if err != nil {
		return "", rejected
	}
	defer file.Close()
	info, err = file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return "", rejected
	}
	data, err := io.ReadAll(io.LimitReader(file, max+2))
	defer clear(data)
	bearer := bytes.TrimSuffix(data, []byte("\n"))
	if err != nil || !validBearer(bearer) {
		return "", rejected
	}
	return string(bearer), nil
}

func validBearer(bearer []byte) bool {
	if len(bearer) == 0 || len(bearer) > 8192 {
		return false
	}
	for _, char := range bearer {
		if char < 0x21 || char > 0x7e {
			return false
		}
	}
	return true
}

func (a *api) request(ctx context.Context, method, path string, body any, status int) ([]byte, error) {
	var payload io.Reader
	if body != nil {
		request, err := json.Marshal(body)
		if err != nil {
			return nil, errors.New("could not encode request")
		}
		payload = bytes.NewReader(request)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.origin+path, payload)
	if err != nil {
		return nil, errors.New("invalid request destination")
	}
	req.GetBody = nil
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if a.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+a.bearer)
	}
	response, err := a.client.Do(req)
	if err != nil {
		var unknownCA x509.UnknownAuthorityError
		if errors.As(err, &unknownCA) {
			return nil, errors.New("TLS certificate authority is not trusted. Set --ca-file or SIGILO_CA_FILE to the trusted CA certificate")
		}
		var verification *tls.CertificateVerificationError
		if errors.As(err, &verification) {
			return nil, errors.New("TLS certificate verification failed. Check the HTTPS origin and the server certificate")
		}
		if method == http.MethodGet {
			return nil, errors.New("request failed. Check connectivity to the Sigilo HTTPS origin")
		}
		return nil, errors.New("request failed and its outcome may be unknown")
	}
	defer response.Body.Close()
	if response.StatusCode != status {
		return nil, requestRefused(response, method, path)
	}
	if status == http.StatusNoContent {
		return nil, nil
	}
	limit := secretproto.CreateLimit
	if method == http.MethodGet {
		limit = 1 << 20
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, int64(limit)+1))
	if err != nil || len(raw) > limit {
		return nil, errors.New("could not read a valid response from Sigilo. Check the URL and CLI version")
	}
	return raw, nil
}

func parseExpiration(value string) (int, error) {
	duration, err := time.ParseDuration(value)
	if err != nil || duration < 5*time.Minute || duration > 24*time.Hour || duration%time.Second != 0 {
		return 0, errors.New("use -e or --expire with a duration from 5m to 24h in whole seconds (e.g. 30m or 2h)")
	}
	return int(duration / time.Second), nil
}

func (a *api) create(ctx context.Context, input io.Reader, output io.Writer, public, jsonOutput bool, ttl *int) error {
	text, err := io.ReadAll(io.LimitReader(input, secretproto.MaxPlaintext+1))
	defer clear(text)
	if err != nil {
		return errors.New("could not read input")
	}
	envelope, key, err := secretproto.Seal(text)
	clear(text)
	defer clear(key[:])
	if err != nil {
		return errors.New("input must be valid UTF-8 between 1 and 16384 bytes")
	}
	policy := "authenticated"
	if public {
		policy = "public"
	}
	raw, err := a.request(ctx, http.MethodPost, secrets, secretproto.Creation{Envelope: envelope, AccessPolicy: policy, TTLSeconds: ttl}, http.StatusCreated)
	if err != nil {
		return err
	}
	var created struct {
		ID        string `json:"id"`
		ExpiresAt string `json:"expires_at"`
		URL       string `json:"url"`
		Token     string `json:"consumption_token"`
	}
	if secretproto.DecodeObject(raw, &created, "id", "url", "consumption_token", "expires_at", "ttl_seconds", "status", "maximum_views") != nil ||
		created.URL != a.origin+"/s" {
		return errors.New("invalid creation response")
	}
	if _, err := secretproto.TokenDigest(created.Token); err != nil {
		return errors.New("invalid consumption token")
	}
	link := created.URL + "#" + created.Token + "." + base64.RawURLEncoding.EncodeToString(key[:])
	if jsonOutput {
		if !secretproto.ValidID(created.ID) {
			return errors.New("invalid creation response")
		}
		if _, err := time.Parse(time.RFC3339Nano, created.ExpiresAt); err != nil {
			return errors.New("invalid creation response")
		}
		return json.NewEncoder(output).Encode(struct {
			ID        string `json:"id"`
			Link      string `json:"link"`
			ExpiresAt string `json:"expires_at"`
		}{created.ID, link, created.ExpiresAt})
	}
	if _, err := fmt.Fprintln(output, link); err != nil {
		return errors.New("could not write link to output pipe")
	}
	return nil
}

func (a *api) consume(ctx context.Context, input io.Reader, output io.Writer) error {
	prefix := a.origin + "/s#"
	data, err := io.ReadAll(io.LimitReader(input, int64(len(prefix)+87+2)))
	defer clear(data)
	if err != nil {
		return errors.New("could not read link")
	}
	fragment, ok := bytes.CutPrefix(bytes.TrimSuffix(data, []byte("\n")), []byte(prefix))
	token, encodedKey, divided := bytes.Cut(fragment, []byte("."))
	if !ok || !divided || len(token) != 43 || len(encodedKey) != 43 {
		return errors.New("invalid link")
	}
	var key [32]byte
	defer clear(key[:])
	if n, err := base64.RawURLEncoding.Strict().Decode(key[:], encodedKey); err != nil || n != len(key) {
		return errors.New("invalid link")
	}
	if _, err := secretproto.TokenDigest(string(token)); err != nil {
		return errors.New("invalid link")
	}
	raw, err := a.request(ctx, http.MethodPost, secrets+"/consume", secretproto.Consumption{Token: string(token)}, http.StatusOK)
	if err != nil {
		return err
	}
	envelope, err := secretproto.DecodeEnvelope(raw)
	if err != nil {
		return errors.New("invalid response envelope")
	}
	plaintext, err := secretproto.Open(envelope, key)
	if err != nil {
		return errors.New("decryption failed after consumption")
	}
	defer clear(plaintext)
	if _, err := output.Write(plaintext); err != nil {
		return errors.New("could not write secret to output pipe")
	}
	return nil
}
