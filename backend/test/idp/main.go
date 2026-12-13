// A discarded HTTPS provider for contract tests, outside the application binaries.
package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"html/template"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"golang.org/x/oauth2"

	"sigilo/backend/internal/secretproto"
	"sigilo/backend/internal/transport"
)

type authorization struct {
	Subject, Kind, Provider, Redirect, Challenge, Nonce string
}

type issuer struct {
	origin, callback, secret string
	publicKey                jose.JSONWebKey
	signer                   jose.Signer
	mu                       sync.Mutex
	codes                    map[string]authorization
	access                   map[string]string
}

func (i *issuer) metadata(w http.ResponseWriter, kind string) {
	config := map[string]any{
		"issuer":                           i.origin + "/" + kind,
		"authorization_endpoint":           i.origin + "/" + kind + "/authorize",
		"token_endpoint":                   i.origin + "/" + kind + "/token",
		"code_challenge_methods_supported": []string{"S256"},
	}
	if kind == "oidc" {
		config["jwks_uri"] = i.origin + "/oidc/keys"
	}
	respond(w, config)
}

var choose = template.Must(template.New("choose").Parse(`<!doctype html>
<html lang="en"><title>Local test identity provider</title>
<h1>Local test identity provider</h1>
<form method="get">
{{range .}}<input type="hidden" name="{{.Name}}" value="{{.Value}}">{{end}}
<button name="test_subject" value="sender">Test sender</button>
<button name="test_subject" value="receiver">Test recipient</button>
<button name="test_subject" value="admin">Test administrator</button>
<button name="test_subject" value="auditor">Test auditor</button>
</form>
</html>`))

func (i *issuer) authorize(w http.ResponseWriter, r *http.Request, kind string) {
	q := r.URL.Query()
	provider := "kc"
	if kind == "oauth" {
		provider = "ocp"
	}
	redirect := i.callback + "/auth/callback/" + provider
	if q.Get("client_id") != "sigilo-fixture" || q.Get("redirect_uri") != redirect ||
		q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" ||
		q.Get("state") == "" || q.Get("code_challenge") == "" ||
		(kind == "oidc" && (q.Get("scope") != "openid profile" || q.Get("nonce") == "")) ||
		(kind == "oauth" && q.Get("scope") != "user:info") {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	subject := q.Get("test_subject")
	if subject == "" {
		type field struct{ Name, Value string }
		fields := make([]field, 0, len(q))
		for key, values := range q {
			for _, value := range values {
				fields = append(fields, field{key, value})
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_ = choose.Execute(w, fields)
		return
	}
	code, _ := secretproto.NewToken()
	i.mu.Lock()
	i.codes[code] = authorization{
		Subject: subject, Kind: kind, Provider: provider, Redirect: redirect,
		Challenge: q.Get("code_challenge"), Nonce: q.Get("nonce"),
	}
	i.mu.Unlock()
	parameters := url.Values{"state": {q.Get("state")}, "code": {code}, "iss": {i.origin + "/" + kind}}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Location", redirect+"?"+parameters.Encode()+"#")
	w.WriteHeader(http.StatusSeeOther)
}

func (i *issuer) token(w http.ResponseWriter, r *http.Request, kind string) {
	user, password, ok := r.BasicAuth()
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	if !ok || user != "sigilo-fixture" || subtle.ConstantTimeCompare([]byte(password), []byte(i.secret)) != 1 ||
		r.ParseForm() != nil || r.PostForm.Get("grant_type") != "authorization_code" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	code := r.PostForm.Get("code")
	i.mu.Lock()
	item, found := i.codes[code]
	delete(i.codes, code)
	i.mu.Unlock()
	if !found || item.Kind != kind || item.Redirect != r.PostForm.Get("redirect_uri") ||
		item.Challenge != oauth2.S256ChallengeFromVerifier(r.PostForm.Get("code_verifier")) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	access, _ := secretproto.NewToken()
	subject := item.Subject
	if subject == "bad-nonce" || subject == "bad-audience" || subject == "bad-nbf" || subject == "bad-issuer" || subject == "short" {
		subject = "sender"
	}
	result := map[string]any{"access_token": access, "token_type": "Bearer", "expires_in": 300}
	if item.Subject == "short" {
		result["expires_in"] = 2
	}
	if kind == "oauth" {
		i.mu.Lock()
		i.access[access] = subject
		i.mu.Unlock()
	} else {
		now := time.Now()
		claims := map[string]any{
			"iss": i.origin + "/" + kind, "sub": subject, "aud": "sigilo-fixture",
			"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "nonce": item.Nonce,
		}
		if item.Subject == "bad-nonce" {
			claims["nonce"] = "wrong-nonce"
		}
		if item.Subject == "bad-audience" {
			claims["aud"] = "other-client"
		}
		if item.Subject == "bad-nbf" {
			claims["nbf"] = now.Add(2 * time.Minute).Unix()
		}
		if item.Subject == "bad-issuer" {
			claims["iss"] = i.origin + "/wrong"
		}
		raw, err := json.Marshal(claims)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		signed, err := i.signer.Sign(raw)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		serialized, err := signed.CompactSerialize()
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		result["id_token"] = serialized
	}
	respond(w, result)
}

func (i *issuer) identity(w http.ResponseWriter, r *http.Request) {
	access, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	i.mu.Lock()
	subject := i.access[access]
	delete(i.access, access)
	i.mu.Unlock()
	if !ok || subject == "" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	respond(w, map[string]any{"kind": "User", "metadata": map[string]string{"uid": subject, "name": "local-" + subject}})
}

// Issues only signed synthetic API fixtures to the test harness on loopback.
func (i *issuer) apiFixture(w http.ResponseWriter, r *http.Request) {
	name, shared, valid := r.BasicAuth()
	if !valid || name != "sigilo-fixture" || subtle.ConstantTimeCompare([]byte(shared), []byte(i.secret)) != 1 {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	q := r.URL.Query()
	now := time.Now()
	claims := map[string]any{
		"iss": i.origin + "/oidc", "sub": q.Get("subject"), "typ": "Bearer", "aud": "sigilo-api-fixture",
		"azp": "sigilo-cli-fixture", "scope": q.Get("scope"), "iat": now.Unix(), "exp": now.Add(4 * time.Minute).Unix(),
	}
	if q.Get("subject") == "agent" {
		claims["azp"] = "sigilo-agent-fixture"
	}
	switch q.Get("mode") {
	case "id-token":
		claims["typ"] = "ID"
	case "wrong-audience":
		claims["aud"] = "other-api"
	case "wrong-issuer":
		claims["iss"] = i.origin + "/oauth"
	case "wrong-client":
		claims["azp"] = "other-client"
	case "long-lived":
		claims["exp"] = now.Add(30 * time.Minute).Unix()
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	signed, err := i.signer.Sign(payload)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	access, err := signed.CompactSerialize()
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	respond(w, map[string]string{"access_token": access})
}

func respond(w http.ResponseWriter, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(data)
}

func main() {
	address := os.Getenv("SIGILO_TEST_IDP_ADDR")
	host, port, err := net.SplitHostPort(address)
	if err != nil || host != "127.0.0.1" {
		log.Fatal("test_idp_requires_loopback")
	}
	raw, err := os.ReadFile(os.Getenv("SIGILO_TEST_OAUTH_SECRET_FILE"))
	if err != nil {
		log.Fatal("test_idp_missing_fixture")
	}
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatal("test_idp_key")
	}
	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.RS256,
		Key:       jose.JSONWebKey{Key: private, KeyID: "test-key", Algorithm: "RS256"},
	}, nil)
	if err != nil {
		log.Fatal("test_idp_signer")
	}
	p := &issuer{
		origin: "https://localhost:" + port, callback: os.Getenv("SIGILO_TEST_PUBLIC_ORIGIN"), secret: strings.TrimSpace(string(raw)),
		codes: map[string]authorization{}, access: map[string]string{}, signer: signer,
		publicKey: jose.JSONWebKey{Key: &private.PublicKey, KeyID: "test-key", Algorithm: "RS256", Use: "sig"},
	}
	router := http.NewServeMux()
	router.HandleFunc("GET /oidc/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) { p.metadata(w, "oidc") })
	router.HandleFunc("GET /oauth/.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) { p.metadata(w, "oauth") })
	router.HandleFunc("GET /oidc/keys", func(w http.ResponseWriter, _ *http.Request) {
		respond(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{p.publicKey}})
	})
	router.HandleFunc("GET /oauth/identity", p.identity)
	router.HandleFunc("GET /fixture/access", p.apiFixture)
	for _, kind := range []string{"oidc", "oauth"} {
		router.HandleFunc("GET /"+kind+"/authorize", func(w http.ResponseWriter, r *http.Request) { p.authorize(w, r, kind) })
		router.HandleFunc("POST /"+kind+"/token", func(w http.ResponseWriter, r *http.Request) { p.token(w, r, kind) })
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := transport.Serve(ctx, address, os.Getenv("SIGILO_TLS_CERT"), os.Getenv("SIGILO_TLS_KEY"),
		&tls.Config{MinVersion: tls.VersionTLS12}, router); err != nil {
		log.Fatal("test_idp_https_failed")
	}
}
