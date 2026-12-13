package auth

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"sigilo/backend/internal/transport"
)

var (
	ErrDenied      = errors.New("authentication denied")
	ErrUnavailable = errors.New("authentication unavailable")
	ErrNoSession   = errors.New("session required")
	ErrProvider    = errors.New("provider unavailable")
	providerID     = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
)

const maxProviderBody = 128 << 10

type ProviderConfig struct {
	registered            bool
	caPEM                 string
	credential            []byte
	source                string
	Callback              string            `json:"-"`
	Managed               bool              `json:"-"`
	ExactCallbackVerified bool              `json:"openshift_exact_callback_verified,omitempty"`
	Label                 string            `json:"label,omitempty"`
	Disabled              bool              `json:"disabled,omitempty"`
	APIAudience           string            `json:"api_audience,omitempty"`
	APIClients            map[string]string `json:"api_clients,omitempty"`
	ID                    string            `json:"id"`
	Kind                  string            `json:"kind"`
	Issuer                string            `json:"issuer"`
	MetadataURL           string            `json:"metadata_url,omitempty"`
	IdentityURL           string            `json:"identity_url,omitempty"`
	ClientID              string            `json:"client_id"`
	ClientSecretFile      string            `json:"client_secret_file"`
	CAFile                string            `json:"ca_file"`
	AllowedOrigins        []string          `json:"allowed_origins"`
}

type metadata struct {
	Issuer        string   `json:"issuer"`
	Authorization string   `json:"authorization_endpoint"`
	Token         string   `json:"token_endpoint"`
	Keys          string   `json:"jwks_uri"`
	PKCE          []string `json:"code_challenge_methods_supported"`
}

type Provider struct {
	apiAudience                   string
	apiClients                    map[string]string
	kind, id, issuer, identityURL string
	revision                      string
	idVerifier, accessVerifier    *oidc.IDTokenVerifier
	oauth                         oauth2.Config
	client                        *http.Client
}

type Identity struct {
	Provider, Issuer, Subject string
	DisplayName               string
	ValidUntil                time.Time
}

func isOIDC(kind string) bool { return kind == "keycloak" || kind == "oidc" || kind == "ibm" }

func (s *Service) loadProvider(ctx context.Context, cfg ProviderConfig, origin string) (*Provider, error) {
	if !providerID.MatchString(cfg.ID) || cfg.ClientID == "" || len(cfg.ClientID) > 256 ||
		(!isOIDC(cfg.Kind) && cfg.Kind != "openshift") {
		return nil, ErrProvider
	}
	if (cfg.APIAudience == "") != (len(cfg.APIClients) == 0) ||
		(cfg.APIAudience != "" && (!isOIDC(cfg.Kind) || cfg.APIAudience == cfg.ClientID || len(cfg.APIAudience) > 256)) {
		return nil, ErrProvider
	}
	for client, kind := range cfg.APIClients {
		if client == "" || len(client) > 256 || (kind != "human" && kind != "service") {
			return nil, ErrProvider
		}
	}
	allowed := make(map[string]bool, len(cfg.AllowedOrigins))
	for _, origin := range cfg.AllowedOrigins {
		u, err := endpoint(origin)
		if err != nil || u.Path != "" {
			return nil, ErrProvider
		}
		allowed[u.Scheme+"://"+u.Host] = true
	}
	permitted := func(value string) bool {
		u, err := endpoint(value)
		return err == nil && allowed[u.Scheme+"://"+u.Host]
	}
	if !permitted(cfg.Issuer) {
		return nil, ErrProvider
	}
	discovery := cfg.Issuer + "/.well-known/openid-configuration"
	if cfg.Kind == "openshift" {
		discovery = cfg.MetadataURL
		if !permitted(cfg.IdentityURL) {
			return nil, ErrProvider
		}
	} else if cfg.MetadataURL != "" || cfg.IdentityURL != "" {
		return nil, ErrProvider
	}
	if !permitted(discovery) {
		return nil, ErrProvider
	}
	secret, err := s.providerCredential(cfg)
	if err != nil || secret == "" {
		return nil, ErrProvider
	}
	roots, err := providerTrust(cfg)
	if err != nil {
		return nil, ErrProvider
	}
	base := &http.Transport{
		TLSClientConfig:    &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		DisableCompression: true, ResponseHeaderTimeout: 3 * time.Second,
		MaxResponseHeaderBytes: 16 << 10,
	}
	if cfg.registered {
		base.DialContext = s.dialRegisteredProvider
	}
	client := &http.Client{
		Timeout:       4 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     providerTransport{base, permitted},
	}
	var info metadata
	if err := fetchJSON(ctx, client, discovery, "", &info); err != nil ||
		info.Issuer != cfg.Issuer || !slices.Contains(info.PKCE, "S256") ||
		!permitted(info.Authorization) || !permitted(info.Token) {
		client.CloseIdleConnections()
		return nil, ErrProvider
	}
	scopes := []string{"user:info"}
	if isOIDC(cfg.Kind) {
		if !permitted(info.Keys) {
			client.CloseIdleConnections()
			return nil, ErrProvider
		}
		scopes = []string{oidc.ScopeOpenID, "profile"}
	}
	callback := cfg.Callback
	if callback == "" {
		callback = origin + "/auth/callback/" + cfg.ID
	}
	provider := &Provider{
		apiAudience: cfg.APIAudience, apiClients: cfg.APIClients,
		kind: cfg.Kind, id: cfg.ID, issuer: cfg.Issuer, identityURL: cfg.IdentityURL, client: client,
		oauth: oauth2.Config{
			ClientID: cfg.ClientID, ClientSecret: secret,
			RedirectURL: callback, Scopes: scopes,
			Endpoint: oauth2.Endpoint{AuthURL: info.Authorization, TokenURL: info.Token, AuthStyle: oauth2.AuthStyleInHeader},
		},
	}
	if isOIDC(cfg.Kind) {
		cache := &jwksCache{client: client, url: info.Keys, now: time.Now}
		provider.idVerifier = oidc.NewVerifier(cfg.Issuer, cache,
			&oidc.Config{ClientID: cfg.ClientID, SupportedSigningAlgs: []string{oidc.RS256}})
		if cfg.APIAudience != "" {
			provider.accessVerifier = oidc.NewVerifier(cfg.Issuer, cache,
				&oidc.Config{ClientID: cfg.APIAudience, SupportedSigningAlgs: []string{oidc.RS256}})
		}
	}
	return provider, nil
}

func providerTrust(cfg ProviderConfig) (*x509.CertPool, error) {
	if !cfg.registered {
		return transport.Trust(cfg.CAFile)
	}
	if cfg.caPEM == "" {
		return nil, nil // Use the system roots.
	}
	return parseProviderCA(cfg.caPEM)
}

func endpoint(value string) (*url.URL, error) {
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(value, "#") {
		return nil, ErrProvider
	}
	return u, nil
}

type providerTransport struct {
	base      *http.Transport
	permitted func(string) bool
}

func (t providerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// Requests generated by the token and JWKS libraries may include query parameters.
	target := *req.URL
	target.RawQuery, target.ForceQuery = "", false
	if !t.permitted(target.String()) {
		return nil, ErrProvider
	}
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, ErrUnavailable
	}
	if resp.ContentLength > maxProviderBody {
		resp.Body.Close()
		return nil, ErrUnavailable
	}
	resp.Body = http.MaxBytesReader(nil, resp.Body, maxProviderBody)
	return resp, nil
}

func (t providerTransport) CloseIdleConnections() { t.base.CloseIdleConnections() }

func fetchJSON(ctx context.Context, client *http.Client, target, bearer string, destination any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return ErrProvider
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-cache")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := client.Do(req)
	if err != nil {
		return ErrUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ErrDenied
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil || json.Unmarshal(raw, destination) != nil {
		return ErrProvider
	}
	return nil
}

func (p *Provider) start(state, verifier, nonce string) string {
	options := []oauth2.AuthCodeOption{oauth2.S256ChallengeOption(verifier)}
	if p.kind == "keycloak" {
		options = append(options, oidc.Nonce(nonce))
	}
	return p.oauth.AuthCodeURL(state, options...)
}

func (p *Provider) exchange(ctx context.Context, code, verifier, nonce string) (Identity, error) {
	ctx = oidc.ClientContext(ctx, p.client)
	token, err := p.oauth.Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if err != nil || token.AccessToken == "" || !strings.EqualFold(token.TokenType, "Bearer") {
		return Identity{}, ErrDenied
	}
	now := time.Now()
	identity := Identity{Provider: p.id, Issuer: p.issuer, ValidUntil: now.Add(5 * time.Minute)}
	if !token.Expiry.IsZero() && token.Expiry.Before(identity.ValidUntil) {
		identity.ValidUntil = token.Expiry
	}
	if p.kind == "openshift" {
		var user struct {
			Kind     string `json:"kind"`
			Metadata struct {
				UID  string `json:"uid"`
				Name string `json:"name"`
			} `json:"metadata"`
		}
		if token.Expiry.IsZero() || fetchJSON(ctx, p.client, p.identityURL, token.AccessToken, &user) != nil ||
			user.Kind != "User" || user.Metadata.Name == "" || strings.HasPrefix(user.Metadata.Name, "system:") {
			return Identity{}, ErrDenied
		}
		identity.Subject = user.Metadata.UID
		identity.DisplayName = user.Metadata.Name
	} else {
		raw, ok := token.Extra("id_token").(string)
		if !ok || len(raw) > maxProviderBody {
			return Identity{}, ErrDenied
		}
		id, err := p.idVerifier.Verify(ctx, raw)
		var claims struct {
			AuthorizedParty   string `json:"azp"`
			PreferredUsername string `json:"preferred_username"`
			NotBefore         int64  `json:"nbf"`
		}
		if err != nil || subtle.ConstantTimeCompare([]byte(id.Nonce), []byte(nonce)) != 1 ||
			id.IssuedAt.IsZero() || id.IssuedAt.After(now.Add(30*time.Second)) || id.Claims(&claims) != nil || claims.NotBefore > now.Add(30*time.Second).Unix() ||
			((len(id.Audience) > 1 || claims.AuthorizedParty != "") && claims.AuthorizedParty != p.oauth.ClientID) {
			return Identity{}, ErrDenied
		}
		identity.Subject = id.Subject
		identity.DisplayName = claims.PreferredUsername
		if id.Expiry.Before(identity.ValidUntil) {
			identity.ValidUntil = id.Expiry
		}
	}
	if strings.TrimSpace(identity.Subject) != identity.Subject || identity.Subject == "" || len(identity.Subject) > 256 ||
		!time.Now().Before(identity.ValidUntil) {
		return Identity{}, ErrDenied
	}
	identity.DisplayName = strings.TrimSpace(identity.DisplayName)
	if len(identity.DisplayName) > 160 || strings.ContainsFunc(identity.DisplayName, func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
	}) {
		identity.DisplayName = ""
	}
	return identity, nil
}
