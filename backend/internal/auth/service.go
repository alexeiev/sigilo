package auth

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/subtle"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"sigilo/backend/internal/operational"
	"sigilo/backend/internal/secretproto"
)

const SessionCookie = "__Host-sigilo"
const transactionCookie = "__Host-sigilo-login"
const testCookie = "__Host-sigilo-provider-test"

type config struct {
	PayloadStoreAddress string           `json:"payload_store_address"`
	DirectoryDSNFile    string           `json:"directory_dsn_file"`
	SessionStore        StoreConfig      `json:"session_store"`
	Providers           []ProviderConfig `json:"providers"`
}

type Service struct {
	profileMu        sync.Mutex
	profileCache     map[string]cachedProfile
	bearerIssuers    map[string]*Provider
	profiles         map[string]ProviderConfig
	bootstrapKey     []byte
	setupOrigin      string
	providerCipher   cipher.AEAD
	providerNetworks []netip.Prefix
	origin           string
	byID             map[string]*Provider
	order            []string
	store            *store
	directory        *directory
}

func Load(ctx context.Context, file, origin string, lease *operational.Lease) (*Service, error) {
	raw, err := os.ReadFile(file)
	if err != nil || len(raw) > 64<<10 {
		return nil, ErrUnavailable
	}
	var cfg config
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&cfg) != nil || decoder.Decode(new(any)) != io.EOF || len(cfg.Providers) > 8 {
		return nil, ErrUnavailable
	}
	if !operational.DistinctPeers(cfg.PayloadStoreAddress, cfg.SessionStore.Address) {
		return nil, ErrUnavailable
	}
	s := &Service{origin: origin, byID: map[string]*Provider{}, bearerIssuers: map[string]*Provider{},
		profiles: map[string]ProviderConfig{}, profileCache: map[string]cachedProfile{}}
	apiIssuers := map[string]bool{}
	if path := os.Getenv("SIGILO_DEV_ADMIN_BOOTSTRAP_FILE"); path != "" {
		key, err := os.ReadFile(path)
		if err != nil || len(key) > 128 {
			return nil, ErrUnavailable
		}
		key = bytes.TrimSpace(key)
		if _, err := secretproto.TokenDigest(string(key)); err != nil {
			return nil, ErrUnavailable
		}
		s.bootstrapKey = key
	}
	if address := os.Getenv("SIGILO_LOCAL_SETUP_ADDR"); address != "" {
		host, port, err := net.SplitHostPort(address)
		if err != nil || host != "127.0.0.1" || !operational.ValidListen(address) {
			return nil, ErrUnavailable
		}
		if value, err := strconv.ParseUint(port, 10, 16); err != nil || value == 0 {
			return nil, ErrUnavailable
		}
		s.setupOrigin = "https://localhost:" + port
	}
	if s.localEnabled() {
		var err error
		s.providerNetworks, err = parseProviderNetworks(os.Getenv("SIGILO_DEV_ISSUER_EGRESS_CIDRS"))
		if err != nil {
			return nil, err
		}
		if path := os.Getenv("SIGILO_DEV_PROVIDER_KEY_FILE"); path != "" {
			s.providerCipher, err = loadProviderCredentialCipher(path)
			if err != nil {
				return nil, err
			}
		}
	} else if len(cfg.Providers) == 0 {
		return nil, ErrUnavailable
	}
	for _, cfg := range cfg.Providers {
		if _, exists := s.profiles[cfg.ID]; exists || !providerID.MatchString(cfg.ID) || cfg.ID == localProvider ||
			(!isOIDC(cfg.Kind) && cfg.Kind != "openshift") || !utf8.ValidString(cfg.Label) ||
			utf8.RuneCountInString(cfg.Label) > 80 || strings.ContainsFunc(cfg.Label, unicode.IsControl) {
			s.Close()
			return nil, ErrProvider
		}
		if cfg.APIAudience != "" {
			if apiIssuers[cfg.Issuer] {
				return nil, ErrProvider
			}
			apiIssuers[cfg.Issuer] = true
		}
		s.profiles[cfg.ID] = cfg
		s.order = append(s.order, cfg.ID)
		if s.localEnabled() {
			continue
		}
		p, err := s.loadProvider(ctx, cfg, origin)
		if err != nil {
			s.Close()
			return nil, err
		}
		s.byID[cfg.ID] = p
		if p.apiAudience != "" {
			if _, exists := s.bearerIssuers[p.issuer]; exists {
				s.Close()
				return nil, ErrProvider
			}
			s.bearerIssuers[p.issuer] = p
		}
	}
	s.store, err = openStore(cfg.SessionStore, lease)
	if err != nil {
		s.Close()
		return nil, err
	}
	s.directory, err = openDirectory(ctx, cfg.DirectoryDSNFile, lease)
	if err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func (s *Service) Close() {
	for _, p := range s.byID {
		p.client.CloseIdleConnections()
	}
	s.profileMu.Lock()
	for _, cached := range s.profileCache {
		cached.provider.client.CloseIdleConnections()
	}
	s.profileMu.Unlock()
	if s.store != nil {
		s.store.client.Close()
	}
	if s.directory != nil {
		s.directory.pool.Close()
	}
}

func (s *Service) Begin(w http.ResponseWriter, r *http.Request, id string, recipient bool) (string, error) {
	if r.Header.Get("Sec-Fetch-Site") == "cross-site" || r.URL.RawQuery != "" {
		return "", ErrDenied
	}
	p, err := s.activeProvider(r.Context(), id, false)
	if err != nil {
		return "", err
	}

	state, browser, verifier, nonce, err := s.store.start(r.Context(), id, p.revision, recipient)
	if err != nil {
		return "", err
	}
	if s.localEnabled() {
		cookie(w, testCookie, "", -1)
	}
	cookie(w, transactionCookie, browser, 300)
	return p.start(state, verifier, nonce) + "#", nil
}

func (s *Service) Complete(w http.ResponseWriter, r *http.Request, id, state, code, issuer string, declined bool) (bool, error) {
	p, err := s.activeProvider(r.Context(), id, true)
	if err != nil {
		return false, err
	}

	browser, ok := readCookie(r, transactionCookie)
	transaction, err := s.store.use(r.Context(), p.id, state, browser)
	if !ok || err != nil || transaction.Revision != p.revision {
		return false, ErrDenied
	}
	cookie(w, transactionCookie, "", -1)
	if declined || (issuer != "" && issuer != p.issuer) {
		_ = s.directory.audit(r.Context(), "", p.id, "auth.login_denied")
		return false, ErrDenied
	}
	identity, err := p.exchange(r.Context(), code, transaction.Verifier, transaction.Nonce)
	if err != nil {
		_ = s.directory.audit(r.Context(), "", p.id, "auth.login_denied")
		return false, err
	}
	if s.localEnabled() {
		if current, err := s.activeProvider(r.Context(), id, true); err != nil || current.revision != p.revision {
			return false, ErrDenied
		}
	}
	principal, err := s.directory.resolve(r.Context(), identity)
	if err != nil {
		_ = s.directory.audit(r.Context(), "", p.id, "auth.login_denied")
		return false, err
	}
	if err = s.directory.recordFederatedLogin(r.Context(), principal, identity); err != nil {
		return false, err
	}
	return transaction.Recipient, s.openSession(w, r, principal, identity.DisplayName, p.revision, identity.ValidUntil)
}

func (s *Service) openSession(w http.ResponseWriter, r *http.Request, principal, displayName, revision string, expires time.Time) error {
	old, _ := readCookie(r, SessionCookie)
	if err := s.store.revoke(r.Context(), old); err != nil {
		return err
	}
	token, record, err := s.store.create(r.Context(), principal, displayName, revision, expires)
	if err != nil {
		return err
	}
	cookie(w, SessionCookie, token, max(1, int(time.Until(record.ExpiresAt)/time.Second)))
	return nil
}

func (s *Service) Authenticate(r *http.Request, mutation, required bool) (Session, error) {
	if len(r.Header.Values("Authorization")) > 0 {
		return Session{}, ErrNoSession
	}
	if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		return Session{}, ErrDenied
	}
	origins := r.Header.Values("Origin")
	sameOrigin := len(origins) == 1 && origins[0] == s.origin
	if len(origins) > 0 && !sameOrigin {
		return Session{}, ErrDenied
	}
	token, present := readCookie(r, SessionCookie)
	if !present && !required {
		return Session{}, nil
	}
	session, err := s.store.get(r.Context(), token)
	if err != nil {
		return Session{}, err
	}
	if mutation {
		csrf := r.Header.Values("X-CSRF-Token")
		if !sameOrigin || len(csrf) != 1 || subtle.ConstantTimeCompare([]byte(csrf[0]), []byte(session.CSRF)) != 1 {
			return Session{}, ErrDenied
		}
	}
	if s.localEnabled() {
		ctx := r.Context()
		if err := s.directory.read(ctx, func(tx pgx.Tx) error { return s.sessionProviderAllowed(ctx, tx, session) }); err != nil {
			return Session{}, err
		}
	}
	return session, nil
}

func (s *Service) Logout(w http.ResponseWriter, r *http.Request) error {
	session, err := s.Authenticate(r, true, true)
	if err != nil {
		return err
	}
	token, _ := readCookie(r, SessionCookie)
	if err = s.store.revoke(r.Context(), token); err != nil {
		return err
	}
	cookie(w, SessionCookie, "", -1)
	if principal, err := s.directory.principal(r.Context(), session.PrincipalID); err == nil {
		return s.directory.audit(r.Context(), session.PrincipalID, principal.Provider, "auth.logout")
	}
	return nil
}

func (s *Service) Principal(ctx context.Context, session Session) (Principal, error) {
	principal, err := s.directory.principal(apiContext(ctx, session), session.PrincipalID)
	if principal.Provider != localProvider {
		principal.DisplayName = session.DisplayName
	}
	return principal, err
}

func (s *Service) Policy(ctx context.Context, session Session) (EffectivePolicy, error) {
	return s.directory.policy(apiContext(ctx, session), session.PrincipalID)
}

func (s *Service) Metadata(ctx context.Context, session Session, id string) (Metadata, error) {
	return s.directory.metadata(apiContext(ctx, session), session.PrincipalID, id)
}

func readCookie(r *http.Request, name string) (string, bool) {
	var count int
	for _, header := range r.Header.Values("Cookie") {
		for _, raw := range strings.Split(header, ";") {
			key, _, _ := strings.Cut(strings.TrimSpace(raw), "=")
			if strings.TrimSpace(key) == name {
				count++
			}
		}
	}
	if count != 1 {
		return "", count > 0
	}
	cookies := r.CookiesNamed(name)
	if len(cookies) != 1 || !validToken(cookies[0].Value) {
		return "", true
	}
	return cookies[0].Value, true
}

func cookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: "/", MaxAge: maxAge,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

func (s *Service) Ready(ctx context.Context) error {
	if err := s.directory.read(ctx, func(pgx.Tx) error { return nil }); err != nil {
		return err
	}
	return s.store.client.Do(ctx, s.store.client.B().Ping().Build()).Error()
}
