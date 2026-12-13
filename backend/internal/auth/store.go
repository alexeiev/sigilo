package auth

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"strings"
	"time"

	valkey "github.com/valkey-io/valkey-go"

	"sigilo/backend/internal/apiauth"
	"sigilo/backend/internal/operational"
	"sigilo/backend/internal/secretproto"
	"sigilo/backend/internal/transport"
)

type login struct {
	Provider, Verifier, Nonce string
	ExpiresAt                 time.Time
	Recipient                 bool   `json:",omitempty"`
	Revision                  string `json:",omitempty"`
}

type Session struct {
	API              apiauth.Credential `json:"-"`
	PrincipalID      string
	DisplayName      string `json:",omitempty"`
	ProviderRevision string `json:",omitempty"`
	CSRF             string
	ExpiresAt        time.Time
}

type StoreConfig struct {
	Address      string `json:"address"`
	User         string `json:"user"`
	PasswordFile string `json:"password_file"`
	CAFile       string `json:"ca_file"`
	CertFile     string `json:"cert_file"`
	KeyFile      string `json:"key_file"`
}

type store struct {
	client valkey.Client
	lease  *operational.Lease
}

func openStore(cfg StoreConfig, lease *operational.Lease) (*store, error) {
	host, _, err := net.SplitHostPort(cfg.Address)
	if cfg.User == "" || err != nil || !operational.ValidPeer(host) {
		return nil, ErrUnavailable
	}
	password, err := os.ReadFile(cfg.PasswordFile)
	if err != nil || len(password) > 8192 || strings.TrimSpace(string(password)) == "" {
		return nil, ErrUnavailable
	}
	roots, err := transport.Trust(cfg.CAFile)
	if err != nil {
		return nil, ErrUnavailable
	}
	cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, ErrUnavailable
	}
	client, err := valkey.NewClient(valkey.ClientOption{
		InitAddress: []string{cfg.Address}, Username: cfg.User, Password: strings.TrimSpace(string(password)),
		TLSConfig:         &tls.Config{ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}},
		ForceSingleClient: true, DisableRetry: true, DisableCache: true, DisableAutoPipelining: true,
		ConnWriteTimeout: 2 * time.Second,
	})
	if err != nil {
		return nil, ErrUnavailable
	}
	return &store{client, lease}, nil
}

func (s *store) key(kind, parts string) string {
	digest := sha256.Sum256([]byte(parts))
	return "auth:" + s.lease.Generation() + ":" + kind + ":" + hex.EncodeToString(digest[:])
}

func (s *store) save(ctx context.Context, key string, value any, deadline time.Time) error {
	now, err := s.lease.Check()
	if err != nil || !now.Add(operational.ClockError).Before(deadline) {
		return ErrUnavailable
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return ErrUnavailable
	}
	result := s.client.Do(ctx, s.client.B().Set().Key(key).Value(string(raw)).Nx().Pxat(deadline).Build())
	if result.Error() != nil {
		return ErrUnavailable
	}
	return nil
}

func (s *store) start(ctx context.Context, provider, revision string, recipient bool) (state, browser, verifier, nonce string, err error) {
	now, err := s.lease.Check()
	if err != nil {
		return "", "", "", "", ErrUnavailable
	}
	state, _ = secretproto.NewToken()
	browser, _ = secretproto.NewToken()
	nonce, _ = secretproto.NewToken()
	verifier, _ = secretproto.NewToken()
	expires := now.Add(5 * time.Minute)
	record := login{Provider: provider, Verifier: verifier, Nonce: nonce, ExpiresAt: expires, Revision: revision, Recipient: recipient}
	err = s.save(ctx, s.key("login", state+browser), record, expires)
	return
}

func (s *store) use(ctx context.Context, provider, state, browser string) (login, error) {
	if !validToken(state) || !validToken(browser) {
		return login{}, ErrDenied
	}
	now, err := s.lease.Check()
	if err != nil {
		return login{}, ErrUnavailable
	}
	raw, err := s.client.Do(ctx, s.client.B().Getdel().Key(s.key("login", state+browser)).Build()).AsBytes()
	if valkey.IsValkeyNil(err) {
		return login{}, ErrDenied
	}
	if err != nil || len(raw) > 1024 {
		return login{}, ErrUnavailable
	}
	var record login
	if json.Unmarshal(raw, &record) != nil || record.Provider != provider ||
		!validToken(record.Verifier) || !validToken(record.Nonce) ||
		!now.Add(operational.ClockError).Before(record.ExpiresAt) {
		return login{}, ErrDenied
	}
	return record, nil
}

func (s *store) create(ctx context.Context, id, displayName, revision string, validUntil time.Time) (string, Session, error) {
	now, err := s.lease.Check()
	if err != nil {
		return "", Session{}, ErrUnavailable
	}
	limit := now.Add(5 * time.Minute)
	if validUntil.Before(limit) {
		limit = validUntil
	}
	token, _ := secretproto.NewToken()
	csrf, _ := secretproto.NewToken()
	record := Session{PrincipalID: id, DisplayName: displayName, ProviderRevision: revision, CSRF: csrf, ExpiresAt: limit}
	if err = s.save(ctx, s.key("session", token), record, limit); err != nil {
		return "", Session{}, err
	}
	return token, record, nil
}

func (s *store) get(ctx context.Context, token string) (Session, error) {
	if !validToken(token) {
		return Session{}, ErrNoSession
	}
	if _, err := s.lease.Check(); err != nil {
		return Session{}, ErrUnavailable
	}
	raw, err := s.client.Do(ctx, s.client.B().Get().Key(s.key("session", token)).Build()).AsBytes()
	if valkey.IsValkeyNil(err) {
		return Session{}, ErrNoSession
	}
	now, leaseErr := s.lease.Check()
	if err != nil || leaseErr != nil || len(raw) > 1024 {
		return Session{}, ErrUnavailable
	}
	var record Session
	if json.Unmarshal(raw, &record) != nil || !secretproto.ValidID(record.PrincipalID) ||
		!validToken(record.CSRF) || !now.Add(operational.ClockError).Before(record.ExpiresAt) {
		return Session{}, ErrNoSession
	}
	return record, nil
}

func (s *store) revoke(ctx context.Context, token string) error {
	if !validToken(token) {
		return nil
	}
	if _, err := s.lease.Check(); err != nil {
		return ErrUnavailable
	}
	if s.client.Do(ctx, s.client.B().Del().Key(s.key("session", token)).Build()).Error() != nil {
		return ErrUnavailable
	}
	return nil
}

func validToken(value string) bool {
	_, err := secretproto.TokenDigest(value)
	return err == nil
}
