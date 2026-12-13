package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/argon2"

	"sigilo/backend/internal/secretproto"
)

const localProvider = "local"

// Only one memory-hard derivation runs per Gateway. Quotas are shared across replicas.
var passwordSlot = make(chan struct{}, 1)

func derivePassword(password string, salt []byte) ([]byte, error) {
	select {
	case passwordSlot <- struct{}{}:
		defer func() { <-passwordSlot }()
		return argon2.IDKey([]byte(password), salt, 2, 19*1024, 1, 32), nil
	default:
		return nil, QuotaExceeded{RetryAfter: 1}
	}
}

func (s *Service) localPending(ctx context.Context) (bool, error) {
	if s.bootstrapKey == nil {
		return false, ErrNotFound
	}
	var pending bool
	err := s.directory.read(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT NOT EXISTS (SELECT 1 FROM iam.local_administrator)").Scan(&pending)
	})
	return pending, err
}

func (s *Service) LocalLogin(w http.ResponseWriter, r *http.Request, bootstrap bool, username, password, key string) error {
	if s.bootstrapKey == nil {
		return ErrNotFound
	}
	origins := r.Header.Values("Origin")
	if len(origins) != 1 || origins[0] != s.origin || r.Header.Get("Sec-Fetch-Site") == "cross-site" ||
		len(r.Header.Values("Authorization")) != 0 {
		return ErrDenied
	}
	if len(password) > 1024 || !utf8.ValidString(password) || password == "" {
		return secretproto.ErrInvalid
	}
	bucket := "local-login"
	if bootstrap {
		bucket = "local-bootstrap"
	}
	if err := s.TakeQuota(r.Context(), bucket, "admin", 12); err != nil {
		return err
	}
	if bootstrap {
		return s.bootstrapAdmin(w, r, username, password, key)
	}
	if key != "" {
		return secretproto.ErrInvalid
	}
	return s.verifyLocalAdmin(w, r, username, password)
}

func (s *Service) bootstrapAdmin(w http.ResponseWriter, r *http.Request, username, password, key string) error {
	if username != "admin" || utf8.RuneCountInString(password) < 15 || strings.TrimSpace(password) == "" ||
		subtle.ConstantTimeCompare([]byte(key), s.bootstrapKey) != 1 {
		return ErrDenied
	}
	pending, err := s.localPending(r.Context())
	if err != nil {
		return err
	}
	if !pending {
		return ErrDenied
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return ErrUnavailable
	}
	digest, err := derivePassword(password, salt)
	if err != nil {
		return err
	}
	id := secretproto.NewID()
	err = s.directory.write(r.Context(), func(tx pgx.Tx) error {
		var created bool
		if err := tx.QueryRow(r.Context(), "SELECT iam.bootstrap_local_admin($1,$2,$3)", id, salt, digest).Scan(&created); err != nil {
			return err
		}
		if !created {
			return ErrDenied
		}
		return nil
	})
	if err != nil {
		return err
	}
	return s.openSession(w, r, id, "admin", "", time.Now().Add(5*time.Minute))
}

func (s *Service) verifyLocalAdmin(w http.ResponseWriter, r *http.Request, username, password string) error {
	var id string
	var salt, expected []byte
	err := s.directory.read(r.Context(), func(tx pgx.Tx) error {
		err := tx.QueryRow(r.Context(), `SELECT p.id::text, a.salt, a.password_hash
			FROM iam.local_administrator a JOIN iam.principals p ON p.id=a.principal_id
			JOIN iam.principal_roles role ON role.principal_id=p.id
			WHERE a.singleton AND p.enabled AND p.provider_id='local' AND role.role='Admin'`).Scan(&id, &salt, &expected)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoSession
		}
		return err
	})
	if err != nil && !errors.Is(err, ErrNoSession) {
		return err
	}
	if id == "" {
		salt, expected = make([]byte, 16), make([]byte, 32)
	}
	actual, err := derivePassword(password, salt)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(actual, expected) != 1 || username != "admin" || id == "" {
		_ = s.directory.audit(r.Context(), "", localProvider, "auth.login_denied")
		return ErrNoSession
	}
	if err := s.directory.audit(r.Context(), id, localProvider, "auth.login_succeeded"); err != nil {
		return err
	}
	return s.openSession(w, r, id, "admin", "", time.Now().Add(5*time.Minute))
}
