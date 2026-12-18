package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/argon2"

	"sigilo/backend/internal/secretproto"
)

const localProvider = "local"

var localUsername = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{2,63}$`)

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

func validNewPassword(password string) bool {
	return len(password) <= 1024 && utf8.ValidString(password) && utf8.RuneCountInString(password) >= 15 && strings.TrimSpace(password) != ""
}

func hashPassword(password string) (salt, digest []byte, err error) {
	salt = make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, nil, ErrUnavailable
	}
	digest, err = derivePassword(password, salt)
	return
}

func (s *Service) localEnabled() bool { return s.setupOrigin != "" || s.bootstrapKey != nil }

func (s *Service) SetupOrigin() string { return s.setupOrigin }

func (s *Service) localPending(ctx context.Context) (bool, error) {
	var pending bool
	err := s.directory.read(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT NOT EXISTS (SELECT 1 FROM iam.local_administrator)").Scan(&pending)
	})
	return pending, err
}

func (s *Service) LocalLogin(w http.ResponseWriter, r *http.Request, bootstrap, setupListener bool, username, password, key string) error {
	if !s.localEnabled() {
		return ErrNotFound
	}
	origin := s.origin
	if setupListener {
		origin = s.setupOrigin
	}
	origins := r.Header.Values("Origin")
	if origin == "" || len(origins) != 1 || origins[0] != origin || r.Header.Get("Sec-Fetch-Site") == "cross-site" ||
		len(r.Header.Values("Authorization")) != 0 {
		return ErrDenied
	}
	username = strings.ToLower(strings.TrimSpace(username))
	if !localUsername.MatchString(username) || len(password) > 1024 || !utf8.ValidString(password) || password == "" {
		return secretproto.ErrInvalid
	}
	if bootstrap {
		if username != "admin" || !validNewPassword(password) || (setupListener && key != "") ||
			(!setupListener && (s.setupOrigin != "" || subtle.ConstantTimeCompare([]byte(key), s.bootstrapKey) != 1)) {
			return ErrDenied
		}
		if err := s.TakeQuota(r.Context(), "local-bootstrap", "admin", 12); err != nil {
			return err
		}
		id, err := s.bootstrapAdmin(r.Context(), password)
		if err != nil || setupListener {
			return err
		}
		return s.verifyLocalAccount(w, r, username, password, id)
	}
	if key != "" || setupListener {
		return secretproto.ErrInvalid
	}
	if err := s.TakeQuota(r.Context(), "local-login", username, 12); err != nil {
		return err
	}
	return s.verifyLocalAccount(w, r, username, password, "")
}

func (s *Service) bootstrapAdmin(ctx context.Context, password string) (string, error) {
	pending, err := s.localPending(ctx)
	if err != nil {
		return "", err
	}
	if !pending {
		return "", ErrDenied
	}
	salt, digest, err := hashPassword(password)
	if err != nil {
		return "", err
	}
	defer clear(digest)
	id := secretproto.NewID()
	err = s.directory.write(ctx, func(tx pgx.Tx) error {
		var created bool
		if err := tx.QueryRow(ctx, "SELECT iam.bootstrap_local_admin($1,$2,$3)", id, salt, digest).Scan(&created); err != nil {
			return err
		}
		if !created {
			return ErrDenied
		}
		return nil
	})
	return id, err
}

func (s *Service) verifyLocalAccount(w http.ResponseWriter, r *http.Request, username, password, created string) error {
	var id, label, revision string
	var salt, expected []byte
	err := s.directory.read(r.Context(), func(tx pgx.Tx) error {
		err := tx.QueryRow(r.Context(), `SELECT p.id::text, COALESCE(p.display_name,p.subject), a.salt, a.password_hash, a.revision::text
			FROM iam.local_accounts a JOIN iam.principals p ON p.id=a.principal_id
			WHERE p.enabled AND p.provider_id='local' AND p.trust_domain='urn:sigilo:local' AND p.subject=$1`, username).Scan(&id, &label, &salt, &expected, &revision)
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
	defer clear(expected)
	if id == "" || id != created {
		actual, err := derivePassword(password, salt)
		if err != nil {
			return err
		}
		defer clear(actual)
		if subtle.ConstantTimeCompare(actual, expected) != 1 || id == "" {
			_ = s.directory.audit(r.Context(), "", localProvider, "auth.login_denied")
			return ErrNoSession
		}
	}
	if err := s.directory.audit(r.Context(), id, localProvider, "auth.login_succeeded"); err != nil {
		return err
	}
	return s.openSession(w, r, id, label, revision, time.Now().Add(5*time.Minute))
}
