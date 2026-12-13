package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"sigilo/backend/internal/apiauth"
	"sigilo/backend/internal/secretproto"
)

const patPrefix = "sgp1_"

func (s *Service) Authorize(r *http.Request, mutation, required bool, scope string) (Session, error) {
	header := r.Header.Values("Authorization")
	if len(header) == 0 {
		return s.Authenticate(r, mutation, required)
	}
	if len(header) != 1 || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		return Session{}, ErrNoSession
	}
	if _, present := readCookie(r, SessionCookie); present {
		return Session{}, ErrNoSession
	}
	origins := r.Header.Values("Origin")
	if len(origins) > 1 || (len(origins) == 1 && origins[0] != s.origin) {
		return Session{}, ErrDenied
	}
	scheme, token, ok := strings.Cut(header[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" || len(token) > 8192 || strings.ContainsAny(token, " \t\r\n") {
		return Session{}, ErrNoSession
	}
	ctx := r.Context()
	if raw, pat := strings.CutPrefix(token, patPrefix); pat {
		digest, err := secretproto.TokenDigest(raw)
		if err != nil {
			return Session{}, ErrNoSession
		}
		return s.directory.resolvePAT(ctx, digest, scope)
	}
	issuer, ok := trustedSelector(token)
	if !ok {
		return Session{}, ErrNoSession
	}
	provider := s.bearerIssuers[issuer]
	if s.bootstrapKey != nil {
		for _, cfg := range s.profiles {
			if cfg.APIAudience != "" && cfg.Issuer == issuer {
				var err error
				provider, err = s.activeProvider(ctx, cfg.ID, false)
				if err != nil {
					return Session{}, ErrNoSession
				}
				break
			}
		}
	}
	if provider == nil {
		return Session{}, ErrNoSession
	}
	identity, kind, err := provider.verifyAccess(ctx, token, scope)
	if err != nil {
		return Session{}, err
	}
	return s.directory.resolveAccess(ctx, identity, kind, scope)
}

func trustedSelector(token string) (string, bool) {
	// The unverified issuer selects only among authenticated, locally configured profiles.
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	var claim struct {
		Issuer string `json:"iss"`
	}
	if err != nil || json.Unmarshal(raw, &claim) != nil || claim.Issuer == "" {
		return "", false
	}
	return claim.Issuer, true
}

func (p *Provider) verifyAccess(ctx context.Context, token, scope string) (Identity, string, error) {
	if p.accessVerifier == nil {
		return Identity{}, "", ErrNoSession
	}
	access, err := p.accessVerifier.Verify(ctx, token)
	if err != nil {
		return Identity{}, "", ErrNoSession
	}
	var claims struct {
		AuthorizedParty string `json:"azp"`
		Type            string `json:"typ"`
		Scopes          string `json:"scope"`
		NotBefore       int64  `json:"nbf"`
	}
	now := time.Now()
	if access.Claims(&claims) != nil || claims.Type != "Bearer" || p.apiClients[claims.AuthorizedParty] == "" ||
		access.Subject == "" || len(access.Subject) > 256 || strings.TrimSpace(access.Subject) != access.Subject ||
		access.IssuedAt.IsZero() || access.IssuedAt.After(now.Add(30*time.Second)) ||
		!access.IssuedAt.Before(access.Expiry) || access.Expiry.Sub(access.IssuedAt) > 5*time.Minute ||
		claims.NotBefore > now.Add(30*time.Second).Unix() || !now.Before(access.Expiry) {
		return Identity{}, "", ErrNoSession
	}
	scopes := strings.Fields(claims.Scopes)
	if scope != "" && !slices.Contains(scopes, scope) {
		return Identity{}, "", ErrDenied
	}
	if scope == "" && !slices.ContainsFunc(scopes, apiauth.ValidScope) {
		return Identity{}, "", ErrDenied
	}
	return Identity{Provider: p.id, Issuer: p.issuer, Subject: access.Subject, ValidUntil: access.Expiry},
		p.apiClients[claims.AuthorizedParty], nil
}

func (d *directory) resolvePAT(ctx context.Context, digest [32]byte, scope string) (Session, error) {
	var session Session
	err := d.read(ctx, func(tx pgx.Tx) error {
		var until *time.Time
		var token string
		err := tx.QueryRow(ctx, `SELECT id::text, principal_id::text, expires_at FROM iam.resolve_api_token($1,'')`, digest[:]).
			Scan(&token, &session.PrincipalID, &until)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && until == nil) {
			return ErrNoSession
		}
		if err != nil {
			return err
		}
		// Resolve credentials first so invalid PATs still return 401. Only link
		// operations may authorize a PAT, never an unscoped identity request.
		if !validPATScope(scope) {
			return ErrDenied
		}
		session.ExpiresAt = *until
		session.API = apiauth.Credential{Kind: apiauth.PAT, TokenID: token, Until: *until}
		_, err = apiauth.Check(ctx, tx, session.PrincipalID, scope, session.API)
		return err
	})
	return session, err
}

func (d *directory) resolveAccess(ctx context.Context, identity Identity, kind, scope string) (Session, error) {
	session := Session{ExpiresAt: identity.ValidUntil, API: apiauth.Credential{Kind: apiauth.IDP, Until: identity.ValidUntil}}
	err := d.read(ctx, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT id::text FROM iam.principals
			WHERE provider_id=$1 AND trust_domain=$2 AND subject=$3 AND enabled AND kind=$4`,
			identity.Provider, identity.Issuer, identity.Subject, kind).Scan(&session.PrincipalID)
		if err != nil {
			return err
		}
		_, err = apiauth.Check(ctx, tx, session.PrincipalID, scope, session.API)
		return err
	})
	return session, err
}

func apiContext(ctx context.Context, session Session) context.Context {
	if session.API.Kind == "" {
		return ctx
	}
	return apiauth.WithCredential(ctx, session.API)
}

func recheck(ctx context.Context, tx pgx.Tx, actor, scope string) error {
	_, err := apiauth.Check(ctx, tx, actor, scope, apiauth.FromContext(ctx))
	return err
}
