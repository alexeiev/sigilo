package auth

import (
	"context"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"sigilo/backend/internal/apiauth"
	"sigilo/backend/internal/secretproto"
)

type PATMetadata struct {
	ID        string     `json:"id"`
	Scopes    []string   `json:"scopes"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt time.Time  `json:"expires_at"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
}

type PATCreated struct {
	Metadata PATMetadata `json:"metadata"`
	PAT      string      `json:"pat"`
}

const tokenProjection = "id::text,scopes,created_at,expires_at,revoked_at"

func scanPAT(row pgx.Row) (PATMetadata, error) {
	var token PATMetadata
	err := row.Scan(&token.ID, &token.Scopes, &token.CreatedAt, &token.ExpiresAt, &token.RevokedAt)
	return token, err
}

const (
	maxStandardPATSeconds = 30 * 24 * 60 * 60
	maxDevPATSeconds      = 365 * 24 * 60 * 60
)

type PATOptions struct {
	Scopes        []string `json:"scopes"`
	MaxTTLSeconds int      `json:"max_ttl_seconds"`
}

func (s *Service) maxPATSeconds() int {
	if s.bootstrapKey != nil {
		return maxDevPATSeconds
	}
	return maxStandardPATSeconds
}

func (s *Service) PATOptions(ctx context.Context, session Session) (PATOptions, error) {
	options := PATOptions{MaxTTLSeconds: s.maxPATSeconds()}
	err := s.directory.read(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT ARRAY(
			SELECT 'secrets:' || g.capability
			FROM iam.principal_grants g WHERE g.principal_id=p.id
			AND g.capability IN ('read','create','revoke') AND cfg.api_enabled
			ORDER BY g.capability)
			FROM iam.principals p CROSS JOIN control.lock_api_policy() cfg
			WHERE p.id=$1::text::uuid AND p.enabled AND p.kind='human'`, session.PrincipalID).Scan(&options.Scopes)
	})
	return options, err
}

func validPATScope(scope string) bool {
	return scope == apiauth.Create || scope == apiauth.Read || scope == apiauth.Revoke
}

func (s *Service) IssuePAT(ctx context.Context, session Session, scopes []string, ttlSeconds int) (PATCreated, error) {
	if len(scopes) < 1 || len(scopes) > 3 || ttlSeconds < 300 || ttlSeconds > s.maxPATSeconds() {
		return PATCreated{}, secretproto.ErrInvalid
	}
	for i, scope := range scopes {
		if !validPATScope(scope) || slices.Contains(scopes[:i], scope) {
			return PATCreated{}, secretproto.ErrInvalid
		}
	}
	raw, digest := secretproto.NewToken()
	var result PATMetadata
	err := s.directory.write(ctx, func(tx pgx.Tx) error {
		var err error
		result, err = scanPAT(tx.QueryRow(ctx, "SELECT "+tokenProjection+`
			FROM iam.issue_api_token($1::text::uuid,$2::text::uuid,$3,$4,$5)`,
			session.PrincipalID, secretproto.NewID(), digest[:], scopes, ttlSeconds))
		return err
	})
	if err != nil {
		return PATCreated{}, err
	}
	return PATCreated{Metadata: result, PAT: patPrefix + raw}, nil
}

func (s *Service) RevokePAT(ctx context.Context, session Session, token string) error {
	return s.directory.write(ctx, func(tx pgx.Tx) error {
		var found bool
		err := tx.QueryRow(ctx, "SELECT iam.revoke_api_token($1::text::uuid,$2::text::uuid)", session.PrincipalID, token).Scan(&found)
		if err != nil {
			return err
		}
		if !found {
			return ErrNotFound
		}
		return nil
	})
}

func (s *Service) ListPAT(ctx context.Context, session Session, cursor string, limit int) (Page[PATMetadata], error) {
	filter := "tokens:" + strconv.Itoa(limit)
	start, err := s.bookmark(ctx, session, filter, cursor, limit)
	if err != nil {
		return Page[PATMetadata]{}, err
	}
	var result []PATMetadata
	err = s.directory.read(ctx, func(tx pgx.Tx) error {
		var allowed bool
		err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM iam.principals p
			WHERE p.id=$1::text::uuid AND p.enabled AND p.kind='human')`, session.PrincipalID).Scan(&allowed)
		if err != nil {
			return err
		}
		if !allowed {
			return ErrDenied
		}
		rows, err := tx.Query(ctx, "SELECT "+tokenProjection+` FROM iam.api_token_metadata
			WHERE principal_id=$1::text::uuid AND generation=$2::text::uuid AND
			($3::timestamptz IS NULL OR (created_at,id)<($3,NULLIF($4::text,'')::uuid))
			ORDER BY created_at DESC,id DESC LIMIT $5`, session.PrincipalID, s.store.lease.Generation(),
			start.dbTime(), start.ID, limit+1)
		if err != nil {
			return err
		}
		result, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (PATMetadata, error) { return scanPAT(row) })
		return err
	})
	if err != nil {
		return Page[PATMetadata]{}, err
	}
	return finishPage(ctx, s, session, filter, limit, result, func(item PATMetadata) Bookmark {
		return Bookmark{At: item.CreatedAt, ID: item.ID}
	})
}
