package auth

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"

	"sigilo/backend/internal/secretproto"
)

type ManagedUser struct {
	ID          string    `json:"id"`
	DisplayName string    `json:"display_name"`
	Provider    string    `json:"provider"`
	Enabled     bool      `json:"enabled"`
	Roles       []string  `json:"roles"`
	CreatedAt   time.Time `json:"created_at"`
}

func (s *Service) ListUsers(ctx context.Context, session Session, search, cursor string, limit int) (Page[ManagedUser], error) {
	search = strings.TrimSpace(search)
	if len(search) > 160 || strings.ContainsFunc(search, unicode.IsControl) {
		return Page[ManagedUser]{}, secretproto.ErrInvalid
	}
	filter := fmt.Sprintf("users:%d:%x", limit, sha256.Sum256([]byte(search)))
	start, err := s.bookmark(ctx, session, filter, cursor, limit)
	if err != nil {
		return Page[ManagedUser]{}, err
	}
	var users []ManagedUser
	err = s.directory.read(ctx, func(tx pgx.Tx) error {
		if err := s.requireDevAdmin(ctx, tx, session); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT p.id::text, COALESCE(p.display_name, CASE WHEN p.provider_id='local' THEN 'admin' ELSE '' END),
			p.provider_id, p.enabled, ARRAY(SELECT role FROM iam.principal_roles r WHERE r.principal_id=p.id ORDER BY role), p.created_at
			FROM iam.principals p
			WHERE p.kind='human'
			AND ($1='' OR strpos(lower(COALESCE(p.display_name, CASE WHEN p.provider_id='local' THEN 'admin' ELSE '' END)
				|| ' ' || p.provider_id || ' ' || p.id::text), lower($1))>0)
			AND ($2::timestamptz IS NULL OR (p.created_at,p.id)<($2,NULLIF($3,'')::uuid))
			ORDER BY p.created_at DESC,p.id DESC LIMIT $4`, search, start.dbTime(), start.ID, limit+1)
		if err != nil {
			return err
		}
		users, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (ManagedUser, error) {
			var user ManagedUser
			err := row.Scan(&user.ID, &user.DisplayName, &user.Provider, &user.Enabled, &user.Roles, &user.CreatedAt)
			return user, err
		})
		return err
	})
	if err != nil {
		return Page[ManagedUser]{}, err
	}
	return finishPage(ctx, s, session, filter, limit, users, func(user ManagedUser) Bookmark {
		return Bookmark{At: user.CreatedAt, ID: user.ID}
	})
}

func (s *Service) SetAuditor(ctx context.Context, session Session, id string, granted bool) error {
	if !secretproto.ValidID(id) {
		return secretproto.ErrInvalid
	}
	return s.directory.write(ctx, func(tx pgx.Tx) error {
		if err := s.requireDevAdmin(ctx, tx, session); err != nil {
			return err
		}
		var found bool
		err := tx.QueryRow(ctx, "SELECT iam.set_auditor($1::text::uuid,$2::text::uuid,$3)",
			session.PrincipalID, id, granted).Scan(&found)
		if err == nil && !found {
			return ErrNotFound
		}
		return err
	})
}
