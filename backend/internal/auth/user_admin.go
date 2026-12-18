package auth

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"sigilo/backend/internal/secretproto"
)

type ManagedUser struct {
	ID          string    `json:"id"`
	DisplayName string    `json:"display_name"`
	Provider    string    `json:"provider"`
	Username    string    `json:"username,omitempty"`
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
		rows, err := tx.Query(ctx, `SELECT p.id::text, COALESCE(p.display_name, CASE WHEN p.provider_id='local' THEN p.subject ELSE '' END),
			p.provider_id, CASE WHEN p.provider_id='local' THEN p.subject ELSE '' END, p.enabled, ARRAY(SELECT role FROM iam.principal_roles r WHERE r.principal_id=p.id ORDER BY role), p.created_at
			FROM iam.principals p
			WHERE p.kind='human' AND (p.provider_id<>'local' OR EXISTS (SELECT FROM iam.local_accounts a WHERE a.principal_id=p.id))
			AND ($1='' OR strpos(lower(COALESCE(p.display_name, CASE WHEN p.provider_id='local' THEN p.subject ELSE '' END)
				|| ' ' || p.provider_id || ' ' || p.id::text || CASE WHEN p.provider_id='local' THEN ' ' || p.subject ELSE '' END), lower($1))>0)
			AND ($2::timestamptz IS NULL OR (p.created_at,p.id)<($2,NULLIF($3,'')::uuid))
			ORDER BY p.created_at DESC,p.id DESC LIMIT $4`, search, start.dbTime(), start.ID, limit+1)
		if err != nil {
			return err
		}
		users, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (ManagedUser, error) {
			var user ManagedUser
			err := row.Scan(&user.ID, &user.DisplayName, &user.Provider, &user.Username, &user.Enabled, &user.Roles, &user.CreatedAt)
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

type LocalAccountInput struct {
	Username    string `json:"username,omitempty"`
	DisplayName string `json:"display_name"`
	Role        string `json:"role"`
	Password    string `json:"password,omitempty"`
}

func (s *Service) ManageLocalAccount(ctx context.Context, session Session, id, operation string, input LocalAccountInput) error {
	if !secretproto.ValidID(id) {
		return secretproto.ErrInvalid
	}
	if operation == "create" || operation == "edit" {
		input.DisplayName = strings.TrimSpace(input.DisplayName)
		if input.DisplayName == "" || utf8.RuneCountInString(input.DisplayName) > 100 || strings.ContainsFunc(input.DisplayName, unicode.IsControl) ||
			(input.Role != "Admin" && input.Role != "User" && input.Role != "Auditor") ||
			!validNewPassword(input.Password) {
			return secretproto.ErrInvalid
		}
		if operation == "create" {
			input.Username = strings.ToLower(strings.TrimSpace(input.Username))
			if !localUsername.MatchString(input.Username) || input.Username == "admin" {
				return secretproto.ErrInvalid
			}
		}
	}
	if err := s.directory.read(ctx, func(tx pgx.Tx) error { return s.requireDevAdmin(ctx, tx, session) }); err != nil {
		return err
	}
	var salt, digest []byte
	if input.Password != "" {
		var err error
		salt, digest, err = hashPassword(input.Password)
		if err != nil {
			return err
		}
		defer clear(digest)
	}
	return s.directory.write(ctx, func(tx pgx.Tx) error {
		if err := s.requireDevAdmin(ctx, tx, session); err != nil {
			return err
		}
		var found bool
		err := tx.QueryRow(ctx, "SELECT iam.manage_local_account($1,$2,$3,$4,$5,$6,$7,$8)",
			session.PrincipalID, id, operation, input.Username, input.DisplayName, input.Role, salt, digest).Scan(&found)
		if err == nil && !found {
			return ErrNotFound
		}
		return err
	})
}
