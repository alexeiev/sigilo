package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"

	"sigilo/backend/internal/apiauth"
	"sigilo/backend/internal/secretproto"
)

type LinkFilter struct {
	State       string
	Creator     string
	CreatorID   string
	CreatedFrom *time.Time
	CreatedTo   *time.Time
	ExpiresFrom *time.Time
	ExpiresTo   *time.Time
}

type LinkCreator struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Provider string `json:"provider"`
}

type AuditedLink struct {
	Metadata
	Creator LinkCreator `json:"creator"`
}

type CreatorCount struct {
	LinkCreator
	Count int64 `json:"count"`
}

type LinkConsumption struct {
	ID string    `json:"id"`
	At time.Time `json:"consumed_at"`
}

func (f LinkFilter) valid(audit bool) bool {
	return (f.State == "" || slices.Contains([]string{"active", "consumed", "expired", "revoked", "unviewed"}, f.State)) &&
		(audit || f.Creator == "" && f.CreatorID == "") &&
		(f.CreatorID == "" || secretproto.ValidID(f.CreatorID)) &&
		len(f.Creator) <= 160 && !strings.ContainsFunc(f.Creator, unicode.IsControl) &&
		(f.CreatedFrom == nil || f.CreatedTo == nil || f.CreatedFrom.Before(*f.CreatedTo)) &&
		(f.ExpiresFrom == nil || f.ExpiresTo == nil || f.ExpiresFrom.Before(*f.ExpiresTo))
}

func (f LinkFilter) paginationKey(audit bool, limit int) string {
	raw, _ := json.Marshal(f)
	digest := sha256.Sum256(raw)
	return "links:" + strconv.FormatBool(audit) + ":" + strconv.Itoa(limit) + ":" + hex.EncodeToString(digest[:])
}

const historyRows = `SELECT ` + metadataProjection + `, m.creator_id
	FROM lifecycle.management_metadata m CROSS JOIN control.lock_lifecycle_policy() p
	WHERE ($1='' OR m.creator_id=NULLIF($1,'')::uuid)
	AND ($2::timestamptz IS NULL OR m.created_at >= $2)
	AND ($3::timestamptz IS NULL OR m.created_at < $3)
	AND ($4::timestamptz IS NULL OR m.expires_at >= $4)
	AND ($5::timestamptz IS NULL OR m.expires_at < $5)`

const historyColumns = `id,status,access_policy,policy_version,created_at,expires_at,terminal_at`
const historyColumnNames = historyColumns + ",creator_id"
const historyState = `($6='' OR status=$6 OR ($6='unviewed' AND status<>'consumed'))`
const creatorName = `COALESCE(u.display_name, CASE WHEN u.provider_id='local' THEN 'admin' ELSE u.id::text END)`
const creatorMatch = `($7='' OR strpos(lower(` + creatorName + ` || ' ' || u.provider_id || ' ' || u.id::text),lower($7))>0)`

func (f LinkFilter) parameters(owner string) []any {
	return []any{owner, f.CreatedFrom, f.CreatedTo, f.ExpiresFrom, f.ExpiresTo, f.State}
}

func (s *Service) Links(ctx context.Context, session Session, filter LinkFilter, cursor string, limit int) (Page[Metadata], error) {
	if !filter.valid(false) {
		return Page[Metadata]{}, secretproto.ErrInvalid
	}
	key := filter.paginationKey(false, limit)
	start, err := s.bookmark(ctx, session, key, cursor, limit)
	if err != nil {
		return Page[Metadata]{}, err
	}
	ctx = apiContext(ctx, session)
	var result []Metadata
	err = s.directory.read(ctx, func(tx pgx.Tx) error {
		if err := recheck(ctx, tx, session.PrincipalID, apiauth.Read); err != nil {
			return err
		}
		if err := requireGrant(ctx, tx, session.PrincipalID, "read"); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT `+historyColumns+` FROM (`+historyRows+`
			AND ($7::timestamptz IS NULL OR (m.created_at,m.id)<($7,NULLIF($8,'')::uuid)))
			AS page(`+historyColumnNames+`) WHERE `+historyState+`
			ORDER BY created_at DESC,id::uuid DESC LIMIT $9`,
			append(filter.parameters(session.PrincipalID), start.dbTime(), start.ID, limit+1)...)
		if err != nil {
			return err
		}
		result, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (Metadata, error) { return scanMetadata(row) })
		return err
	})
	if err != nil {
		return Page[Metadata]{}, err
	}
	return finishPage(ctx, s, session, key, limit, result, func(item Metadata) Bookmark {
		return Bookmark{At: item.CreatedAt, ID: item.ID}
	})
}

func (s *Service) AuditedLinks(ctx context.Context, session Session, filter LinkFilter, cursor string, limit int) (Page[AuditedLink], error) {
	if !filter.valid(true) {
		return Page[AuditedLink]{}, secretproto.ErrInvalid
	}
	key := filter.paginationKey(true, limit)
	start, err := s.bookmark(ctx, session, key, cursor, limit)
	if err != nil {
		return Page[AuditedLink]{}, err
	}
	var result []AuditedLink
	err = s.directory.read(ctx, func(tx pgx.Tx) error {
		if err := requireAuditRole(ctx, tx, session.PrincipalID); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT page.id,page.status,page.access_policy,page.policy_version,page.created_at,page.expires_at,page.terminal_at, page.creator_id::text, `+creatorName+`, u.provider_id FROM (`+
			historyRows+`
			AND ($8::timestamptz IS NULL OR (m.created_at,m.id)<($8,NULLIF($9,'')::uuid)))
			AS page(`+historyColumnNames+`) JOIN iam.principals u ON u.id=page.creator_id
			WHERE `+historyState+` AND `+creatorMatch+`
			ORDER BY page.created_at DESC,page.id::uuid DESC LIMIT $10`,
			append(filter.parameters(filter.CreatorID), filter.Creator, start.dbTime(), start.ID, limit+1)...)
		if err != nil {
			return err
		}
		result, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (AuditedLink, error) {
			var item AuditedLink
			item.MaximumViews = 1
			err := row.Scan(&item.ID, &item.State, &item.AccessPolicy, &item.PolicyVersion, &item.CreatedAt,
				&item.ExpiresAt, &item.TerminalAt, &item.Creator.ID, &item.Creator.Name, &item.Creator.Provider)
			return item, err
		})
		return err
	})
	if err != nil {
		return Page[AuditedLink]{}, err
	}
	return finishPage(ctx, s, session, key, limit, result, func(item AuditedLink) Bookmark {
		return Bookmark{At: item.CreatedAt, ID: item.ID}
	})
}

func (s *Service) LinkCreators(ctx context.Context, session Session, filter LinkFilter) ([]CreatorCount, error) {
	if !filter.valid(true) {
		return nil, secretproto.ErrInvalid
	}
	result := []CreatorCount{}
	err := s.directory.read(ctx, func(tx pgx.Tx) error {
		if err := requireAuditRole(ctx, tx, session.PrincipalID); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT u.id::text, `+creatorName+`, u.provider_id, count(*) FROM (`+
			historyRows+`)
			AS page(`+historyColumnNames+`) JOIN iam.principals u ON u.id=page.creator_id
			WHERE `+historyState+` AND `+creatorMatch+`
			GROUP BY u.id ORDER BY count(*) DESC,u.id LIMIT 10`,
			append(filter.parameters(filter.CreatorID), filter.Creator)...)
		if err != nil {
			return err
		}
		result, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (CreatorCount, error) {
			var item CreatorCount
			err := row.Scan(&item.ID, &item.Name, &item.Provider, &item.Count)
			return item, err
		})
		return err
	})
	return result, err
}

func (s *Service) LinkConsumptions(ctx context.Context, session Session) ([]LinkConsumption, error) {
	result := []LinkConsumption{}
	err := s.directory.read(ctx, func(tx pgx.Tx) error {
		if err := requireGrant(ctx, tx, session.PrincipalID, "read"); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT m.id::text, m.terminal_at
			FROM lifecycle.management_metadata m CROSS JOIN control.lock_api_policy() p
			WHERE m.creator_id=$1::text::uuid AND m.state='consumed'
			AND m.terminal_at >= statement_timestamp()-make_interval(days=>p.audit_retention_days)
			ORDER BY m.terminal_at DESC,m.id DESC LIMIT 10`, session.PrincipalID)
		if err != nil {
			return err
		}
		result, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (LinkConsumption, error) {
			var item LinkConsumption
			err := row.Scan(&item.ID, &item.At)
			return item, err
		})
		return err
	})
	return result, err
}
