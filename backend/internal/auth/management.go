package auth

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"sigilo/backend/internal/apiauth"
	"sigilo/backend/internal/secretproto"
)

var (
	ErrNotFound        = errors.New("resource unavailable")
	ErrAccountConflict = errors.New("local account conflict")
	ErrStale           = errors.New("policy version changed")
	ErrPrecondition    = errors.New("policy version required")
)

type PolicySettings struct {
	TTLMin        int   `json:"ttl_min_seconds"`
	TTLDefault    int   `json:"ttl_default_seconds"`
	TTLMax        int   `json:"ttl_max_seconds"`
	CustomTTL     bool  `json:"custom_ttl_enabled"`
	MaxBytes      int   `json:"max_plaintext_bytes"`
	Public        bool  `json:"public_enabled"`
	API           bool  `json:"api_enabled"`
	RetentionDays int   `json:"audit_retention_days"`
	Version       int64 `json:"-"`
}

type AuditFilter struct {
	Kind string
	From *time.Time
	To   *time.Time
}

type AuditEvent struct {
	ID          string    `json:"event_id"`
	At          time.Time `json:"occurred_at"`
	Kind        string    `json:"event_type"`
	Outcome     string    `json:"outcome"`
	Principal   string    `json:"principal_id,omitempty"`
	Resource    string    `json:"resource_id,omitempty"`
	Correlation string    `json:"correlation_id"`
}

type Statistics struct {
	From     time.Time `json:"from"`
	To       time.Time `json:"to"`
	Created  int64     `json:"created"`
	Consumed int64     `json:"consume_authorized"`
	Revoked  int64     `json:"revoked"`
	Expired  int64     `json:"expired"`
}

const metadataProjection = `m.id::text, CASE
		    WHEN m.state <> 'active' THEN m.state
		    WHEN m.generation <> p.generation OR
		         (m.access_policy='public' AND (NOT p.public_enabled OR m.public_epoch<>p.public_epoch)) THEN 'revoked'
		    WHEN m.expires_at <= clock_timestamp() + interval '250 milliseconds' THEN 'expired'
		    ELSE 'active' END, m.access_policy, m.policy_version::text, m.created_at, m.expires_at, m.terminal_at`

type LinkSummary struct {
	Created  int64 `json:"created"`
	Active   int64 `json:"active"`
	Consumed int64 `json:"consumed"`
	Expired  int64 `json:"expired"`
	Revoked  int64 `json:"revoked"`
}

func (s *Service) LinkSummary(ctx context.Context, session Session) (LinkSummary, error) {
	var summary LinkSummary
	ctx = apiContext(ctx, session)
	err := s.directory.read(ctx, func(tx pgx.Tx) error {
		if err := recheck(ctx, tx, session.PrincipalID, apiauth.Read); err != nil {
			return err
		}
		if err := requireGrant(ctx, tx, session.PrincipalID, "read"); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT count(*),
			count(*) FILTER (WHERE status='active'),
			count(*) FILTER (WHERE status='consumed'),
			count(*) FILTER (WHERE status='expired'),
			count(*) FILTER (WHERE status='revoked')
			FROM (
				SELECT `+metadataProjection+`
				FROM lifecycle.management_metadata m CROSS JOIN control.lock_lifecycle_policy() p
				WHERE m.creator_id=$1::text::uuid
			) AS links(id,status,access_policy,policy_version,created_at,expires_at,terminal_at)`,
			session.PrincipalID).Scan(&summary.Created, &summary.Active, &summary.Consumed, &summary.Expired, &summary.Revoked)
	})
	return summary, err
}

func scanMetadata(row pgx.Row) (Metadata, error) {
	result := Metadata{MaximumViews: 1}
	err := row.Scan(&result.ID, &result.State, &result.AccessPolicy, &result.PolicyVersion,
		&result.CreatedAt, &result.ExpiresAt, &result.TerminalAt)
	return result, err
}

func requireGrant(ctx context.Context, tx pgx.Tx, actor, grant string) error {
	var found bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM iam.principals p
		JOIN iam.principal_grants g ON g.principal_id=p.id
		WHERE p.id=$1::text::uuid AND p.enabled AND g.capability=$2)`, actor, grant).Scan(&found)
	if err != nil {
		return err
	}
	if !found {
		return ErrDenied
	}
	return nil
}

func requireAuditRole(ctx context.Context, tx pgx.Tx, actor string) error {
	var found bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM iam.principals p
		JOIN iam.principal_roles r ON r.principal_id=p.id WHERE p.id=$1::text::uuid
		AND p.enabled AND p.kind='human' AND r.role IN ('Admin','Auditor'))`, actor).Scan(&found)
	if err != nil {
		return err
	}
	if !found {
		return ErrDenied
	}
	return nil
}

func (s *Service) policySettings(ctx context.Context, session Session, expected int64, input *PolicySettings) (PolicySettings, error) {
	var result PolicySettings
	const projection = `version, ttl_min_seconds, ttl_default_seconds, ttl_max_seconds,
		custom_ttl_enabled, max_plaintext_bytes, public_enabled, api_enabled, audit_retention_days`
	read := func(row pgx.Row) error {
		return row.Scan(&result.Version, &result.TTLMin, &result.TTLDefault, &result.TTLMax,
			&result.CustomTTL, &result.MaxBytes, &result.Public, &result.API, &result.RetentionDays)
	}
	if input == nil {
		err := s.directory.read(ctx, func(tx pgx.Tx) error {
			return read(tx.QueryRow(ctx, "SELECT "+projection+" FROM control.admin_policy($1::text::uuid)", session.PrincipalID))
		})
		return result, err
	}
	err := s.directory.write(ctx, func(tx pgx.Tx) error {
		return read(tx.QueryRow(ctx, "SELECT "+projection+" FROM control.update_policy($1::text::uuid,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
			session.PrincipalID, expected, input.TTLMin, input.TTLDefault, input.TTLMax, input.CustomTTL,
			input.MaxBytes, input.Public, input.API, input.RetentionDays))
	})
	return result, err
}

func (s *Service) AdminPolicy(ctx context.Context, session Session) (PolicySettings, error) {
	return s.policySettings(ctx, session, 0, nil)
}

func (s *Service) UpdatePolicy(ctx context.Context, session Session, expected int64, settings PolicySettings) (PolicySettings, error) {
	return s.policySettings(ctx, session, expected, &settings)
}

func auditTime(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func (s *Service) Audit(ctx context.Context, session Session, filters AuditFilter, cursor string, limit int) (Page[AuditEvent], error) {
	filter := "audit:" + filters.Kind + ":" + auditTime(filters.From) + ":" + auditTime(filters.To) + ":" + strconv.Itoa(limit)
	start, err := s.bookmark(ctx, session, filter, cursor, limit)
	if err != nil {
		return Page[AuditEvent]{}, err
	}
	var result []AuditEvent
	err = s.directory.read(ctx, func(tx pgx.Tx) error {
		if err := requireAuditRole(ctx, tx, session.PrincipalID); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT e.event_id::text,e.occurred_at,e.event_type,e.outcome,
			COALESCE(e.principal_id::text,''), COALESCE(e.resource_id::text,''),e.correlation_id::text
			FROM audit.management_history e CROSS JOIN control.lock_api_policy() cfg
			WHERE e.occurred_at>=statement_timestamp()-make_interval(days=>cfg.audit_retention_days)
				AND ($1='' OR e.event_type=$1)
				AND ($2::timestamptz IS NULL OR e.occurred_at >= $2)
				AND ($3::timestamptz IS NULL OR e.occurred_at < $3)
				AND ($4::timestamptz IS NULL OR (e.occurred_at,e.event_id)<($4,NULLIF($5::text,'')::uuid))
				ORDER BY e.occurred_at DESC,e.event_id DESC LIMIT $6`,
			filters.Kind, filters.From, filters.To, start.dbTime(), start.ID, limit+1)
		if err != nil {
			return err
		}
		result, err = pgx.CollectRows(rows, scanAudit)
		return err
	})
	if err != nil {
		return Page[AuditEvent]{}, err
	}
	return finishPage(ctx, s, session, filter, limit, result, func(item AuditEvent) Bookmark {
		return Bookmark{At: item.At, ID: item.ID}
	})
}

func scanAudit(row pgx.CollectableRow) (AuditEvent, error) {
	var event AuditEvent
	err := row.Scan(&event.ID, &event.At, &event.Kind, &event.Outcome, &event.Principal, &event.Resource, &event.Correlation)
	return event, err
}

func (s *Service) Statistics(ctx context.Context, session Session) (Statistics, error) {
	var result Statistics
	err := s.directory.read(ctx, func(tx pgx.Tx) error {
		if err := requireAuditRole(ctx, tx, session.PrincipalID); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `WITH bounds AS (
			SELECT statement_timestamp()-make_interval(days=>audit_retention_days) AS since,
				statement_timestamp() AS until FROM control.lock_api_policy()
		) SELECT since,until,
			count(*) FILTER (WHERE event_type='secret.created'),
			count(*) FILTER (WHERE event_type='secret.consume_authorized'),
			count(*) FILTER (WHERE event_type='secret.revoked'),
			count(*) FILTER (WHERE event_type='secret.expired')
		  FROM bounds LEFT JOIN audit.management_history e ON e.occurred_at>=since AND e.occurred_at<until
		  GROUP BY since,until`).Scan(&result.From, &result.To, &result.Created, &result.Consumed, &result.Revoked, &result.Expired)
	})
	return result, err
}

func directoryError(err error) error {
	var sqlErr *pgconn.PgError
	switch {
	case errors.Is(err, pgx.ErrNoRows), errors.Is(err, ErrDenied), errors.Is(err, apiauth.ErrDenied):
		return ErrDenied
	case errors.Is(err, ErrNoSession), errors.Is(err, ErrNotFound), errors.Is(err, ErrStale), errors.Is(err, secretproto.ErrInvalid):
		return err
	case errors.As(err, &sqlErr):
		switch sqlErr.Code {
		case "SG001":
			return ErrDenied
		case "SG002":
			return ErrStale
		case "SG003":
			return ErrAccountConflict
		case "22023":
			return secretproto.ErrInvalid
		}
	}
	return ErrUnavailable
}
