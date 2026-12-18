package auth

import (
	"context"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"sigilo/backend/internal/apiauth"
	"sigilo/backend/internal/operational"
	"sigilo/backend/internal/secretproto"
)

type directory struct {
	pool  *pgxpool.Pool
	lease *operational.Lease
}

type Principal struct {
	ID          string   `json:"id"`
	DisplayName string   `json:"display_name,omitempty"`
	Provider    string   `json:"provider"`
	Kind        string   `json:"kind"`
	Roles       []string `json:"roles"`
	Recipient   bool     `json:"recipient"`
	grants      []string
}

type EffectivePolicy struct {
	TTLMin         int      `json:"ttl_min_seconds"`
	TTLDefault     int      `json:"ttl_default_seconds"`
	TTLMax         int      `json:"ttl_max_seconds"`
	CustomTTL      bool     `json:"custom_ttl_enabled"`
	MaxBytes       int      `json:"max_plaintext_bytes"`
	AccessPolicies []string `json:"access_policies"`
	MaximumViews   int      `json:"maximum_views"`
}

type Metadata struct {
	ID            string     `json:"id"`
	State         string     `json:"status"`
	AccessPolicy  string     `json:"access_policy"`
	PolicyVersion string     `json:"policy_version"`
	CreatedAt     time.Time  `json:"created_at"`
	ExpiresAt     time.Time  `json:"expires_at"`
	TerminalAt    *time.Time `json:"terminal_at,omitempty"`
	MaximumViews  int        `json:"maximum_views"`
}

func openDirectory(ctx context.Context, dsnFile string, lease *operational.Lease) (*directory, error) {
	raw, err := os.ReadFile(dsnFile)
	if err != nil || len(raw) > 8192 {
		return nil, ErrUnavailable
	}
	cfg, err := pgxpool.ParseConfig(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, ErrUnavailable
	}
	tls := cfg.ConnConfig.TLSConfig
	if tls == nil || tls.InsecureSkipVerify || tls.ServerName == "" || tls.RootCAs == nil ||
		len(cfg.ConnConfig.Fallbacks) != 0 || !operational.ValidPeer(cfg.ConnConfig.Host) {
		return nil, ErrUnavailable
	}
	cfg.MaxConns = 8
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, ErrUnavailable
	}
	return &directory{pool, lease}, nil
}

func (d *directory) confirm(ctx context.Context, tx pgx.Tx) error {
	var recovering, fsync bool
	var generation string
	var started, current time.Time
	err := tx.QueryRow(ctx, `SELECT generation::text, pg_is_in_recovery(), current_setting('fsync') = 'on', pg_postmaster_start_time(), clock_timestamp()
		FROM control.system_state WHERE singleton`).Scan(&generation, &recovering, &fsync, &started, &current)
	now, leaseErr := d.lease.Check()
	if err != nil || leaseErr != nil {
		return ErrUnavailable
	}
	if recovering || !fsync || generation != d.lease.Generation() || !started.Equal(d.lease.PrimaryStartedAt()) ||
		now.Sub(current).Abs() > operational.ClockError {
		d.lease.Invalidate()
		return ErrUnavailable
	}
	return nil
}

func (d *directory) read(ctx context.Context, query func(pgx.Tx) error) error {
	if _, err := d.lease.Check(); err != nil {
		return ErrUnavailable
	}
	return d.transact(ctx, pgx.RepeatableRead, false, query)
}

func (d *directory) write(ctx context.Context, query func(pgx.Tx) error) error {
	return d.transact(ctx, pgx.ReadCommitted, true, query)
}

func (d *directory) transact(ctx context.Context, isolation pgx.TxIsoLevel, commit bool, query func(pgx.Tx) error) error {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	tx, err := d.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: isolation})
	if err != nil {
		return ErrUnavailable
	}
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = tx.Rollback(closeCtx)
	}()
	if err = d.confirm(ctx, tx); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, "SET LOCAL lock_timeout='2s'"); err != nil {
		return ErrUnavailable
	}
	if commit {
		if _, err = tx.Exec(ctx, "SET LOCAL synchronous_commit=on"); err != nil {
			return ErrUnavailable
		}
	}
	if err = query(tx); err != nil {
		return directoryError(err)
	}
	if err = d.confirm(ctx, tx); err != nil {
		return err
	}
	if commit && tx.Commit(ctx) != nil {
		return ErrUnavailable
	}
	return nil
}

func (d *directory) resolve(ctx context.Context, identity Identity) (string, error) {
	var id string
	err := d.read(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT id::text FROM iam.principals
			WHERE provider_id=$1 AND trust_domain=$2 AND subject=$3 AND enabled AND kind='human'`,
			identity.Provider, identity.Issuer, identity.Subject).Scan(&id)
	})
	return id, err
}

func (d *directory) principal(ctx context.Context, id string) (Principal, error) {
	if !secretproto.ValidID(id) {
		return Principal{}, ErrDenied
	}
	var result Principal
	err := d.read(ctx, func(tx pgx.Tx) error {
		if err := recheck(ctx, tx, id, ""); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT id::text, provider_id, kind, COALESCE(display_name, ''),
			ARRAY(SELECT role FROM iam.principal_roles r WHERE r.principal_id=p.id ORDER BY role),
			ARRAY(SELECT capability FROM iam.principal_grants g WHERE g.principal_id=p.id ORDER BY capability)
			FROM iam.principals p WHERE p.enabled AND p.id=$1::text::uuid`, id).
			Scan(&result.ID, &result.Provider, &result.Kind, &result.DisplayName, &result.Roles, &result.grants)
	})
	result.Recipient = result.Can("recipient")
	return result, err
}

func (p Principal) Can(grant string) bool { return slices.Contains(p.grants, grant) }

func (d *directory) policy(ctx context.Context, actor string) (EffectivePolicy, error) {
	result := EffectivePolicy{AccessPolicies: []string{"authenticated"}, MaximumViews: 1}
	err := d.read(ctx, func(tx pgx.Tx) error {
		if err := recheck(ctx, tx, actor, apiauth.Create); err != nil {
			return err
		}
		var enabled bool
		err := tx.QueryRow(ctx, `SELECT ttl_min_seconds, ttl_default_seconds, ttl_max_seconds,
			custom_ttl_enabled, max_plaintext_bytes, public_enabled FROM control.lock_lifecycle_policy()
			WHERE EXISTS (SELECT 1 FROM iam.principals p JOIN iam.principal_grants g ON g.principal_id=p.id
				WHERE p.id=$1::text::uuid AND p.enabled AND p.kind='human' AND g.capability='create')`, actor).
			Scan(&result.TTLMin, &result.TTLDefault, &result.TTLMax, &result.CustomTTL, &result.MaxBytes, &enabled)
		if enabled {
			result.AccessPolicies = append(result.AccessPolicies, "public")
		}
		return err
	})
	return result, err
}

func (d *directory) metadata(ctx context.Context, owner, id string) (Metadata, error) {
	var result Metadata
	err := d.read(ctx, func(tx pgx.Tx) error {
		if err := recheck(ctx, tx, owner, apiauth.Read); err != nil {
			return err
		}
		if err := requireGrant(ctx, tx, owner, "read"); err != nil {
			return err
		}
		var err error
		result, err = scanMetadata(tx.QueryRow(ctx, "SELECT "+metadataProjection+`
		   FROM lifecycle.management_metadata m CROSS JOIN control.lock_lifecycle_policy() p
		   WHERE m.creator_id=$1::text::uuid AND m.id=$2::text::uuid`, owner, id))
		return err
	})
	return result, err
}

func (d *directory) audit(ctx context.Context, principal, provider, event string) error {
	tx, err := d.pool.Begin(ctx)
	if err != nil {
		return ErrUnavailable
	}
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = tx.Rollback(closeCtx)
	}()
	if err = d.confirm(ctx, tx); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, "SET LOCAL synchronous_commit=on"); err != nil {
		return ErrUnavailable
	}
	if _, err = tx.Exec(ctx, `INSERT INTO audit.auth_events(principal_id,provider_id,event_type)
		VALUES (NULLIF($1::text,'')::uuid,$2,$3)`, principal, provider, event); err != nil {
		return ErrUnavailable
	}
	if err = tx.Commit(ctx); err != nil {
		return ErrUnavailable
	}
	return nil
}

func (d *directory) recordFederatedLogin(ctx context.Context, principal string, identity Identity) error {
	return d.write(ctx, func(tx pgx.Tx) error {
		if identity.DisplayName != "" {
			if _, err := tx.Exec(ctx, `UPDATE iam.principals SET display_name=$2
				WHERE id=$1::text::uuid AND enabled AND display_name IS DISTINCT FROM $2`, principal, identity.DisplayName); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `INSERT INTO audit.auth_events(principal_id,provider_id,event_type)
			VALUES ($1::text::uuid,$2,'auth.login_succeeded')`, principal, identity.Provider)
		return err
	})
}
