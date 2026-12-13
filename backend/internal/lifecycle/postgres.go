package lifecycle

import (
	"context"
	"errors"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"sigilo/backend/internal/apiauth"
	"sigilo/backend/internal/operational"
	"sigilo/backend/internal/secretproto"
)

type Postgres struct {
	pool  *pgxpool.Pool
	lease *operational.Lease
}

type policy struct {
	generation                           string
	version, epoch                       int64
	ttlMin, ttlDefault, ttlMax, maxBytes int
	customTTL, publicEnabled             bool
}

type grants struct {
	create, revoke, revokeAny, recipient bool
	until                                time.Time
}

func OpenPostgres(ctx context.Context, dsnFile string, lease *operational.Lease) (*Postgres, error) {
	raw, err := os.ReadFile(dsnFile)
	if err != nil {
		return nil, ErrUnavailable
	}
	config, err := pgxpool.ParseConfig(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, ErrUnavailable
	}
	tls := config.ConnConfig.TLSConfig
	if tls == nil || tls.InsecureSkipVerify || tls.ServerName == "" || tls.RootCAs == nil ||
		len(config.ConnConfig.Fallbacks) != 0 || !operational.ValidPeer(config.ConnConfig.Host) {
		return nil, ErrUnavailable
	}
	config.MaxConns = 12
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, ErrUnavailable
	}
	return &Postgres{pool: pool, lease: lease}, nil
}

func (p *Postgres) Close() { p.pool.Close() }

type queryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func (p *Postgres) primaryTime(ctx context.Context, db queryer) (time.Time, error) {
	var recovery, fsync, synchronousPeers bool
	var started, current time.Time
	err := db.QueryRow(ctx, `SELECT pg_is_in_recovery(), current_setting('fsync') = 'on',
		current_setting('synchronous_standby_names') <> '', pg_postmaster_start_time(), clock_timestamp()`).
		Scan(&recovery, &fsync, &synchronousPeers, &started, &current)
	now, leaseErr := p.lease.Check()
	if err != nil || leaseErr != nil {
		return time.Time{}, ErrUnavailable
	}
	if recovery || !fsync || synchronousPeers || !started.Equal(p.lease.PrimaryStartedAt()) ||
		now.Sub(current).Abs() > operational.ClockError {
		p.lease.Invalidate()
		return time.Time{}, ErrUnavailable
	}
	return current.UTC(), nil
}

func (p *Postgres) fence(ctx context.Context, db queryer) (policy, error) {
	var pol policy
	err := db.QueryRow(ctx, `SELECT generation::text, version, ttl_min_seconds, ttl_default_seconds,
		ttl_max_seconds, custom_ttl_enabled, max_plaintext_bytes, public_enabled, public_epoch
		FROM control.lock_lifecycle_policy()`).Scan(&pol.generation, &pol.version, &pol.ttlMin, &pol.ttlDefault,
		&pol.ttlMax, &pol.customTTL, &pol.maxBytes, &pol.publicEnabled, &pol.epoch)
	if err != nil {
		return policy{}, ErrUnavailable
	}
	if pol.generation != p.lease.Generation() {
		p.lease.Invalidate()
		return policy{}, ErrUnavailable
	}
	return pol, nil
}

func (p *Postgres) run(ctx context.Context, fn func(pgx.Tx, policy) error) error {
	if _, err := p.lease.Check(); err != nil {
		return ErrUnavailable
	}
	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return ErrUnavailable
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = tx.Rollback(cleanup)
	}()
	if _, err = tx.Exec(ctx, "SET LOCAL synchronous_commit = on; SET LOCAL lock_timeout = '2s'"); err != nil {
		return ErrUnavailable
	}
	if _, err = p.primaryTime(ctx, tx); err != nil {
		return ErrUnavailable
	}
	pol, err := p.fence(ctx, tx)
	if err != nil {
		return ErrUnavailable
	}
	if err = fn(tx, pol); err != nil {
		switch {
		case errors.Is(err, ErrDenied), errors.Is(err, ErrGone), errors.Is(err, secretproto.ErrInvalid), errors.Is(err, secretproto.ErrOversize):
			return err
		default:
			return ErrUnavailable
		}
	}
	// A positive result is confined to this connection and this request.
	if _, err = p.primaryTime(ctx, tx); err != nil || tx.Commit(ctx) != nil {
		return ErrUnavailable
	}
	return nil
}

// clock advances a metadata-only floor after the target row lock. It cannot
// regress across service processes sharing this primary and generation.
func (p *Postgres) clock(ctx context.Context, tx pgx.Tx, generation string) (time.Time, time.Time, error) {
	if _, err := tx.Exec(ctx, `INSERT INTO control.clock_floor (generation, watermark)
		VALUES ($1::text::uuid, clock_timestamp()) ON CONFLICT (generation) DO NOTHING`, generation); err != nil {
		return time.Time{}, time.Time{}, err
	}
	var floor time.Time
	err := tx.QueryRow(ctx, `SELECT watermark FROM control.clock_floor WHERE generation = $1::text::uuid FOR UPDATE`, generation).Scan(&floor)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	raw, err := p.primaryTime(ctx, tx)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	safe := raw.Add(operational.ClockError)
	if floor.After(safe) {
		safe = floor
	}
	_, err = tx.Exec(ctx, `UPDATE control.clock_floor SET watermark = $2 WHERE generation = $1::text::uuid`, generation, safe)
	return raw, safe.UTC(), err
}

func readGrants(ctx context.Context, tx pgx.Tx, actor string) (grants, error) {
	var g grants
	if actor == "" {
		return g, nil
	}
	if !secretproto.ValidID(actor) {
		return g, ErrDenied
	}
	err := tx.QueryRow(ctx, `SELECT
		COALESCE(bool_or(g.capability = 'create'), false),
		COALESCE(bool_or(g.capability = 'revoke'), false),
		COALESCE(bool_or(g.capability = 'revoke_any'), false),
		COALESCE(bool_or(g.capability = 'recipient' AND p.kind = 'human'), false)
		FROM iam.principals p JOIN iam.principal_grants g ON g.principal_id = p.id WHERE p.enabled AND p.id = $1::text::uuid`, actor).
		Scan(&g.create, &g.revoke, &g.revokeAny, &g.recipient)
	return g, err
}

func operationGrants(ctx context.Context, tx pgx.Tx, actor, scope string) (grants, error) {
	g, err := readGrants(ctx, tx, actor)
	if err != nil {
		return g, err
	}
	credential := apiauth.FromContext(ctx)
	g.until, err = apiauth.Check(ctx, tx, actor, scope, credential)
	if errors.Is(err, apiauth.ErrDenied) {
		err = ErrDenied
	}
	if credential.Kind != "" {
		g.revokeAny = false
	}
	return g, err
}

func (g grants) valid(at time.Time) bool {
	return g.until.IsZero() || at.Before(g.until)
}

const columns = "id::text, generation::text, creator_id::text, state, access_policy, COALESCE(public_epoch, 0), policy_version, created_at, expires_at"

func scanLink(row pgx.Row) (link, error) {
	var l link
	err := row.Scan(&l.id, &l.generation, &l.creator, &l.state, &l.access, &l.epoch, &l.version, &l.created, &l.expires)
	l.created, l.expires = l.created.UTC(), l.expires.UTC()
	return l, err
}

func (p *Postgres) reserve(ctx context.Context, actor, id string, digest [32]byte, input secretproto.Creation) (link, error) {
	var result link
	err := p.run(ctx, func(tx pgx.Tx, pol policy) error {
		g, err := operationGrants(ctx, tx, actor, apiauth.Create)
		if err != nil {
			return err
		}
		if !g.create || (input.AccessPolicy == "public" && !pol.publicEnabled) {
			return ErrDenied
		}
		if input.AccessPolicy != "public" && input.AccessPolicy != "authenticated" {
			return secretproto.ErrInvalid
		}
		if err = input.Envelope.Validate(pol.maxBytes); err != nil {
			return err
		}
		ttl := pol.ttlDefault
		if input.TTLSeconds != nil {
			ttl = *input.TTLSeconds
			if !pol.customTTL || ttl < pol.ttlMin || ttl > pol.ttlMax {
				return secretproto.ErrInvalid
			}
		}
		raw, safe, err := p.clock(ctx, tx, pol.generation)
		if err != nil {
			return err
		}
		if !g.valid(safe) {
			return ErrDenied
		}
		var epoch int64
		if input.AccessPolicy == "public" {
			epoch = pol.epoch
		}
		expires := raw.Add(time.Duration(ttl) * time.Second)
		if !safe.Before(expires) {
			return ErrUnavailable
		}
		result, err = scanLink(tx.QueryRow(ctx, `INSERT INTO lifecycle.secret_metadata
			(id, creator_id, generation, token_digest, crypto_version, access_policy, public_epoch, policy_version, created_at, expires_at)
			VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4, 1, $5, NULLIF($6::bigint,0), $7, $8, $9)
			RETURNING `+columns, id, actor, pol.generation, digest[:], input.AccessPolicy, epoch, pol.version, raw, expires))
		return err
	})
	return result, err
}

func (p *Postgres) activate(ctx context.Context, reservation link) error {
	return p.run(ctx, func(tx pgx.Tx, pol policy) error {
		g, err := operationGrants(ctx, tx, reservation.creator, apiauth.Create)
		if err != nil {
			return err
		}
		row, err := scanLink(tx.QueryRow(ctx, "SELECT "+columns+" FROM lifecycle.secret_metadata WHERE id = $1::text::uuid FOR UPDATE", reservation.id))
		if err != nil {
			return err
		}
		_, safe, err := p.clock(ctx, tx, pol.generation)
		if err != nil {
			return err
		}
		if !g.valid(safe) {
			return ErrDenied
		}
		if !g.create || row.state != "pending" || pol.version != row.version || invalidReason(row, pol, safe) != "" {
			return ErrUnavailable
		}
		return transition(ctx, tx, row, "active", "activated", row.creator, safe)
	})
}

func (p *Postgres) authorize(ctx context.Context, actor string, digest [32]byte) (link, error) {
	var winner, cleanup link
	err := p.run(ctx, func(tx pgx.Tx, pol policy) error {
		g, err := operationGrants(ctx, tx, actor, apiauth.Consume)
		if err != nil {
			return err
		}
		row, err := scanLink(tx.QueryRow(ctx, "SELECT "+columns+
			" FROM lifecycle.secret_metadata WHERE generation = $1::text::uuid AND token_digest = $2 FOR UPDATE", pol.generation, digest[:]))
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && row.state != "active") {
			return nil
		}
		if err != nil {
			return err
		}
		_, safe, err := p.clock(ctx, tx, pol.generation)
		if err != nil {
			return err
		}
		if !g.valid(safe) {
			return ErrDenied
		}
		if reason := invalidReason(row, pol, safe); reason != "" {
			if err = terminal(ctx, tx, row, reason, "", safe); err == nil {
				cleanup = row
			}
			return err
		}
		if row.access == "authenticated" && !g.recipient {
			return nil
		}
		if err = transition(ctx, tx, row, "consumed", "consume_authorized", actor, safe); err != nil {
			return err
		}
		winner = row
		return nil
	})
	if err == nil && winner.id == "" {
		return cleanup, ErrGone
	}
	return winner, err
}

func (p *Postgres) revoke(ctx context.Context, actor, id string) (link, error) {
	var cleanup link
	err := p.run(ctx, func(tx pgx.Tx, pol policy) error {
		g, err := operationGrants(ctx, tx, actor, apiauth.Revoke)
		if err != nil {
			return err
		}
		row, err := scanLink(tx.QueryRow(ctx, "SELECT "+columns+
			" FROM lifecycle.secret_metadata WHERE id = $1::text::uuid AND activated_at IS NOT NULL FOR UPDATE", id))
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && !g.revokeAny && !(g.revoke && row.creator == actor)) {
			return ErrGone
		}
		if err != nil || row.state != "active" {
			return err
		}
		_, safe, err := p.clock(ctx, tx, pol.generation)
		if err != nil {
			return err
		}
		if !g.valid(safe) {
			return ErrDenied
		}
		reason := invalidReason(row, pol, safe)
		if reason == "" {
			reason = "creator_revoke"
		}
		if err = terminal(ctx, tx, row, reason, actor, safe); err == nil {
			cleanup = row
		}
		return err
	})
	return cleanup, err
}

func (p *Postgres) reconcile(ctx context.Context) ([]link, error) {
	var cleanup []link
	err := p.run(ctx, func(tx pgx.Tx, pol policy) error {
		rows, err := tx.Query(ctx, "SELECT "+columns+` FROM lifecycle.secret_metadata
			WHERE state IN ('pending','active') AND
			(expires_at <= clock_timestamp() + interval '250 milliseconds' OR generation <> $1::text::uuid
			OR (access_policy = 'public' AND (NOT $2::boolean OR public_epoch <> $3))
			OR (state = 'pending' AND created_at <= clock_timestamp() - interval '20 seconds'))
			ORDER BY expires_at, id LIMIT 32 FOR UPDATE SKIP LOCKED`, pol.generation, pol.publicEnabled, pol.epoch)
		if err != nil {
			return err
		}
		candidates, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (link, error) { return scanLink(row) })
		if err != nil || len(candidates) == 0 {
			return err
		}
		_, safe, err := p.clock(ctx, tx, pol.generation)
		if err != nil {
			return err
		}
		for _, row := range candidates {
			reason := invalidReason(row, pol, safe)
			if reason == "" && row.state == "pending" && !safe.Before(row.created.Add(20*time.Second)) {
				reason = "pending_abandoned"
			}
			if reason != "" {
				if err = terminal(ctx, tx, row, reason, "", safe); err != nil {
					return err
				}
				cleanup = append(cleanup, row)
			}
		}
		return nil
	})
	return cleanup, err
}

func (p *Postgres) permit(ctx context.Context, deadline time.Time) error {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return ErrUnavailable
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = tx.Rollback(cleanup)
	}()
	pol, err := p.fence(ctx, tx)
	if err != nil {
		return err
	}
	raw, err := p.primaryTime(ctx, tx)
	if err != nil {
		return err
	}
	var floor time.Time
	err = tx.QueryRow(ctx, `SELECT watermark FROM control.clock_floor WHERE generation = $1::text::uuid`, pol.generation).Scan(&floor)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return ErrUnavailable
	}
	if !raw.Add(operational.ClockError).Before(deadline) || !floor.Before(deadline) {
		return ErrGone
	}
	return nil
}

func invalidReason(row link, pol policy, now time.Time) string {
	switch {
	case row.generation != pol.generation:
		return "generation_cut"
	case row.access == "public" && (!pol.publicEnabled || row.epoch != pol.epoch):
		return "disabled_public"
	case !now.Before(row.expires):
		return "deadline"
	default:
		return ""
	}
}

func terminal(ctx context.Context, tx pgx.Tx, row link, reason, actor string, at time.Time) error {
	state := "revoked"
	if reason == "deadline" {
		state = "expired"
	}
	return transition(ctx, tx, row, state, reason, actor, at)
}

func transition(ctx context.Context, tx pgx.Tx, row link, state, reason, actor string, at time.Time) error {
	kind := "secret." + state
	var err error
	var affected int64
	if state == "active" {
		kind = "secret.created"
		tag, execErr := tx.Exec(ctx, `UPDATE lifecycle.secret_metadata SET state = $1, activated_at = $2
			WHERE id = $3::text::uuid AND state = $4`, state, at, row.id, row.state)
		affected, err = tag.RowsAffected(), execErr
	} else {
		if state == "consumed" {
			kind = "secret.consume_authorized"
		}
		tag, execErr := tx.Exec(ctx, `UPDATE lifecycle.secret_metadata SET state = $1, terminal_at = $2, terminal_reason = $3
			WHERE id = $4::text::uuid AND state = $5`, state, at, reason, row.id, row.state)
		affected, err = tag.RowsAffected(), execErr
	}
	if err != nil || affected != 1 {
		return ErrUnavailable
	}
	operation := secretproto.NewID()
	if _, err = tx.Exec(ctx, `INSERT INTO control.durability_receipts (operation_id, generation, kind, occurred_at)
		VALUES ($1::text::uuid,$2::text::uuid,$3,clock_timestamp())`, operation, row.generation, kind); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO audit.events (operation_id, occurred_at, actor_id, secret_id, kind, policy_version, reason)
		VALUES ($1::text::uuid,clock_timestamp(),NULLIF($2::text,'')::uuid,$3::text::uuid,$4,$5,$6)`,
		operation, actor, row.id, kind, row.version, reason)
	return err
}
