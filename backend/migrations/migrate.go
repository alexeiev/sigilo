package migrations

import (
	"bytes"
	"context"
	"crypto/sha256"
	"embed"
	"fmt"
	"io/fs"
	"time"

	"github.com/jackc/pgx/v5"
)

//go:embed *.sql
var files embed.FS

func Apply(ctx context.Context, conn *pgx.Conn) error {
	entries, err := fs.Glob(files, "*.sql")
	if err != nil {
		return err
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = tx.Rollback(cleanup)
	}()

	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", int64(0x536967696c6f)); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		CREATE SCHEMA IF NOT EXISTS control;
		CREATE TABLE IF NOT EXISTS control.schema_migrations (
			name text COLLATE "C" PRIMARY KEY,
			checksum bytea NOT NULL CHECK (octet_length(checksum) = 32),
			applied_at timestamptz NOT NULL DEFAULT clock_timestamp()
		);
		REVOKE ALL ON control.schema_migrations FROM PUBLIC;
	`); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, "SELECT name, checksum FROM control.schema_migrations ORDER BY name")
	if err != nil {
		return err
	}
	type appliedMigration struct {
		name     string
		checksum []byte
	}
	applied, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (appliedMigration, error) {
		var m appliedMigration
		err := row.Scan(&m.name, &m.checksum)
		return m, err
	})
	if err != nil {
		return err
	}
	if len(applied) > len(entries) {
		return fmt.Errorf("database has migrations unknown to this binary")
	}
	for i, filename := range entries {
		sql, err := files.ReadFile(filename)
		if err != nil {
			return err
		}
		checksum := sha256.Sum256(sql)
		if i < len(applied) {
			if applied[i].name != filename || !bytes.Equal(applied[i].checksum, checksum[:]) {
				return fmt.Errorf("migration history differs at %s", filename)
			}
			continue
		}
		if _, err := tx.Exec(ctx, string(sql)); err != nil {
			return fmt.Errorf("migration failed at %s: %w", filename, err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO control.schema_migrations (name, checksum) VALUES ($1, $2)", filename, checksum[:]); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}
