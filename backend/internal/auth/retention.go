package auth

import (
	"context"

	"github.com/jackc/pgx/v5"
)

func (s *Service) PurgeAudit(ctx context.Context) error {
	return s.directory.write(ctx, func(tx pgx.Tx) error {
		var removed int
		return tx.QueryRow(ctx, "SELECT audit.purge_expired()").Scan(&removed)
	})
}
