package main

import (
	"context"
	"log"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"sigilo/backend/migrations"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	dsn, err := os.ReadFile(os.Getenv("SIGILO_MIGRATION_DSN_FILE"))
	if err != nil || len(dsn) == 0 {
		log.Fatal("migration_config_unavailable")
	}
	config, err := pgx.ParseConfig(strings.TrimSpace(string(dsn)))
	if err != nil || config.TLSConfig == nil || config.TLSConfig.InsecureSkipVerify ||
		config.TLSConfig.ServerName == "" || config.TLSConfig.RootCAs == nil || len(config.Fallbacks) != 0 {
		log.Fatal("migration_requires_verified_tls")
	}
	conn, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		log.Fatal("migration_database_unavailable")
	}
	defer conn.Close(ctx)
	if err := migrations.Apply(ctx, conn); err != nil {
		log.Fatal("migration_failed")
	}
	log.Print("migrations_current")
}
