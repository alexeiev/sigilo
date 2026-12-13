//go:build lifecycle_integration

package lifecycle

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"sigilo/backend/internal/operational"
	"sigilo/backend/internal/secretproto"
)

type dropCommitReply struct {
	remaining atomic.Int32
	armed     atomic.Bool
	dropped   atomic.Bool
}

func (f *dropCommitReply) TraceQueryStart(ctx context.Context, _ *pgx.Conn, query pgx.TraceQueryStartData) context.Context {
	if strings.EqualFold(query.SQL, "commit") && f.remaining.Add(-1) == 0 {
		f.armed.Store(true)
	}
	return ctx
}

func (*dropCommitReply) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

type faultConn struct {
	net.Conn
	drop *dropCommitReply
}

func (c faultConn) Read(buffer []byte) (int, error) {
	n, err := c.Conn.Read(buffer)
	if n > 0 && c.drop.armed.Swap(false) {
		c.drop.dropped.Store(true)
		_ = c.Conn.Close()
		return 0, io.ErrUnexpectedEOF
	}
	return n, err
}

func TestLostCommitAcknowledgment(t *testing.T) {
	lease, err := operational.Load(os.Getenv("SIGILO_CORE_LEASE_FILE"))
	if err != nil {
		t.Fatal("disposable fence unavailable")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	postgres, err := OpenPostgres(ctx, os.Getenv("SIGILO_CORE_DSN_FILE"), lease)
	if err != nil {
		t.Fatal("disposable PostgreSQL unavailable")
	}
	defer postgres.Close()
	valkey, err := OpenValkey(os.Getenv("SIGILO_VALKEY_ADDR"), "lifecycle", os.Getenv("SIGILO_VALKEY_PASSWORD_FILE"),
		os.Getenv("SIGILO_VALKEY_CA"), os.Getenv("SIGILO_VALKEY_CLIENT_CERT"), os.Getenv("SIGILO_VALKEY_CLIENT_KEY"))
	if err != nil {
		t.Fatal("disposable Valkey unavailable")
	}
	defer valkey.Close()

	const creator = "00000000-0000-4000-8000-000000000001"
	input := secretproto.Creation{
		AccessPolicy: "public",
		Envelope: secretproto.Envelope{
			Version: 1, Algorithm: "AES-256-GCM", Nonce: "ICEiIyQlJicoKSor", Ciphertext: "gVPBGQD3z9xDY9_a94cAc900LYMMBA",
		},
	}

	newFaultyService := func(t *testing.T, ordinal int32) (*Service, *dropCommitReply) {
		t.Helper()
		fault := new(dropCommitReply)
		fault.remaining.Store(ordinal)
		config := postgres.pool.Config()
		config.MaxConns = 1
		config.ConnConfig.Tracer = fault
		original := config.ConnConfig.DialFunc
		config.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := original(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return faultConn{conn, fault}, nil
		}
		pool, err := pgxpool.NewWithConfig(ctx, config)
		if err != nil {
			t.Fatal("cannot create disposable fault adapter")
		}
		t.Cleanup(pool.Close)
		return New(&Postgres{pool: pool, lease: lease}, valkey), fault
	}

	normal := New(postgres, valkey)
	t.Run("consumption commits but its caller cannot confirm", func(t *testing.T) {
		created, err := normal.Create(ctx, creator, input)
		if err != nil {
			t.Fatal("cannot create synthetic fixture")
		}
		faulty, fault := newFaultyService(t, 1)
		result, err := faulty.Consume(ctx, "", created.Token)
		if !errors.Is(err, ErrUnavailable) || result != (Delivery{}) || !fault.dropped.Load() {
			t.Fatal("consumption proceeded without its commit acknowledgment")
		}
		var status string
		err = postgres.pool.QueryRow(ctx, "SELECT state FROM lifecycle.secret_metadata WHERE id = $1::text::uuid", created.ID).Scan(&status)
		if err != nil || status != "consumed" {
			t.Fatal("primary did not retain the terminal commit")
		}
		if _, err := normal.Consume(ctx, "", created.Token); !errors.Is(err, ErrGone) {
			t.Fatal("retry reauthorized a terminal link")
		}
		key := (link{id: created.ID, generation: lease.Generation()}).key()
		if raw, err := valkey.take(ctx, key); err != nil || len(raw) == 0 {
			t.Fatal("the ambiguous request touched the payload before confirmation")
		}
	})

	t.Run("activation commits but its caller gets no capability", func(t *testing.T) {
		var previous int
		err := postgres.pool.QueryRow(ctx, "SELECT count(*) FROM lifecycle.secret_metadata WHERE state='active'").Scan(&previous)
		if err != nil {
			t.Fatal("cannot verify activation fixture")
		}
		faulty, fault := newFaultyService(t, 2)
		result, err := faulty.Create(ctx, creator, input)
		if !errors.Is(err, ErrUnavailable) || result != (Created{}) || !fault.dropped.Load() {
			t.Fatal("creation exposed a token with ambiguous activation")
		}
		var next int
		err = postgres.pool.QueryRow(ctx, "SELECT count(*) FROM lifecycle.secret_metadata WHERE state='active'").Scan(&next)
		if err != nil || next != previous+1 {
			t.Fatal("primary did not retain the activation")
		}
	})
}
