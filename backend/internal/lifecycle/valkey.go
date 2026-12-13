package lifecycle

import (
	"context"
	"crypto/tls"
	"net"
	"os"
	"strings"
	"time"

	valkey "github.com/valkey-io/valkey-go"
	"sigilo/backend/internal/operational"
	"sigilo/backend/internal/transport"
)

type Valkey struct {
	client valkey.Client
}

func OpenValkey(address, username, passwordFile, caFile, certFile, keyFile string) (*Valkey, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil || !operational.ValidPeer(host) || username == "" {
		return nil, ErrUnavailable
	}
	pass, err := os.ReadFile(passwordFile)
	if err != nil || strings.TrimSpace(string(pass)) == "" {
		return nil, ErrUnavailable
	}
	roots, err := transport.Trust(caFile)
	if err != nil {
		return nil, ErrUnavailable
	}
	clientCert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, ErrUnavailable
	}
	client, err := valkey.NewClient(valkey.ClientOption{
		InitAddress: []string{address}, Username: username, Password: strings.TrimSpace(string(pass)),
		TLSConfig:         &tls.Config{ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{clientCert}},
		ForceSingleClient: true, DisableRetry: true, DisableCache: true, DisableAutoPipelining: true,
		ConnWriteTimeout: 2 * time.Second,
	})
	if err != nil {
		return nil, ErrUnavailable
	}
	return &Valkey{client: client}, nil
}

func (v *Valkey) Close() { v.client.Close() }

func (v *Valkey) put(ctx context.Context, key string, data []byte, deadline time.Time) error {
	clock, err := v.client.Do(ctx, v.client.B().Time().Build()).ToArray()
	if err != nil || len(clock) != 2 {
		return ErrUnavailable
	}
	seconds, secErr := clock[0].AsInt64()
	microseconds, microErr := clock[1].AsInt64()
	if secErr != nil || microErr != nil || microseconds < 0 || microseconds >= 1_000_000 {
		return ErrUnavailable
	}
	now := time.Now()
	if now.Sub(time.Unix(seconds, microseconds*1000)).Abs() > operational.ClockError {
		return ErrUnavailable
	}
	deadline = deadline.Add(-operational.ClockError).Truncate(time.Millisecond)
	if !now.Before(deadline) {
		return ErrUnavailable
	}
	cmd := v.client.B().Set().Key(key).Value(string(data)).Nx().Pxat(deadline).Build()
	if err := v.client.Do(ctx, cmd).Error(); err != nil {
		return ErrUnavailable
	}
	return nil
}

func (v *Valkey) take(ctx context.Context, key string) ([]byte, error) {
	data, err := v.client.Do(ctx, v.client.B().Getdel().Key(key).Build()).AsBytes()
	if valkey.IsValkeyNil(err) {
		return nil, ErrGone
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	return data, nil
}

func (v *Valkey) discard(ctx context.Context, key string) {
	_ = v.client.Do(ctx, v.client.B().Del().Key(key).Build()).Error()
}

func (v *Valkey) Ready(ctx context.Context) error {
	if err := v.client.Do(ctx, v.client.B().Ping().Build()).Error(); err != nil {
		return ErrUnavailable
	}
	return nil
}
