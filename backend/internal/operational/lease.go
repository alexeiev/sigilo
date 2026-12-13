package operational

import (
	"crypto/sha256"
	"errors"
	"os"
	"sync/atomic"
	"time"

	"sigilo/backend/internal/secretproto"
)

const ClockError = 250 * time.Millisecond

var ErrClosed = errors.New("operational fence closed")

type Grant struct {
	Generation       string    `json:"generation"`
	PrimaryStartedAt time.Time `json:"primary_started_at"`
	NotAfter         time.Time `json:"not_after"`
}

type Lease struct {
	grant  Grant
	path   string
	digest [32]byte
	anchor time.Time
	closed atomic.Bool
}

func Load(path string) (*Lease, error) {
	file, err := os.Stat(path)
	if err != nil || !file.Mode().IsRegular() || file.Mode().Perm()&0o022 != 0 || file.Size() > 4096 {
		return nil, ErrClosed
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, ErrClosed
	}
	var grant Grant
	now := time.Now()
	if secretproto.DecodeObject(raw, &grant, "generation", "primary_started_at", "not_after") != nil ||
		!secretproto.ValidID(grant.Generation) || grant.PrimaryStartedAt.IsZero() ||
		grant.PrimaryStartedAt.After(now.Add(ClockError)) || !grant.NotAfter.After(now.Add(ClockError)) ||
		grant.NotAfter.After(now.Add(15*time.Minute)) {
		return nil, ErrClosed
	}
	return &Lease{grant: grant, path: path, digest: sha256.Sum256(raw), anchor: now}, nil
}

func (l *Lease) Invalidate() { l.closed.Store(true) }

func (l *Lease) Generation() string          { return l.grant.Generation }
func (l *Lease) PrimaryStartedAt() time.Time { return l.grant.PrimaryStartedAt }

func (l *Lease) Check() (time.Time, error) {
	if l.closed.Load() {
		return time.Time{}, ErrClosed
	}
	stat, err := os.Stat(l.path)
	if err != nil || !stat.Mode().IsRegular() || stat.Mode().Perm()&0o022 != 0 || stat.Size() > 4096 {
		l.closed.Store(true)
		return time.Time{}, ErrClosed
	}
	raw, err := os.ReadFile(l.path)
	now := time.Now()
	// Compare wall time with the original wall sample advanced by monotonic elapsed time.
	projected := l.anchor.Add(now.Sub(l.anchor)).Round(0)
	if err != nil || sha256.Sum256(raw) != l.digest || now.Round(0).Sub(projected).Abs() > ClockError ||
		!projected.Add(ClockError).Before(l.grant.NotAfter) || l.closed.Load() {
		l.closed.Store(true)
		return time.Time{}, ErrClosed
	}
	return projected.UTC(), nil
}
