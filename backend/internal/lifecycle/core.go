package lifecycle

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"sigilo/backend/internal/secretproto"
)

var (
	ErrDenied      = errors.New("operation forbidden")
	ErrGone        = errors.New("secret unavailable")
	ErrUnavailable = errors.New("security dependency unavailable")
)

type link struct {
	id, generation, creator, state, access string
	epoch, version                         int64
	created, expires                       time.Time
}

func (l link) key() string { return "secret:" + l.generation + ":" + l.id }

type repository interface {
	reserve(context.Context, string, string, [32]byte, secretproto.Creation) (link, error)
	activate(context.Context, link) error
	authorize(context.Context, string, [32]byte) (link, error)
	revoke(context.Context, string, string) (link, error)
	reconcile(context.Context) ([]link, error)
	permit(context.Context, time.Time) error
}

type payloadStore interface {
	put(context.Context, string, []byte, time.Time) error
	take(context.Context, string) ([]byte, error)
	discard(context.Context, string)
}

type Service struct {
	repo   repository
	values payloadStore
}

func New(repo *Postgres, values *Valkey) *Service { return &Service{repo: repo, values: values} }

type Created struct {
	ID           string    `json:"id"`
	Token        string    `json:"consumption_token"`
	ExpiresAt    time.Time `json:"expires_at"`
	TTLSeconds   int       `json:"ttl_seconds"`
	Status       string    `json:"status"`
	MaximumViews int       `json:"maximum_views"`
}

type Delivery struct {
	Envelope   secretproto.Envelope `json:"envelope"`
	Generation string               `json:"generation"`
	ExpiresAt  time.Time            `json:"expires_at"`
}

func (s *Service) Create(ctx context.Context, actor string, input secretproto.Creation) (Created, error) {
	if !secretproto.ValidID(actor) {
		return Created{}, ErrDenied
	}
	if err := input.Envelope.Validate(secretproto.MaxPlaintext); err != nil {
		return Created{}, err
	}
	token, digest := secretproto.NewToken()
	row, err := s.repo.reserve(ctx, actor, secretproto.NewID(), digest, input)
	if err != nil {
		return Created{}, err
	}
	data, err := json.Marshal(input.Envelope)
	if err != nil {
		return Created{}, ErrUnavailable
	}
	if err = s.repo.permit(ctx, row.expires); err != nil {
		return Created{}, ErrUnavailable
	}
	if err = s.values.put(ctx, row.key(), data, row.expires); err != nil {
		return Created{}, ErrUnavailable
	}
	if err = s.repo.activate(ctx, row); err != nil {
		// Ambiguous activation cannot produce a token. The absolute cache TTL still applies.
		return Created{}, err
	}
	if err = s.repo.permit(ctx, row.expires); err != nil {
		return Created{}, ErrUnavailable
	}
	return Created{
		ID: row.id, Token: token, ExpiresAt: row.expires,
		TTLSeconds: int(row.expires.Sub(row.created).Seconds()), Status: "active", MaximumViews: 1,
	}, nil
}

func (s *Service) Consume(ctx context.Context, actor, token string) (Delivery, error) {
	digest, err := secretproto.TokenDigest(token)
	if err != nil {
		return Delivery{}, err
	}
	row, err := s.repo.authorize(ctx, actor, digest)
	if err != nil {
		if errors.Is(err, ErrGone) && row.id != "" {
			// The repository returns a cleanup key only after a confirmed expiry or invalidation.
			s.values.discard(ctx, row.key())
		}
		return Delivery{}, err
	}
	// Only the request that confirmed the original terminal transition reaches the cache.
	if err = s.repo.permit(ctx, row.expires); err != nil {
		return Delivery{}, err
	}
	raw, err := s.values.take(ctx, row.key())
	if err != nil {
		return Delivery{}, err
	}
	envelope, err := secretproto.DecodeEnvelope(raw)
	if err != nil {
		return Delivery{}, ErrUnavailable
	}
	return Delivery{Envelope: envelope, Generation: row.generation, ExpiresAt: row.expires}, nil
}

func (s *Service) CheckRelease(ctx context.Context, deadline time.Time) error {
	return s.repo.permit(ctx, deadline)
}

func (s *Service) Revoke(ctx context.Context, actor, id string) error {
	if !secretproto.ValidID(actor) {
		return ErrDenied
	}
	if !secretproto.ValidID(id) {
		return secretproto.ErrInvalid
	}
	row, err := s.repo.revoke(ctx, actor, id)
	if err == nil && row.id != "" {
		s.values.discard(ctx, row.key())
	}
	return err
}

func (s *Service) Reconcile(ctx context.Context) error {
	rows, err := s.repo.reconcile(ctx)
	if err != nil {
		return err
	}
	for _, row := range rows {
		s.values.discard(ctx, row.key())
	}
	return nil
}
