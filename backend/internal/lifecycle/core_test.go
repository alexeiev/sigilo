package lifecycle

import (
	"context"
	"errors"
	"testing"
	"time"

	"sigilo/backend/internal/secretproto"
)

type scriptedRepository struct {
	repository
	result       link
	authorizeErr error
	permitErr    error
}

func (r scriptedRepository) authorize(context.Context, string, [32]byte) (link, error) {
	return r.result, r.authorizeErr
}

func (r scriptedRepository) permit(context.Context, time.Time) error { return r.permitErr }

type countedCache struct {
	payloadStore
	takes, discards int
}

func (v *countedCache) take(context.Context, string) ([]byte, error) {
	v.takes++
	return nil, ErrGone
}

func (v *countedCache) discard(context.Context, string) { v.discards++ }

func TestConsumeRequiresConfirmedAuthorizationBeforeCache(t *testing.T) {
	token, _ := secretproto.NewToken()
	candidate := link{id: secretproto.NewID(), generation: secretproto.NewID(), expires: time.Now().Add(time.Minute)}
	for _, tt := range []struct {
		name                    string
		authorizeErr, permitErr error
		want                    error
	}{
		{"ambiguous commit with an otherwise valid receipt", ErrUnavailable, nil, ErrUnavailable},
		{"authorization rejected", ErrGone, nil, ErrGone},
		{"fence closed after commit", nil, ErrUnavailable, ErrUnavailable},
		{"expired after commit", nil, ErrGone, ErrGone},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cache := new(countedCache)
			found := candidate
			if errors.Is(tt.authorizeErr, ErrGone) {
				found = link{}
			}
			service := Service{
				repo:   scriptedRepository{result: found, authorizeErr: tt.authorizeErr, permitErr: tt.permitErr},
				values: cache,
			}
			delivery, err := service.Consume(t.Context(), "", token)
			if !errors.Is(err, tt.want) || cache.takes != 0 || cache.discards != 0 || delivery != (Delivery{}) {
				t.Fatal("refused authorization reached the cache or released data")
			}
		})
	}
}

func TestConsumeOnlyDeletesOnConfirmedInvalidation(t *testing.T) {
	token, _ := secretproto.NewToken()
	cache := new(countedCache)
	service := Service{
		repo:   scriptedRepository{result: link{id: secretproto.NewID(), generation: secretproto.NewID()}, authorizeErr: ErrGone},
		values: cache,
	}
	delivery, err := service.Consume(t.Context(), "", token)
	if !errors.Is(err, ErrGone) || cache.takes != 0 || cache.discards != 1 || delivery != (Delivery{}) {
		t.Fatal("terminal invalidation did not use deletion without reading the payload")
	}
}
