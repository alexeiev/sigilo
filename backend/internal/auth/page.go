package auth

import (
	"context"
	"encoding/json"
	"time"

	valkey "github.com/valkey-io/valkey-go"

	"sigilo/backend/internal/operational"
	"sigilo/backend/internal/secretproto"
)

type Page[T any] struct {
	Items []T    `json:"items"`
	Next  string `json:"next_cursor,omitempty"`
}

type Bookmark struct {
	At time.Time
	ID string
}

type pageTicket struct {
	Owner, Credential, Filter string
	Position                  Bookmark
	ExpiresAt                 time.Time
}

func (b Bookmark) dbTime() *time.Time {
	if b.At.IsZero() {
		return nil
	}
	return &b.At
}

func (s *Service) bookmark(ctx context.Context, session Session, filter, cursor string, limit int) (Bookmark, error) {
	if limit < 1 || limit > 100 {
		return Bookmark{}, secretproto.ErrInvalid
	}
	if cursor == "" {
		return Bookmark{}, nil
	}
	if !validToken(cursor) {
		return Bookmark{}, secretproto.ErrInvalid
	}
	now, err := s.store.lease.Check()
	if err != nil {
		return Bookmark{}, ErrUnavailable
	}
	raw, err := s.store.client.Do(ctx, s.store.client.B().Get().Key(s.store.key("page", cursor)).Build()).AsBytes()
	if valkey.IsValkeyNil(err) {
		return Bookmark{}, secretproto.ErrInvalid
	}
	if err != nil || len(raw) > 1024 {
		return Bookmark{}, ErrUnavailable
	}
	var record pageTicket
	if json.Unmarshal(raw, &record) != nil || record.Owner != session.PrincipalID ||
		record.Credential != session.API.Kind+":"+session.API.TokenID ||
		record.Filter != filter || !secretproto.ValidID(record.Position.ID) ||
		record.Position.At.IsZero() || !now.Add(operational.ClockError).Before(record.ExpiresAt) {
		return Bookmark{}, secretproto.ErrInvalid
	}
	return record.Position, nil
}

func finishPage[T any](ctx context.Context, s *Service, session Session, filter string, limit int, items []T, position func(T) Bookmark) (Page[T], error) {
	if items == nil {
		items = []T{}
	}
	if len(items) <= limit {
		return Page[T]{Items: items}, nil
	}
	now, err := s.store.lease.Check()
	if err != nil {
		return Page[T]{}, ErrUnavailable
	}
	deadline := now.Add(5 * time.Minute)
	if session.ExpiresAt.Before(deadline) {
		deadline = session.ExpiresAt
	}
	record := pageTicket{
		Owner: session.PrincipalID, Credential: session.API.Kind + ":" + session.API.TokenID,
		Filter: filter, Position: position(items[limit-1]), ExpiresAt: deadline,
	}
	token, _ := secretproto.NewToken()
	if err = s.store.save(ctx, s.store.key("page", token), record, deadline); err != nil {
		return Page[T]{}, err
	}
	return Page[T]{Items: items[:limit], Next: token}, nil
}
