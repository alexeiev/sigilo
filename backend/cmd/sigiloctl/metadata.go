package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

// Only expose the fields defined by the metadata API.
type linkMetadata struct {
	ID         string `json:"id"`
	Status     string `json:"status"`
	CreatedAt  string `json:"created_at"`
	ExpiresAt  string `json:"expires_at"`
	TerminalAt string `json:"terminal_at,omitempty"`

	AccessPolicy  string `json:"access_policy"`
	PolicyVersion string `json:"policy_version"`
	MaximumViews  int    `json:"maximum_views"`
}

type linkPage struct {
	Items      []linkMetadata `json:"items"`
	NextCursor string         `json:"next_cursor,omitempty"`
}

type linkSummary struct {
	Created  int64 `json:"created"`
	Active   int64 `json:"active"`
	Consumed int64 `json:"consumed"`
	Expired  int64 `json:"expired"`
	Revoked  int64 `json:"revoked"`
}

func (a *api) readMetadata(ctx context.Context, path string, output io.Writer, page bool) error {
	raw, err := a.request(ctx, http.MethodGet, path, nil, http.StatusOK)
	if err != nil {
		return err
	}
	var value any = new(linkMetadata)
	switch {
	case page:
		value = new(linkPage)
	case path == secrets+"/summary":
		value = new(linkSummary)
	}
	if err := json.Unmarshal(raw, value); err != nil {
		return errors.New("invalid metadata response")
	}
	return json.NewEncoder(output).Encode(value)
}
