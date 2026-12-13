package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"sigilo/backend/internal/apiauth"
	"sigilo/backend/internal/auth"
	"sigilo/backend/internal/httpapi"
	"sigilo/backend/internal/lifecycle"
	"sigilo/backend/internal/operational"
	"sigilo/backend/internal/secretproto"
)

const ConsumePath = "/api/v1/secrets/consume"

type lifecycleProxy struct {
	client                       *http.Client
	internalOrigin, publicOrigin string
	lease                        *operational.Lease
}

func (h *Handler) EnablePublicConsumption(client *http.Client, internalOrigin, publicOrigin string, lease *operational.Lease) {
	h.proxy = &lifecycleProxy{client, internalOrigin, publicOrigin, lease}
	h.consume = h.consumeSecret
}

func (h *Handler) SetFederation(service *auth.Service) {
	h.federation = service
}

func (h *Handler) lifecycleSession(r *http.Request, required bool, scope string) (auth.Session, error) {
	if h.federation != nil {
		session, err := h.federation.Authorize(r, true, required, scope)
		if err == nil && session.PrincipalID != "" {
			_, err = h.federation.Principal(r.Context(), session)
		}
		return session, err
	}
	if required {
		return auth.Session{}, lifecycle.ErrUnavailable
	}
	origin := r.Header.Values("Origin")
	if len(origin) > 1 || (len(origin) == 1 && origin[0] != h.proxy.publicOrigin) ||
		r.Header.Get("Sec-Fetch-Site") == "cross-site" || len(r.Header.Values("Cookie")) != 0 ||
		len(r.Header.Values("Authorization")) != 0 {
		return auth.Session{}, lifecycle.ErrDenied
	}
	return auth.Session{}, nil
}

func (h *Handler) consumeSecret(w http.ResponseWriter, r *http.Request) {
	session, err := h.lifecycleSession(r, false, apiauth.Consume)
	if err != nil {
		apiError(w, err)
		return
	}
	if !h.allowPrincipal(w, r, "consume", session) {
		return
	}
	input, err := secretproto.DecodeConsumption(r)
	if err == nil {
		_, err = secretproto.TokenDigest(input.Token)
	}
	if err != nil {
		httpapi.WriteError(w, err)
		return
	}
	body, err := h.proxy.send(r.Context(), http.MethodPost, httpapi.InternalSecrets+"/consume", session, input, http.StatusOK)
	if err != nil {
		httpapi.WriteError(w, err)
		return
	}
	var delivery lifecycle.Delivery
	if secretproto.DecodeObject(body, &delivery, "envelope", "generation", "expires_at") != nil ||
		delivery.Envelope.Validate(secretproto.MaxPlaintext) != nil || delivery.Generation != h.proxy.lease.Generation() {
		httpapi.WriteError(w, lifecycle.ErrUnavailable)
		return
	}
	h.proxy.write(w, http.StatusOK, delivery.Envelope, delivery.ExpiresAt, session)
}

func (h *Handler) createSecret(w http.ResponseWriter, r *http.Request) {
	session, err := h.lifecycleSession(r, true, apiauth.Create)
	if err != nil {
		apiError(w, err)
		return
	}
	if !h.allowPrincipal(w, r, "create", session) {
		return
	}
	input, err := secretproto.DecodeCreation(r)
	if err != nil {
		httpapi.WriteError(w, err)
		return
	}
	body, err := h.proxy.send(r.Context(), http.MethodPost, httpapi.InternalSecrets, session, input, http.StatusCreated)
	if err != nil {
		httpapi.WriteError(w, err)
		return
	}
	var created lifecycle.Created
	if secretproto.DecodeObject(body, &created, "id", "consumption_token", "expires_at", "ttl_seconds", "status", "maximum_views") != nil ||
		!secretproto.ValidID(created.ID) || created.Status != "active" || created.MaximumViews != 1 {
		httpapi.WriteError(w, lifecycle.ErrUnavailable)
		return
	}
	if _, err = secretproto.TokenDigest(created.Token); err != nil {
		httpapi.WriteError(w, lifecycle.ErrUnavailable)
		return
	}
	response := struct {
		lifecycle.Created
		URL string `json:"url"`
	}{created, h.proxy.publicOrigin + "/s"}
	h.proxy.write(w, http.StatusCreated, response, created.ExpiresAt, session)
}

func (h *Handler) revokeSecret(w http.ResponseWriter, r *http.Request, id string) {
	session, err := h.lifecycleSession(r, true, apiauth.Revoke)
	if err != nil {
		apiError(w, err)
		return
	}
	if _, err := h.proxy.send(r.Context(), http.MethodDelete, httpapi.InternalSecrets+"/"+id, session, nil, http.StatusNoContent); err != nil {
		httpapi.WriteError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (p *lifecycleProxy) send(ctx context.Context, method, path string, session auth.Session, input any, expected int) ([]byte, error) {
	if _, err := p.lease.Check(); err != nil {
		return nil, lifecycle.ErrUnavailable
	}
	if !session.ExpiresAt.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, session.ExpiresAt.Add(-operational.ClockError))
		defer cancel()
	}
	var reader io.Reader
	if input != nil {
		data, err := json.Marshal(input)
		if err != nil {
			return nil, lifecycle.ErrUnavailable
		}
		reader = bytes.NewReader(data)
	}
	if session.API.Kind != "" {
		path = httpapi.InternalAPISecrets + strings.TrimPrefix(path, httpapi.InternalSecrets)
	}
	// Construct a new request rather than forwarding credentials or identity headers.
	req, err := http.NewRequestWithContext(ctx, method, p.internalOrigin+path, reader)
	if err != nil {
		return nil, lifecycle.ErrUnavailable
	}
	req.GetBody = nil
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if session.PrincipalID != "" {
		req.Header.Set("X-Sigilo-Principal", session.PrincipalID)
	}
	if session.API.Kind != "" {
		req.Header.Set("X-Sigilo-API-Kind", session.API.Kind)
		req.Header.Set("X-Sigilo-API-Until", session.API.Until.UTC().Format(time.RFC3339Nano))
		if session.API.Kind == apiauth.PAT {
			req.Header.Set("X-Sigilo-PAT-ID", session.API.TokenID)
		}
	}
	response, err := p.client.Do(req)
	if err != nil {
		return nil, lifecycle.ErrUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode != expected {
		switch response.StatusCode {
		case http.StatusNotFound:
			return nil, lifecycle.ErrGone
		case http.StatusForbidden:
			return nil, lifecycle.ErrDenied
		case http.StatusBadRequest:
			return nil, secretproto.ErrInvalid
		case http.StatusRequestEntityTooLarge:
			return nil, secretproto.ErrOversize
		default:
			return nil, lifecycle.ErrUnavailable
		}
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, secretproto.CreateLimit+1))
	if err != nil || len(body) > secretproto.CreateLimit {
		return nil, lifecycle.ErrUnavailable
	}
	return body, nil
}

func (p *lifecycleProxy) write(w http.ResponseWriter, status int, value any, deadline time.Time, session auth.Session) {
	data, err := json.Marshal(value)
	if err != nil {
		httpapi.WriteError(w, lifecycle.ErrUnavailable)
		return
	}
	now, err := p.lease.Check()
	if err != nil || (!session.ExpiresAt.IsZero() && !now.Add(operational.ClockError).Before(session.ExpiresAt)) {
		httpapi.WriteError(w, lifecycle.ErrUnavailable)
		return
	}
	if !now.Add(operational.ClockError).Before(deadline) {
		if status == http.StatusCreated {
			httpapi.WriteError(w, lifecycle.ErrUnavailable)
		} else {
			httpapi.WriteError(w, lifecycle.ErrGone)
		}
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

func (h *Handler) metadata(w http.ResponseWriter, r *http.Request, id string) {
	session, err := h.federation.Authorize(r, false, true, apiauth.Read)
	if err != nil {
		apiError(w, err)
		return
	}
	result, err := h.federation.Metadata(r.Context(), session, id)
	if errors.Is(err, auth.ErrDenied) {
		err = lifecycle.ErrGone
	}
	writeResult(w, result, err)
}
