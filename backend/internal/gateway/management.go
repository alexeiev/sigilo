package gateway

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"sigilo/backend/internal/apiauth"
	"sigilo/backend/internal/auth"
	"sigilo/backend/internal/httpapi"
	"sigilo/backend/internal/operational"
	"sigilo/backend/internal/secretproto"
)

func query(r *http.Request, allowed ...string) (url.Values, error) {
	if len(r.URL.RawQuery) > 2048 {
		return nil, secretproto.ErrInvalid
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, secretproto.ErrInvalid
	}
	for name, values := range q {
		if !slices.Contains(allowed, name) || len(values) != 1 || values[0] == "" {
			return nil, secretproto.ErrInvalid
		}
	}
	return q, nil
}

func limit(q url.Values) (int, error) {
	parameter := q.Get("limit")
	if parameter == "" {
		return 25, nil
	}
	limit, err := strconv.Atoi(parameter)
	if err != nil || limit < 1 || limit > 100 {
		return 0, secretproto.ErrInvalid
	}
	return limit, nil
}

func apiError(w http.ResponseWriter, err error) {
	if errors.Is(err, auth.ErrNoSession) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="sigilo"`)
	}
	httpapi.WriteError(w, err)
}

func sessionContext(r *http.Request, s auth.Session) (context.Context, context.CancelFunc) {
	return context.WithDeadline(r.Context(), s.ExpiresAt.Add(-operational.ClockError))
}

func (h *Handler) listSecrets(w http.ResponseWriter, r *http.Request) {
	session, err := h.federation.Authorize(r, false, true, apiauth.Read)
	if err != nil {
		apiError(w, err)
		return
	}
	filter, cursor, n, err := linkQuery(r, false)
	if err != nil {
		httpapi.WriteError(w, err)
		return
	}
	ctx, cancel := sessionContext(r, session)
	defer cancel()
	result, err := h.federation.Links(ctx, session, filter, cursor, n)
	writeResult(w, result, err)
}

func linkQuery(r *http.Request, audit bool) (auth.LinkFilter, string, int, error) {
	fields := []string{"status", "created_from", "created_to", "expires_from", "expires_to", "cursor", "limit"}
	if audit {
		fields = append(fields, "creator", "creator_id")
	}
	q, err := query(r, fields...)
	if err != nil {
		return auth.LinkFilter{}, "", 0, err
	}
	filter := auth.LinkFilter{State: q.Get("status"), Creator: q.Get("creator"), CreatorID: q.Get("creator_id")}
	for key, dest := range map[string]**time.Time{
		"created_from": &filter.CreatedFrom, "created_to": &filter.CreatedTo,
		"expires_from": &filter.ExpiresFrom, "expires_to": &filter.ExpiresTo,
	} {
		if raw := q.Get(key); raw != "" {
			value, err := time.Parse(time.RFC3339Nano, raw)
			if err != nil {
				return auth.LinkFilter{}, "", 0, secretproto.ErrInvalid
			}
			*dest = &value
		}
	}
	n, err := limit(q)
	return filter, q.Get("cursor"), n, err
}

func (h *Handler) linkConsumptions(w http.ResponseWriter, r *http.Request) {
	session, err := h.federation.Authenticate(r, false, true)
	if err == nil {
		_, err = query(r)
	}
	if err != nil {
		httpapi.WriteError(w, err)
		return
	}
	ctx, cancel := sessionContext(r, session)
	defer cancel()
	result, err := h.federation.LinkConsumptions(ctx, session)
	writeResult(w, result, err)
}

func (h *Handler) secretSummary(w http.ResponseWriter, r *http.Request) {
	session, err := h.federation.Authorize(r, false, true, apiauth.Read)
	if err != nil {
		apiError(w, err)
		return
	}
	if _, err := query(r); err != nil {
		httpapi.WriteError(w, err)
		return
	}
	ctx, cancel := sessionContext(r, session)
	defer cancel()
	result, err := h.federation.LinkSummary(ctx, session)
	writeResult(w, result, err)
}

func (h *Handler) tokens(w http.ResponseWriter, r *http.Request) {
	mutation := r.Method != http.MethodGet
	session, err := h.federation.Authenticate(r, mutation, true)
	if err != nil {
		httpapi.WriteError(w, err)
		return
	}
	ctx, cancel := sessionContext(r, session)
	defer cancel()
	const root = "/api/v1/tokens"
	switch {
	case r.URL.Path == root+"/options":
		if !exactMethod(w, r, http.MethodGet) {
			return
		}
		if _, err := query(r); err != nil {
			httpapi.WriteError(w, err)
			return
		}
		result, err := h.federation.PATOptions(ctx, session)
		writeResult(w, result, err)
	case r.URL.Path == root && r.Method == http.MethodPost:
		if _, err := query(r); err != nil {
			httpapi.WriteError(w, err)
			return
		}
		var input struct {
			Scopes []string `json:"scopes"`
			TTL    int      `json:"ttl_seconds"`
		}
		if err := secretproto.DecodeRequiredRequest(r, 1024, &input, "scopes", "ttl_seconds"); err != nil {
			httpapi.WriteError(w, err)
			return
		}
		created, err := h.federation.IssuePAT(ctx, session, input.Scopes, input.TTL)
		if err != nil {
			httpapi.WriteError(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		writeResult(w, created, nil)
	case r.URL.Path == root && r.Method == http.MethodGet:
		q, err := query(r, "limit", "cursor")
		if err != nil {
			httpapi.WriteError(w, err)
			return
		}
		n, err := limit(q)
		if err != nil {
			httpapi.WriteError(w, err)
			return
		}
		page, err := h.federation.ListPAT(ctx, session, q.Get("cursor"), n)
		writeResult(w, page, err)
	case strings.HasPrefix(r.URL.Path, root+"/") && r.Method == http.MethodDelete:
		id := strings.TrimPrefix(r.URL.Path, root+"/")
		if _, err := query(r); err != nil || !secretproto.ValidID(id) {
			httpapi.WriteError(w, secretproto.ErrInvalid)
			return
		}
		if err := h.federation.RevokePAT(ctx, session, id); err != nil {
			httpapi.WriteError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		if r.URL.Path == root {
			w.Header().Set("Allow", "GET, POST")
		} else {
			w.Header().Set("Allow", "DELETE")
		}
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (h *Handler) admin(w http.ResponseWriter, r *http.Request) {
	session, err := h.federation.Authenticate(r, r.Method != http.MethodGet, true)
	if err != nil {
		httpapi.WriteError(w, err)
		return
	}
	ctx, cancel := sessionContext(r, session)
	defer cancel()
	switch r.URL.Path {
	case "/api/v1/admin/policies":
		h.adminPolicy(w, r, ctx, session)
	case "/api/v1/admin/audit":
		if exactMethod(w, r, http.MethodGet) {
			h.audit(w, r, ctx, session)
		}
	case "/api/v1/admin/secrets", "/api/v1/admin/secrets/creators":
		if !exactMethod(w, r, http.MethodGet) {
			return
		}
		filter, cursor, n, err := linkQuery(r, true)
		if err != nil {
			httpapi.WriteError(w, err)
			return
		}
		if r.URL.Path == "/api/v1/admin/secrets/creators" {
			if cursor != "" || r.URL.Query().Has("limit") {
				httpapi.WriteError(w, secretproto.ErrInvalid)
				return
			}
			result, err := h.federation.LinkCreators(ctx, session, filter)
			writeResult(w, result, err)
			return
		}
		result, err := h.federation.AuditedLinks(ctx, session, filter, cursor, n)
		writeResult(w, result, err)
	case "/api/v1/admin/statistics":
		if !exactMethod(w, r, http.MethodGet) {
			return
		}
		if _, err := query(r); err != nil {
			httpapi.WriteError(w, err)
			return
		}
		result, err := h.federation.Statistics(ctx, session)
		writeResult(w, result, err)
	}
}

var policyTag = regexp.MustCompile(`^"p[1-9][0-9]{0,18}"$`)

func (h *Handler) adminPolicy(w http.ResponseWriter, r *http.Request, ctx context.Context, session auth.Session) {
	if _, err := query(r); err != nil {
		httpapi.WriteError(w, err)
		return
	}
	var policy auth.PolicySettings
	var err error
	switch r.Method {
	case http.MethodGet:
		policy, err = h.federation.AdminPolicy(ctx, session)
	case http.MethodPut:
		values := r.Header.Values("If-Match")
		if len(values) == 0 {
			httpapi.WriteError(w, auth.ErrPrecondition)
			return
		}
		if len(values) != 1 || !policyTag.MatchString(values[0]) {
			httpapi.WriteError(w, secretproto.ErrInvalid)
			return
		}
		expected, err := strconv.ParseInt(values[0][2:len(values[0])-1], 10, 64)
		if err != nil {
			httpapi.WriteError(w, secretproto.ErrInvalid)
			return
		}
		var input auth.PolicySettings
		err = secretproto.DecodeRequiredRequest(r, 4096, &input, "ttl_min_seconds", "ttl_default_seconds", "ttl_max_seconds",
			"custom_ttl_enabled", "max_plaintext_bytes", "public_enabled", "api_enabled", "audit_retention_days")
		if err != nil {
			httpapi.WriteError(w, err)
			return
		}
		updated, err := h.federation.UpdatePolicy(ctx, session, expected, input)
		if err != nil {
			httpapi.WriteError(w, err)
			return
		}
		policy = updated
	default:
		w.Header().Set("Allow", "GET, PUT")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if err == nil {
		w.Header().Set("ETag", fmt.Sprintf(`"p%d"`, policy.Version))
	}
	writeResult(w, policy, err)
}

func (h *Handler) audit(w http.ResponseWriter, r *http.Request, ctx context.Context, session auth.Session) {
	q, err := query(r, "limit", "cursor", "event_type", "from", "to")
	if err != nil {
		httpapi.WriteError(w, err)
		return
	}
	n, err := limit(q)
	if err != nil {
		httpapi.WriteError(w, err)
		return
	}
	filter := auth.AuditFilter{Kind: q.Get("event_type")}
	if filter.Kind != "" && !slices.Contains([]string{"secret.created", "secret.consume_authorized", "secret.revoked", "secret.expired",
		"auth.login_succeeded", "auth.login_failed", "auth.denied", "auth.logout", "policy.updated", "iam.updated",
		"auth.provider_enabled", "auth.provider_disabled", "auth.provider_test_succeeded",
		"auth.provider_created", "auth.provider_updated", "auth.provider_deleted", "iam.auditor_granted", "iam.auditor_revoked",
		"iam.local_created", "iam.local_updated", "iam.local_disabled", "iam.local_enabled", "iam.local_removed",
		"token.created", "token.revoked", "recovery.invalidate"}, filter.Kind) {
		httpapi.WriteError(w, secretproto.ErrInvalid)
		return
	}
	if raw := q.Get("from"); raw != "" {
		from, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			httpapi.WriteError(w, secretproto.ErrInvalid)
			return
		}
		filter.From = &from
	}
	if raw := q.Get("to"); raw != "" {
		to, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil || (filter.From != nil && !filter.From.Before(to)) {
			httpapi.WriteError(w, secretproto.ErrInvalid)
			return
		}
		filter.To = &to
	}
	result, err := h.federation.Audit(ctx, session, filter, q.Get("cursor"), n)
	writeResult(w, result, err)
}
