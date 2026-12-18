package gateway

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"sigilo/backend/internal/apiauth"
	"sigilo/backend/internal/auth"
	"sigilo/backend/internal/httpapi"
	"sigilo/backend/internal/secretproto"
)

func (h *Handler) serveFederation(w http.ResponseWriter, r *http.Request) bool {
	switch {
	case strings.HasPrefix(r.URL.Path, "/auth/login/") || strings.HasPrefix(r.URL.Path, "/auth/login-recipient/"):
		if exactMethod(w, r, http.MethodGet) {
			id, recipient := strings.CutPrefix(r.URL.Path, "/auth/login-recipient/")
			if !recipient {
				id = strings.TrimPrefix(r.URL.Path, "/auth/login/")
			}
			location, err := h.federation.Begin(w, r, id, recipient)
			if err != nil {
				httpapi.WriteError(w, err)
			} else {
				redirect(w, location)
			}
		}
	case strings.HasPrefix(r.URL.Path, "/auth/callback/"):
		if exactMethod(w, r, http.MethodGet) {
			h.callback(w, r)
		}
	case r.URL.Path == "/auth/local/bootstrap" || r.URL.Path == "/auth/local/login":
		if exactMethod(w, r, http.MethodPost) {
			h.localLogin(w, r, false)
		}
	case r.URL.Path == profilePath || strings.HasPrefix(r.URL.Path, profilePath+"/"):
		h.identityProfiles(w, r)
	case r.URL.Path == "/auth/logout":
		if exactMethod(w, r, http.MethodPost) {
			if err := h.federation.Logout(w, r); err != nil {
				httpapi.WriteError(w, err)
			} else {
				w.WriteHeader(http.StatusNoContent)
			}
		}
	case r.URL.Path == "/api/v1/auth/providers":
		if exactMethod(w, r, http.MethodGet) {
			value, err := h.federation.Options(r.Context())
			writeResult(w, value, err)
		}
	case r.URL.Path == "/api/v1/me" || r.URL.Path == "/api/v1/csrf" || r.URL.Path == "/api/v1/policies":
		if exactMethod(w, r, http.MethodGet) {
			h.sessionResource(w, r)
		}
	case r.URL.Path == "/api/v1/secrets" && r.Method == http.MethodPost:
		h.createSecret(w, r)
	case r.URL.Path == "/api/v1/secrets" && r.Method == http.MethodGet:
		h.listSecrets(w, r)
	case r.URL.Path == "/api/v1/secrets/consumptions":
		if exactMethod(w, r, http.MethodGet) {
			h.linkConsumptions(w, r)
		}
	case r.URL.Path == "/api/v1/secrets/summary":
		if exactMethod(w, r, http.MethodGet) {
			h.secretSummary(w, r)
		}
	case r.URL.Path == "/api/v1/tokens" || strings.HasPrefix(r.URL.Path, "/api/v1/tokens/"):
		h.tokens(w, r)
	case r.URL.Path == usersPath || strings.HasPrefix(r.URL.Path, usersPath+"/"):
		h.adminUsers(w, r)
	case r.URL.Path == "/api/v1/admin/policies" || r.URL.Path == "/api/v1/admin/audit" || r.URL.Path == "/api/v1/admin/statistics",
		r.URL.Path == "/api/v1/admin/secrets" || r.URL.Path == "/api/v1/admin/secrets/creators":
		h.admin(w, r)
	case strings.HasPrefix(r.URL.Path, "/api/v1/secrets/"):
		id := strings.TrimPrefix(r.URL.Path, "/api/v1/secrets/")
		if !secretproto.ValidID(id) {
			httpapi.WriteError(w, secretproto.ErrInvalid)
		} else if r.Method == http.MethodDelete {
			h.revokeSecret(w, r, id)
		} else if exactMethod(w, r, http.MethodGet) {
			h.metadata(w, r, id)
		}
	default:
		return false
	}
	return true
}

func (h *Handler) sessionResource(w http.ResponseWriter, r *http.Request) {
	var session auth.Session
	var err error
	switch r.URL.Path {
	case "/api/v1/csrf":
		session, err = h.federation.Authenticate(r, false, true)
	case "/api/v1/policies":
		session, err = h.federation.Authorize(r, false, true, apiauth.Create)
	default:
		session, err = h.federation.Authorize(r, false, true, "")
	}
	if err != nil {
		if r.URL.Path == "/api/v1/csrf" {
			httpapi.WriteError(w, err)
		} else {
			apiError(w, err)
		}
		return
	}
	switch r.URL.Path {
	case "/api/v1/me":
		value, err := h.federation.Principal(r.Context(), session)
		writeResult(w, value, err)
	case "/api/v1/csrf":
		writeResult(w, map[string]string{"csrf_token": session.CSRF}, nil)
	case "/api/v1/policies":
		value, err := h.federation.Policy(r.Context(), session)
		writeResult(w, value, err)
	}
}

func (h *Handler) callback(w http.ResponseWriter, r *http.Request) {
	if len(r.URL.RawQuery) > 8192 {
		httpapi.WriteError(w, secretproto.ErrInvalid)
		return
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	code, state, issuer := q.Get("code"), q.Get("state"), q.Get("iss")
	declined := len(q["error"]) == 1 && q.Get("error") != ""
	if err != nil || len(q["state"]) != 1 || state == "" ||
		len(q["code"]) > 1 || len(q["error"]) > 1 || len(q["iss"]) > 1 ||
		len(code) > 4096 || len(issuer) > 1024 || len(q.Get("error")) > 128 ||
		(code != "") == declined || (len(q["iss"]) == 1 && issuer == "") {
		httpapi.WriteError(w, secretproto.ErrInvalid)
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/auth/callback/")
	if profile, handled, err := h.federation.CompleteProfileTest(w, r, id, state, code, issuer, declined); handled {
		result := "success"
		if err != nil {
			result = "failed"
		}
		redirect(w, "/admin/authentication?test="+result+"&provider="+url.QueryEscape(profile)+"#")
		return
	}
	recipient, err := h.federation.Complete(w, r, id, state, code, issuer, declined)
	switch {
	case errors.Is(err, auth.ErrProvider), errors.Is(err, auth.ErrUnavailable):
		httpapi.WriteError(w, err)
	case err != nil:
		redirect(w, "/?login=failed#")
	case recipient:
		redirect(w, "/recipient-login-complete#")
	default:
		redirect(w, "/#")
	}
}

func exactMethod(w http.ResponseWriter, r *http.Request, expected string) bool {
	if r.Method == expected {
		return true
	}
	w.Header().Set("Allow", expected)
	w.WriteHeader(http.StatusMethodNotAllowed)
	return false
}

func redirect(w http.ResponseWriter, location string) {
	w.Header().Set("Location", location)
	w.WriteHeader(http.StatusSeeOther)
}

func writeResult(w http.ResponseWriter, value any, err error) {
	if err != nil {
		httpapi.WriteError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}
