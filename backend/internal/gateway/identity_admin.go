package gateway

import (
	"net/http"
	"strings"

	"sigilo/backend/internal/auth"
	"sigilo/backend/internal/httpapi"
	"sigilo/backend/internal/secretproto"
)

const profilePath = "/api/v1/admin/authentication/providers"

func (h *Handler) localLogin(w http.ResponseWriter, r *http.Request, setup bool) {
	bootstrap := r.URL.Path == "/auth/local/bootstrap"
	var input struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Key      string `json:"bootstrap_key,omitempty"`
	}
	fields := []string{"username", "password"}
	if bootstrap && !setup {
		fields = append(fields, "bootstrap_key")
	}
	if err := secretproto.DecodeRequiredRequest(r, 8192, &input, fields...); err != nil {
		httpapi.WriteError(w, err)
		return
	}
	if err := h.federation.LocalLogin(w, r, bootstrap, setup, input.Username, input.Password, input.Key); err != nil {
		httpapi.WriteError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) identityProfiles(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, profilePath)
	id, action, _ := strings.Cut(strings.TrimPrefix(rest, "/"), "/")
	if rest == "/sources" && r.Method == http.MethodGet {
		session, err := h.federation.Authenticate(r, false, true)
		if err != nil {
			httpapi.WriteError(w, err)
			return
		}
		result, err := h.federation.ProfileSources(r.Context(), session)
		writeResult(w, result, err)
		return
	}
	method := http.MethodPut
	switch {
	case rest == "":
		method = http.MethodGet
	case action == "test" || action == "create":
		method = http.MethodPost
	case action == "" && r.Method == http.MethodDelete:
		method = http.MethodDelete
	case id == "" || (action != "" && action != "connection"):
		httpapi.WriteError(w, auth.ErrNotFound)
		return
	}
	if !exactMethod(w, r, method) {
		return
	}
	session, err := h.federation.Authenticate(r, method != http.MethodGet, true)
	if err != nil {
		httpapi.WriteError(w, err)
		return
	}
	switch {
	case rest == "":
		profiles, err := h.federation.Profiles(r.Context(), session)
		writeResult(w, profiles, err)
		return
	case action == "test":
		location, err := h.federation.BeginProfileTest(w, r, session, id)
		writeResult(w, map[string]string{"location": location}, err)
		return
	case action == "create" || action == "connection":
		var input auth.ProfileInput
		err = secretproto.DecodeRequest(r, 65536, &input, "label", "source", "kind", "issuer", "client_id", "callback", "client_secret", "ca_pem")
		if err == nil {
			err = h.federation.SaveProfile(r.Context(), session, id, input, action == "create")
		}
	case method == http.MethodDelete:
		err = h.federation.DeleteProfile(r.Context(), session, id)
	default:
		var input auth.ProviderSettings
		err = secretproto.DecodeRequiredRequest(r, 2048, &input, "label", "enabled")
		if err == nil {
			err = h.federation.SetProfile(r.Context(), session, id, input)
		}
	}
	if err != nil {
		httpapi.WriteError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
