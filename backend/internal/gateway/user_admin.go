package gateway

import (
	"net/http"
	"strings"

	"sigilo/backend/internal/auth"
	"sigilo/backend/internal/httpapi"
	"sigilo/backend/internal/secretproto"
)

const usersPath = "/api/v1/admin/users"

func (h *Handler) adminUsers(w http.ResponseWriter, r *http.Request) {
	if rest, ok := strings.CutPrefix(r.URL.Path, usersPath+"/local"); ok && (rest == "" || strings.HasPrefix(rest, "/")) {
		h.localAccounts(w, r, strings.TrimPrefix(rest, "/"))
		return
	}
	list := r.URL.Path == usersPath
	method := http.MethodGet
	if !list {
		method = http.MethodPut
	}
	if !exactMethod(w, r, method) {
		return
	}
	session, err := h.federation.Authenticate(r, !list, true)
	if err != nil {
		httpapi.WriteError(w, err)
		return
	}
	ctx, cancel := sessionContext(r, session)
	defer cancel()
	if list {
		q, err := query(r, "search", "limit", "cursor")
		if err != nil {
			httpapi.WriteError(w, err)
			return
		}
		n, err := limit(q)
		if err != nil {
			httpapi.WriteError(w, err)
			return
		}
		result, err := h.federation.ListUsers(ctx, session, q.Get("search"), q.Get("cursor"), n)
		writeResult(w, result, err)
		return
	}
	id, ok := strings.CutSuffix(strings.TrimPrefix(r.URL.Path, usersPath+"/"), "/auditor")
	if _, err := query(r); err != nil || !ok || !secretproto.ValidID(id) {
		httpapi.WriteError(w, secretproto.ErrInvalid)
		return
	}
	var input struct {
		Granted bool `json:"granted"`
	}
	if err := secretproto.DecodeRequiredRequest(r, 1024, &input, "granted"); err != nil {
		httpapi.WriteError(w, err)
		return
	}
	if err := h.federation.SetAuditor(ctx, session, id, input.Granted); err != nil {
		httpapi.WriteError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) localAccounts(w http.ResponseWriter, r *http.Request, rest string) {
	if _, err := query(r); err != nil {
		httpapi.WriteError(w, err)
		return
	}
	id, suffix, _ := strings.Cut(rest, "/")
	operation, method := "edit", http.MethodPut
	switch {
	case rest == "":
		operation, method, id = "create", http.MethodPost, secretproto.NewID()
	case !secretproto.ValidID(id) || suffix != "" && suffix != "status":
		httpapi.WriteError(w, auth.ErrNotFound)
		return
	case suffix == "status":
		operation = "status"
	case r.Method == http.MethodDelete:
		operation, method = "remove", http.MethodDelete
	}
	if !exactMethod(w, r, method) {
		return
	}
	session, err := h.federation.Authenticate(r, true, true)
	if err != nil {
		httpapi.WriteError(w, err)
		return
	}
	var input auth.LocalAccountInput
	switch operation {
	case "create":
		err = secretproto.DecodeRequiredRequest(r, 8192, &input, "username", "display_name", "role", "password")
	case "edit":
		err = secretproto.DecodeRequiredRequest(r, 8192, &input, "display_name", "role", "password")
	case "status":
		var status struct {
			Enabled bool `json:"enabled"`
		}
		err = secretproto.DecodeRequiredRequest(r, 1024, &status, "enabled")
		operation = "disable"
		if status.Enabled {
			operation = "enable"
		}
	}
	if err == nil {
		ctx, cancel := sessionContext(r, session)
		defer cancel()
		err = h.federation.ManageLocalAccount(ctx, session, id, operation, input)
	}
	if err != nil {
		httpapi.WriteError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
