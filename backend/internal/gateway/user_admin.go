package gateway

import (
	"net/http"
	"strings"

	"sigilo/backend/internal/httpapi"
	"sigilo/backend/internal/secretproto"
)

const usersPath = "/api/v1/admin/users"

func (h *Handler) adminUsers(w http.ResponseWriter, r *http.Request) {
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
