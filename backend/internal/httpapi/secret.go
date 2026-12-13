package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"sigilo/backend/internal/apiauth"
	"sigilo/backend/internal/lifecycle"
	"sigilo/backend/internal/secretproto"
)

const InternalSecrets = "/internal/v1/secrets"
const InternalAPISecrets = "/internal/v2/secrets"

func RegisterLifecycle(mux *http.ServeMux, service *lifecycle.Service) {
	registerLifecycle(mux, service, InternalSecrets)
	registerLifecycle(mux, service, InternalAPISecrets)
}

func registerLifecycle(mux *http.ServeMux, service *lifecycle.Service, path string) {
	mux.HandleFunc("POST "+path, func(w http.ResponseWriter, r *http.Request) {
		actor, credential, ok := principal(r, path)
		if !ok || actor == "" {
			WriteError(w, lifecycle.ErrDenied)
			return
		}
		req, err := secretproto.DecodeCreation(r)
		if err != nil {
			WriteError(w, err)
			return
		}
		ctx, cancel := context.WithTimeout(apiauth.WithCredential(r.Context(), credential), 5*time.Second)
		defer cancel()
		created, err := service.Create(ctx, actor, req)
		if err != nil {
			WriteError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, created)
	})
	mux.HandleFunc("POST "+path+"/consume", func(w http.ResponseWriter, r *http.Request) {
		actor, credential, ok := principal(r, path)
		if !ok {
			WriteError(w, lifecycle.ErrDenied)
			return
		}
		req, err := secretproto.DecodeConsumption(r)
		if err != nil {
			WriteError(w, err)
			return
		}
		ctx, cancel := context.WithTimeout(apiauth.WithCredential(r.Context(), credential), 5*time.Second)
		defer cancel()
		delivered, err := service.Consume(ctx, actor, req.Token)
		if err != nil {
			WriteError(w, err)
			return
		}
		data, err := json.Marshal(delivered)
		if err != nil {
			WriteError(w, lifecycle.ErrUnavailable)
			return
		}
		if err = service.CheckRelease(ctx, delivered.ExpiresAt); err != nil {
			WriteError(w, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(data)
	})
	mux.HandleFunc("DELETE "+path+"/{id}", func(w http.ResponseWriter, r *http.Request) {
		actor, credential, ok := principal(r, path)
		if !ok || actor == "" {
			WriteError(w, lifecycle.ErrDenied)
			return
		}
		ctx, cancel := context.WithTimeout(apiauth.WithCredential(r.Context(), credential), 5*time.Second)
		defer cancel()
		if err := service.Revoke(ctx, actor, r.PathValue("id")); err != nil {
			WriteError(w, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
	})
}

// The mTLS listener authenticates the gateway before this internal header is read.
func principal(r *http.Request, path string) (string, apiauth.Credential, bool) {
	values := r.Header.Values("X-Sigilo-Principal")
	if len(values) > 1 || (len(values) == 1 && !secretproto.ValidID(values[0])) {
		return "", apiauth.Credential{}, false
	}
	var actor string
	if len(values) == 1 {
		actor = values[0]
	}
	kind := r.Header.Values("X-Sigilo-API-Kind")
	token := r.Header.Values("X-Sigilo-PAT-ID")
	until := r.Header.Values("X-Sigilo-API-Until")
	if path != InternalAPISecrets {
		return actor, apiauth.Credential{}, len(kind)+len(token)+len(until) == 0
	}
	if actor == "" || len(kind) != 1 || len(until) != 1 {
		return "", apiauth.Credential{}, false
	}
	expires, err := time.Parse(time.RFC3339Nano, until[0])
	if err != nil {
		return "", apiauth.Credential{}, false
	}
	switch kind[0] {
	case apiauth.PAT:
		if len(token) == 1 && secretproto.ValidID(token[0]) && !strings.HasSuffix(r.URL.Path, "/consume") {
			return actor, apiauth.Credential{Kind: apiauth.PAT, TokenID: token[0], Until: expires}, true
		}
	case apiauth.IDP:
		if len(token) == 0 {
			return actor, apiauth.Credential{Kind: apiauth.IDP, Until: expires}, true
		}
	}
	return "", apiauth.Credential{}, false
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
