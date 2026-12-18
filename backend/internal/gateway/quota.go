package gateway

import (
	"net"
	"net/http"
	"net/netip"
	"strings"

	"sigilo/backend/internal/auth"
	"sigilo/backend/internal/httpapi"
	"sigilo/backend/internal/operational"
)

func (h *Handler) allowPeer(w http.ResponseWriter, r *http.Request) bool {
	bucket, limit := "", 0
	switch {
	case r.Method == http.MethodGet && (strings.HasPrefix(r.URL.Path, "/auth/login/") || strings.HasPrefix(r.URL.Path, "/auth/login-recipient/")):
		bucket, limit = "login", 30
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/auth/callback/"):
		bucket, limit = "callback", 30
	case r.Method == http.MethodPost && r.URL.Path == "/auth/local/login":
		bucket, limit = "local-login", 60
	case r.Method == http.MethodPost && r.URL.Path == ConsumePath:
		bucket, limit = "consume", 600
	case r.Method == http.MethodPost && r.URL.Path == "/api/v1/secrets":
		bucket, limit = "create", 600
	case strings.HasPrefix(r.URL.Path, "/api/v1/") || r.URL.Path == "/auth/logout":
		bucket, limit = "api", 600
	default:
		return true
	}

	if h.federation == nil {
		if operational.IsClusterProfile() {
			httpapi.WriteError(w, auth.ErrUnavailable)
			return false
		}
		// The unfederated loopback fixture exercises the lifecycle independently.
		return true
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	peer, parseErr := netip.ParseAddr(host)
	if err != nil || parseErr != nil || peer.Zone() != "" {
		httpapi.WriteError(w, auth.ErrUnavailable)
		return false
	}
	err = h.federation.TakeQuota(r.Context(), "peer:"+bucket, peer.Unmap().String(), limit)
	if err != nil {
		httpapi.WriteError(w, err)
		return false
	}
	return true
}

func (h *Handler) allowPrincipal(w http.ResponseWriter, r *http.Request, action string, session auth.Session) bool {
	if h.federation == nil || session.PrincipalID == "" {
		return true
	}
	if err := h.federation.TakeQuota(r.Context(), "principal:"+action, session.PrincipalID, 300); err != nil {
		httpapi.WriteError(w, err)
		return false
	}
	return true
}
