package gateway

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"path"
	"regexp"
	"strings"
	"time"

	"sigilo/backend/internal/auth"
	"sigilo/backend/internal/httpapi"
	"sigilo/backend/internal/secretproto"
)

const browserPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'"

var assetName = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

type Handler struct {
	files      fs.FS
	pages      map[string][]byte
	consume    http.HandlerFunc
	proxy      *lifecycleProxy
	federation *auth.Service
}

func New(files fs.FS) (*Handler, error) {
	home, err := fs.ReadFile(files, "index.html")
	if err != nil {
		return nil, fmt.Errorf("open frontend page index.html: %w", err)
	}
	recipient, err := fs.ReadFile(files, "s.html")
	if err != nil {
		return nil, fmt.Errorf("open frontend page s.html: %w", err)
	}
	pages := map[string][]byte{
		"/": home, "/secrets/new": home, "/secrets": home, "/statistics": home, "/docs/api": home, "/secrets/all": home, "/admin/authentication": home, "/admin/users": home, "/recipient-login-complete": home, "/s": recipient,
	}
	return &Handler{files: files, pages: pages}, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.serveHTTP(w, r, false)
}

// SetupHandler is only installed on the dedicated pod loopback listener.
func (h *Handler) SetupHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.serveHTTP(w, r, true)
	})
}

func (h *Handler) serveHTTP(w http.ResponseWriter, r *http.Request, setup bool) {
	headers := w.Header()
	headers.Set("Cache-Control", "no-store")
	headers.Set("Content-Security-Policy", browserPolicy)
	headers.Set("Referrer-Policy", "no-referrer")
	headers.Set("Cross-Origin-Opener-Policy", "same-origin")
	headers.Set("X-Content-Type-Options", "nosniff")
	headers.Set("Strict-Transport-Security", "max-age=31536000")
	headers.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")

	if setup {
		if h.federation == nil || "https://"+r.Host != h.federation.SetupOrigin() {
			http.NotFound(w, r)
			return
		}
		switch r.URL.Path {
		case "/auth/local/bootstrap":
			if exactMethod(w, r, http.MethodPost) {
				h.localLogin(w, r, true)
			}
			return
		case "/api/v1/auth/providers":
			if exactMethod(w, r, http.MethodGet) {
				value, err := h.federation.Options(r.Context())
				writeResult(w, value, err)
			}
			return
		case "/api/v1/me":
			httpapi.WriteError(w, auth.ErrNoSession)
			return
		case "/":
		default:
			if !strings.HasPrefix(r.URL.Path, "/assets/") {
				http.NotFound(w, r)
				return
			}
		}
	}

	if !h.allowPeer(w, r) {
		return
	}

	if r.URL.Path == ConsumePath {
		if r.Method != http.MethodPost {
			headers.Set("Allow", http.MethodPost)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if h.consume != nil {
			h.consume(w, r)
			return
		}
	}
	if h.federation != nil && h.serveFederation(w, r) {
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/v1/") || strings.HasPrefix(r.URL.Path, "/auth/") {
		headers.Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusServiceUnavailable)
		if r.Method != http.MethodHead {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"type": "urn:sigilo:problem:unavailable", "title": "Service unavailable",
				"status": http.StatusServiceUnavailable, "code": "unavailable", "correlation_id": secretproto.NewID(),
			})
		}
		return
	}
	if page, ok := h.pages[r.URL.Path]; ok {
		if !readOnly(w, r) {
			return
		}
		headers.Set("Content-Type", "text/html; charset=utf-8")
		http.ServeContent(w, r, "index.html", time.Time{}, bytes.NewReader(page))
		return
	}
	if name, ok := strings.CutPrefix(r.URL.Path, "/assets/"); ok && assetName.MatchString(name) {
		if !readOnly(w, r) {
			return
		}
		h.serveAsset(w, r, name)
		return
	}
	if r.URL.Path == "/download/cli" {
		if readOnly(w, r) {
			h.serveCLIInstaller(w, r)
		}
		return
	}
	if name, ok := strings.CutPrefix(r.URL.Path, "/downloads/"); ok {
		switch name {
		case "sigiloctl-linux-amd64", "sigiloctl-linux-arm64", "sigiloctl-darwin-arm64", "sigiloctl-sha256.txt", "sigiloctl-sha256.txt.sig", "sigiloctl-allowed-signers":
			if !readOnly(w, r) {
				return
			}
			data, err := fs.ReadFile(h.files, "downloads/"+name)
			if err != nil {
				http.NotFound(w, r)
				return
			}
			headers.Set("Content-Type", "application/octet-stream")
			headers.Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
			http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(data))
			return
		}
	}
	http.NotFound(w, r)
}

func readOnly(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return true
	}
	w.Header().Set("Allow", "GET, HEAD")
	w.WriteHeader(http.StatusMethodNotAllowed)
	return false
}

func (h *Handler) serveAsset(w http.ResponseWriter, r *http.Request, name string) {
	var contentType string
	switch path.Ext(name) {
	case ".js":
		contentType = "text/javascript; charset=utf-8"
	case ".css":
		contentType = "text/css; charset=utf-8"
	case ".woff2":
		contentType = "font/woff2"
	case ".png":
		contentType = "image/png"
	case ".svg":
		contentType = "image/svg+xml"
	default:
		http.NotFound(w, r)
		return
	}
	data, err := fs.ReadFile(h.files, "assets/"+name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", contentType)
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(data))
}
