package gateway

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func TestRecipientPageIsNeutral(t *testing.T) {
	handler, err := New(fstest.MapFS{
		"index.html": {Data: []byte("<html>home</html>")},
		"s.html":     {Data: []byte("<html>recipient</html>")},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		result := httptest.NewRecorder()
		handler.ServeHTTP(result, httptest.NewRequest(method, "/s", nil))
		if result.Code != http.StatusOK || result.Header().Get("Location") != "" ||
			result.Header().Get("Cache-Control") != "no-store" || result.Header().Get("Referrer-Policy") != "no-referrer" {
			t.Fatalf("%s /s: unexpected response", method)
		}
		if method == http.MethodHead && result.Body.Len() != 0 {
			t.Fatal("HEAD returned body")
		}
		if !strings.Contains(result.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
			t.Fatal("missing frame protection")
		}
	}
}

func TestConsumeEndpointUnavailable(t *testing.T) {
	handler, err := New(fstest.MapFS{"index.html": {}, "s.html": {}})
	if err != nil {
		t.Fatal(err)
	}

	result := httptest.NewRecorder()
	handler.ServeHTTP(result, httptest.NewRequest(http.MethodGet, "/api/v1/secrets/consume", nil))
	if result.Code != http.StatusMethodNotAllowed || result.Header().Get("Allow") != http.MethodPost {
		t.Fatal("GET reached consumption endpoint")
	}

	result = httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/secrets/consume", strings.NewReader("untrusted-input"))
	handler.ServeHTTP(result, request)
	var problem struct {
		Code string
	}
	err = json.Unmarshal(result.Body.Bytes(), &problem)
	if result.Code != http.StatusServiceUnavailable || err != nil || problem.Code != "unavailable" ||
		strings.Contains(result.Body.String(), "untrusted-input") {
		t.Fatal("unimplemented consume did not fail closed")
	}
}

func TestWorkspaceRoutesAreReadOnly(t *testing.T) {
	handler, err := New(fstest.MapFS{"index.html": {Data: []byte("workspace")}, "s.html": {Data: []byte("recipient")}})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/", "/secrets/new", "/secrets", "/secrets/all", "/statistics", "/docs/api", "/admin/users"} {
		result := httptest.NewRecorder()
		handler.ServeHTTP(result, httptest.NewRequest(http.MethodGet, path, nil))
		if result.Code != http.StatusOK || result.Body.String() != "workspace" {
			t.Fatalf("GET %s did not return the workspace", path)
		}
		result = httptest.NewRecorder()
		handler.ServeHTTP(result, httptest.NewRequest(http.MethodPost, path, nil))
		if result.Code != http.StatusMethodNotAllowed {
			t.Fatalf("POST %s was not refused", path)
		}
	}
}

func TestCLIInstallerPublic(t *testing.T) {
	handler, err := New(fstest.MapFS{
		"index.html": {}, "s.html": {},
		"downloads/install-cli.sh":            {Data: []byte("main \"$@\"\n")},
		"downloads/sigiloctl-allowed-signers": {Data: []byte("sigiloctl ssh-ed25519 fixture\n")},
	})
	if err != nil {
		t.Fatal(err)
	}
	handler.EnablePublicConsumption(nil, "", "https://sigilo.example", nil)
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost} {
		response := httptest.NewRecorder()
		request := httptest.NewRequest(method, "https://unrelated.example/download/cli", nil)
		handler.ServeHTTP(response, request)
		if method == http.MethodPost {
			if response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != "GET, HEAD" {
				t.Fatal("installer accepted a write method")
			}
			continue
		}
		if response.Code != http.StatusOK || response.Header().Get("Location") != "" ||
			response.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
			t.Fatalf("%s did not return the public shell script", method)
		}
		if method == http.MethodHead && response.Body.Len() != 0 {
			t.Fatal("HEAD returned the script body")
		}
		if method == http.MethodGet && (!strings.Contains(response.Body.String(), "readonly origin='https://sigilo.example'") ||
			strings.Contains(response.Body.String(), "unrelated.example") ||
			!strings.Contains(response.Body.String(), "readonly signer='sigiloctl ssh-ed25519 fixture'")) {
			t.Fatal("installer origin or signer did not come from configuration")
		}
	}
	missing, err := New(fstest.MapFS{"index.html": {}, "s.html": {}})
	if err != nil {
		t.Fatal(err)
	}
	missing.EnablePublicConsumption(nil, "", "https://sigilo.example", nil)
	result := httptest.NewRecorder()
	missing.ServeHTTP(result, httptest.NewRequest(http.MethodGet, "/download/cli", nil))
	if result.Code != http.StatusNotFound {
		t.Fatal("published installer without signed artifacts")
	}
}
