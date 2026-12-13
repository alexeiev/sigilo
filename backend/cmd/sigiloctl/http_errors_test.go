package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRequestErrorsAreActionableAndSanitized(t *testing.T) {
	idPath := secrets + "/12345678-1234-4234-8234-123456789abc"
	for _, tc := range []struct {
		name, method, path string
		status             int
		want               string
	}{
		{"create credentials", "POST", secrets, 401, "replace the token"},
		{"create permission", "POST", secrets, 403, "secrets:create"},
		{"create policy", "POST", secrets, 400, "allowed lifetime"},
		{"create gateway", "POST", secrets, 502, "may have taken effect"},
		{"list permission", "GET", secrets + "?limit=25&status=active", 403, "secrets:read (Consult own links)"},
		{"list cursor", "GET", secrets + "?cursor=synthetic", 400, "same filter and page size"},
		{"list incompatible URL", "GET", secrets + "?limit=25", 404, "compatible Sigilo instance"},
		{"get missing", "GET", idPath, 404, "Link not found for this account"},
		{"summary rate limit", "GET", secrets + "/summary", 429, "Wait 12 seconds"},
		{"summary unavailable", "GET", secrets + "/summary", 503, "when the service is back"},
		{"revoke permission", "DELETE", idPath, 403, "secrets:revoke"},
		{"revoke missing", "DELETE", idPath, 404, "Check the ID"},
		{"consume unavailable", "POST", secrets + "/consume", 404, "It may require sign-in"},
		{"consume permission", "POST", secrets + "/consume", 403, "recipient access token"},
		{"proxy reply", "GET", secrets, 302, "Check the Sigilo URL and CLI version"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Retry-After", "12")
				w.Header().Set("Location", "https://not-used.example")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte("sensitive server body"))
			}))
			defer server.Close()
			client, err := newAPI(server.URL, serverCA(t, server), "", "synthetic-credential")
			if err != nil {
				t.Fatal(err)
			}
			defer client.client.CloseIdleConnections()
			raw, err := client.request(context.Background(), tc.method, tc.path, nil, http.StatusOK)
			if len(raw) != 0 || err == nil {
				t.Fatal("expected a safe error response")
			}
			message := err.Error()
			if !strings.Contains(message, tc.want) || !strings.Contains(message, fmt.Sprintf("HTTP %d", tc.status)) ||
				strings.Contains(message, "sensitive server body") || strings.Contains(message, server.URL) ||
				strings.Contains(message, "synthetic-credential") || strings.Contains(message, "not-used.example") {
				t.Fatal("unexpected response diagnostic")
			}
		})
	}
}
