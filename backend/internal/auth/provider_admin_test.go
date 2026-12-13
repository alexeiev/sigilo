package auth

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRestrictProfileActivationToCurrentProof(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "client-secret")
	if err := os.WriteFile(secret, []byte("synthetic-v1"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := ProviderConfig{ID: "second", Kind: "keycloak", Disabled: true, ClientSecretFile: secret}
	state := settings{ProviderSettings: ProviderSettings{Enabled: true}}
	revision := profileRevision(cfg)
	if revision == "" || state.allows(cfg, revision) {
		t.Fatal("new profile was available before a connection test")
	}
	state.tested = revision
	if !state.allows(cfg, revision) {
		t.Fatal("current proof did not permit activation")
	}
	if err := os.WriteFile(secret, []byte("synthetic-v2"), 0600); err != nil {
		t.Fatal(err)
	}
	if state.allows(cfg, profileRevision(cfg)) {
		t.Fatal("rotation accepted proof from a previous configuration")
	}
	cfg.Kind = "openshift"
	if profileRevision(cfg) != "" {
		t.Fatal("OpenShift OAuth accepted without exact callback protection")
	}
	cfg.ExactCallbackVerified = true
	if profileRevision(cfg) == "" {
		t.Fatal("verified callback should allow the connection test")
	}
}

func TestManagedProviderConnectionLimits(t *testing.T) {
	s := Service{
		origin: "https://sigilo.example.test",
		profiles: map[string]ProviderConfig{
			"existing": {ID: "existing", Kind: "keycloak", Issuer: "https://idp.example.test/realms/dev", ClientID: "old"},
			"native":   {ID: "native", Kind: "openshift", Issuer: "https://oauth.example.test", ClientID: "native-client"},
		},
	}
	input := Connection{Source: "existing", Issuer: s.profiles["existing"].Issuer, ClientID: "new", Callback: s.origin + "/auth/callback/test"}
	cfg, err := s.connectionConfig("custom", input)
	if err != nil || !cfg.Managed || cfg.Callback != input.Callback || cfg.Issuer != input.Issuer {
		t.Fatal("configured issuer and exact callback were not accepted")
	}
	state := settings{ProviderSettings: ProviderSettings{Enabled: true}}
	if state.allows(cfg, profileRevision(cfg)) {
		t.Fatal("managed profile activated before an exact configuration test")
	}
	revision := profileRevision(cfg)
	cfg.Callback = s.origin + "/auth/callback/test-next"
	if profileRevision(cfg) == revision {
		t.Fatal("edited callback did not invalidate the proof")
	}
	for _, callback := range []string{"https://idp.example.test/auth/callback/test", s.origin + "/auth/callback/test?next=/",
		s.origin + "/auth/callback/existing", s.origin + "/auth/callback/test/other"} {
		bad := input
		bad.Callback = callback
		if _, err := s.connectionConfig("custom", bad); err == nil {
			t.Fatal("accepted an unapproved callback")
		}
	}
	input.Issuer += "-unprepared"
	if _, err := s.connectionConfig("custom", input); err == nil {
		t.Fatal("accepted an unapproved issuer")
	}
	if _, err := s.connectionConfig("custom", Connection{
		Source: "native", Issuer: s.profiles["native"].Issuer, ClientID: "native-client", Callback: s.origin + "/auth/callback/custom",
	}); err == nil {
		t.Fatal("accepted a native callback outside operator configuration")
	}
}
