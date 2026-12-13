package auth

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"sigilo/backend/internal/secretproto"
)

func TestProviderCredential(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, bytes.Repeat([]byte{1}, 32), 0600); err != nil {
		t.Fatal(err)
	}
	aead, err := loadProviderCredentialCipher(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	s := Service{providerCipher: aead}
	cfg := ProviderConfig{ID: "profile", Kind: "keycloak", Issuer: "https://idp.example/realms/test", ClientID: "client", source: "kc"}
	const value = "synthetic-client-credential"
	baseline := profileRevision(cfg)
	cfg.credential, err = s.sealProviderCredential(cfg, cfg.source, value)
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.sealProviderCredential(cfg, cfg.source, value)
	if err != nil || bytes.Equal(second, cfg.credential) || bytes.Contains(cfg.credential, []byte(value)) {
		t.Fatal("expected independently sealed credential")
	}
	if got, err := s.providerCredential(cfg); err != nil || got != value {
		t.Fatal("could not read sealed credential")
	}
	if profileRevision(cfg) == baseline {
		t.Fatal("previous login proof remained valid")
	}
	encoded, err := json.Marshal(cfg)
	if err != nil || bytes.Contains(encoded, []byte(value)) || bytes.Contains(encoded, []byte("credential")) {
		t.Fatal("credential serialized into provider config")
	}
	changed := cfg
	changed.ClientID = "another-client"
	if _, err := s.providerCredential(changed); !errors.Is(err, ErrProvider) {
		t.Fatal("accepted credential for a different client")
	}
	changed = cfg
	changed.source = "another-source"
	if _, err := s.providerCredential(changed); !errors.Is(err, ErrProvider) {
		t.Fatal("accepted credential from a different source")
	}
	changed = cfg
	changed.Kind = "openshift"
	if _, err := s.sealProviderCredential(changed, changed.source, value); !errors.Is(err, secretproto.ErrInvalid) {
		t.Fatal("accepted editable credential for native OAuth")
	}
}
