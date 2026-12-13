package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"os"
	"strings"

	"sigilo/backend/internal/secretproto"
)

const maxClientSecret = 2048

func loadProviderCredentialCipher(path string) (cipher.AEAD, error) {
	key, err := os.ReadFile(path)
	if err != nil || len(key) != 32 {
		return nil, ErrUnavailable
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrUnavailable
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func editableCredential(cfg ProviderConfig) bool {
	return isOIDC(cfg.Kind) && cfg.APIAudience == ""
}

func credentialContext(cfg ProviderConfig, source string) []byte {
	return []byte("sigilo-provider-credential-v1\x00" + source + "\x00" + cfg.ID + "\x00" + cfg.Issuer + "\x00" + cfg.ClientID)
}

func (s *Service) sealProviderCredential(cfg ProviderConfig, source, value string) ([]byte, error) {
	if !editableCredential(cfg) || len(value) > maxClientSecret || !validLabel(value, maxClientSecret) {
		return nil, secretproto.ErrInvalid
	}
	if s.providerCipher == nil {
		return nil, ErrUnavailable
	}
	raw := []byte(value)
	defer clear(raw)
	return s.providerCipher.Seal(nil, nil, raw, credentialContext(cfg, source)), nil
}

func (s *Service) providerCredential(cfg ProviderConfig) (string, error) {
	if len(cfg.credential) == 0 {
		raw, err := os.ReadFile(cfg.ClientSecretFile)
		if err != nil || len(raw) > 8192 {
			return "", ErrProvider
		}
		defer clear(raw)
		return strings.TrimSpace(string(raw)), nil
	}
	if s.providerCipher == nil || !editableCredential(cfg) {
		return "", ErrProvider
	}
	raw, err := s.providerCipher.Open(nil, nil, cfg.credential, credentialContext(cfg, cfg.source))
	if err != nil {
		return "", ErrProvider
	}
	defer clear(raw)
	return string(raw), nil
}
