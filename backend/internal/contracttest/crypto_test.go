package contracttest

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

func TestCryptoFixtures(t *testing.T) {
	var fixture struct {
		AAD     string `json:"aad_hex"`
		Vectors []struct {
			ID, Key, Nonce, Ciphertext string
			Plaintext                  string `json:"plaintext_hex"`
		}
	}
	raw, err := os.ReadFile("../../../tests/fixtures/crypto-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Vectors) != 2 {
		t.Fatal("expected both v1 fixtures")
	}
	aad := decodeHex(t, fixture.AAD)
	for _, v := range fixture.Vectors {
		t.Run(v.ID, func(t *testing.T) {
			key := decodeBase64(t, v.Key)
			nonce := decodeBase64(t, v.Nonce)
			want := decodeBase64(t, v.Ciphertext)
			plaintext := decodeHex(t, v.Plaintext)
			block, err := aes.NewCipher(key)
			if err != nil {
				t.Fatal(err)
			}
			gcm, err := cipher.NewGCM(block)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(gcm.Seal(nil, nonce, plaintext, aad), want) {
				t.Fatal("ciphertext differs from fixture")
			}
			clear, err := gcm.Open(nil, nonce, want, aad)
			if err != nil || !bytes.Equal(clear, plaintext) {
				t.Fatal("plaintext differs from fixture")
			}
			if _, err := gcm.Open(nil, nonce, want, []byte("sigilo:v2")); err == nil {
				t.Fatal("modified AAD accepted")
			}
			want[len(want)-1] ^= 1
			if _, err := gcm.Open(nil, nonce, want, aad); err == nil {
				t.Fatal("modified tag accepted")
			}
		})
	}
}

func decodeHex(t *testing.T, encoded string) []byte {
	t.Helper()
	data, err := hex.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func decodeBase64(t *testing.T, encoded string) []byte {
	t.Helper()
	data, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
