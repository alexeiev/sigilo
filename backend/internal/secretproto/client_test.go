package secretproto

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

func TestClientVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../tests/fixtures/crypto-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Vectors []struct {
			ID         string `json:"id"`
			Plaintext  string `json:"plaintext_hex"`
			Key        string `json:"key"`
			Nonce      string `json:"nonce"`
			Ciphertext string `json:"ciphertext"`
		}
	}
	if err := json.Unmarshal(raw, &vectors); err != nil || len(vectors.Vectors) != 2 {
		t.Fatal("invalid fixture")
	}
	for _, vector := range vectors.Vectors {
		t.Run(vector.ID, func(t *testing.T) {
			text, err := hex.DecodeString(vector.Plaintext)
			if err != nil {
				t.Fatal(err)
			}
			key, keyErr := decode(vector.Key)
			nonce, nonceErr := decode(vector.Nonce)
			if keyErr != nil || len(key) != 32 || nonceErr != nil || len(nonce) != 12 {
				t.Fatal("invalid fixture")
			}
			envelope := sealWith(text, [32]byte(key), [12]byte(nonce))
			if envelope.Ciphertext != vector.Ciphertext || envelope.Nonce != vector.Nonce {
				t.Fatal("ciphertext differs from Web Crypto fixture")
			}
			result, err := Open(envelope, [32]byte(key))
			if err != nil || !bytes.Equal(result, text) {
				t.Fatal("vector decryption failed")
			}
			wrong := [32]byte(key)
			wrong[0] ^= 1
			if result, err := Open(envelope, wrong); result != nil || err == nil {
				t.Fatal("wrong key produced output")
			}
		})
	}
}
