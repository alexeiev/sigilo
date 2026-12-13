package secretproto

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestStrictEnvelope(t *testing.T) {
	valid := `{"crypto_version":1,"algorithm":"AES-256-GCM","nonce":"ICEiIyQlJicoKSor","ciphertext":"gVPBGQD3z9xDY9_a94cAc900LYMMBA","access_policy":"public"}`
	for _, input := range []string{
		valid + `{}`,
		strings.Replace(valid, `"nonce":`, `"nonce":"duplicate","nonce":`, 1),
		strings.Replace(valid, `"nonce":`, `"Nonce":`, 1),
		strings.Replace(valid, `"nonce":`, `"extra":`, 1),
		strings.Replace(valid, `"crypto_version":1`, `"crypto_version":2`, 1),
		strings.Replace(valid, `"access_policy":`, `"ttl_seconds":null,"access_policy":`, 1),
		strings.Replace(valid, "gVPBGQD3z9xDY9_a94cAc900LYMMBA", "gVPBGQD3z9xDY9_a94cAc900LYMMBB", 1),
	} {
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(input))
		req.Header.Set("Content-Type", "application/json")
		if _, err := DecodeCreation(req); err == nil {
			t.Fatal("invalid input accepted")
		}
	}
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(valid))
	req.Header.Set("Content-Type", "application/json")
	if _, err := DecodeCreation(req); err != nil {
		t.Fatal(err)
	}
	maximum := Envelope{1, "AES-256-GCM", "ICEiIyQlJicoKSor", base64.RawURLEncoding.EncodeToString(make([]byte, MaxPlaintext+16))}
	if err := maximum.Validate(MaxPlaintext); err != nil {
		t.Fatal("maximum size rejected")
	}
	if err := maximum.Validate(MaxPlaintext - 1); !errors.Is(err, ErrOversize) {
		t.Fatal("configured maximum ignored")
	}
}

func TestTokenUsesCanonicalDigest(t *testing.T) {
	token, want := NewToken()
	if digest, err := TokenDigest(token); err != nil || digest != want || len(token) != 43 {
		t.Fatal("invalid generated token")
	}
	if _, err := TokenDigest(token[:42] + "B"); err == nil {
		t.Fatal("noncanonical encoding accepted")
	}
}

func FuzzDecodeCreation(f *testing.F) {
	f.Add([]byte(`{"crypto_version":1,"algorithm":"AES-256-GCM","nonce":"ICEiIyQlJicoKSor","ciphertext":"gVPBGQD3z9xDY9_a94cAc900LYMMBA","access_policy":"public"}`))
	f.Add([]byte(`{"crypto_version":1,"crypto_version":1,"nonce":null}`))
	f.Add([]byte(`{}{}`))
	f.Add([]byte{0xff})
	decode := func(data []byte) (Creation, error) {
		req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(data))
		req.Header.Set("Content-Type", "application/json")
		return DecodeCreation(req)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		request, err := decode(data)
		if err != nil {
			return
		}
		if len(data) > CreateLimit || request.Envelope.Validate(MaxPlaintext) != nil {
			t.Fatal("creation accepted a body outside the contract")
		}
		canonical, err := json.Marshal(request)
		if err != nil {
			t.Fatal("accepted creation cannot be encoded")
		}
		again, err := decode(canonical)
		if err != nil || again.Envelope != request.Envelope || again.AccessPolicy != request.AccessPolicy {
			t.Fatal("accepted creation changed on round trip")
		}
	})
}
