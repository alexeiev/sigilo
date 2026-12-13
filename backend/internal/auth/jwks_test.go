package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

func TestJWKSRotationExpiryAndBoundedRefresh(t *testing.T) {
	oldKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	token := func(id string, key *rsa.PrivateKey) string {
		t.Helper()
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key},
			new(jose.SignerOptions).WithHeader("kid", id))
		if err != nil {
			t.Fatal(err)
		}
		signed, err := signer.Sign([]byte(`{"sub":"synthetic"}`))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := signed.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	oldToken, newToken := token("previous", oldKey), token("current", newKey)

	var active atomic.Pointer[jose.JSONWebKey]
	active.Store(&jose.JSONWebKey{Key: &oldKey.PublicKey, KeyID: "previous", Use: "sig", Algorithm: "RS256"})
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Cache-Control") != "no-cache" {
			t.Error("JWKS refresh may reuse an upstream cached response")
		}
		key := active.Load()
		if key == nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{*key}})
	}))
	defer server.Close()
	var offset atomic.Int64
	start := time.Now()
	cache := &jwksCache{client: server.Client(), url: server.URL, now: func() time.Time {
		return start.Add(time.Duration(offset.Load()))
	}}
	verify := func(raw string, ok bool) {
		t.Helper()
		_, err := cache.VerifySignature(context.Background(), raw)
		if (err == nil) != ok {
			t.Errorf("signature acceptance: want %t, got error %v", ok, err)
		}
	}

	var concurrent sync.WaitGroup
	for range 12 {
		concurrent.Go(func() { verify(oldToken, true) })
	}
	concurrent.Wait()
	if calls.Load() != 1 {
		t.Fatalf("concurrent first verifications made %d fetches", calls.Load())
	}
	verify(newToken, false)
	if calls.Load() != 1 {
		t.Fatal("refresh cooldown ignored")
	}

	active.Store(&jose.JSONWebKey{Key: &newKey.PublicKey, KeyID: "current", Use: "sig", Algorithm: "RS256"})
	offset.Add(int64(jwksRefreshWait))
	for range 12 {
		concurrent.Go(func() { verify(newToken, true) })
	}
	concurrent.Wait()
	verify(oldToken, false)
	if calls.Load() != 2 {
		t.Fatal("rotation did not coalesce refresh or removed key caused additional fetch")
	}

	active.Store(nil)
	verify(newToken, true)
	offset.Add(int64(jwksLifetime))
	verify(newToken, false)
	verify(newToken, false)
	if calls.Load() != 3 {
		t.Fatal("failed refresh was repeated inside cooldown")
	}
}
