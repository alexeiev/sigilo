package auth

import (
	"context"
	"crypto"
	"crypto/rsa"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
)

const (
	jwksLifetime    = 5 * time.Minute
	jwksRefreshWait = 10 * time.Second
	maxJWKSKeys     = 32
	maxKeyID        = 128
)

var errSigningKey = errors.New("trusted signing key unavailable")

type jwksCache struct {
	client *http.Client
	url    string
	now    func() time.Time

	mu          sync.Mutex
	keys        map[string]crypto.PublicKey
	expires     time.Time
	nextRefresh time.Time
	refreshing  chan struct{}
}

func (c *jwksCache) VerifySignature(ctx context.Context, token string) ([]byte, error) {
	signed, err := jose.ParseSigned(token, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil || len(signed.Signatures) != 1 {
		return nil, errSigningKey
	}
	id := signed.Signatures[0].Header.KeyID
	if id == "" || len(id) > maxKeyID {
		return nil, errSigningKey
	}
	key, expires, err := c.lookup(ctx, id)
	if err != nil {
		return nil, err
	}
	verifier := oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{key}}
	payload, err := verifier.VerifySignature(ctx, token)
	if err != nil || !c.now().Before(expires) {
		return nil, errSigningKey
	}
	return payload, nil
}

func (c *jwksCache) lookup(ctx context.Context, id string) (crypto.PublicKey, time.Time, error) {
	c.mu.Lock()
	now := c.now()
	if key := c.keys[id]; key != nil && now.Before(c.expires) {
		expires := c.expires
		c.mu.Unlock()
		return key, expires, nil
	}
	wait := c.refreshing
	if wait == nil && !now.Before(c.nextRefresh) {
		wait = make(chan struct{})
		c.refreshing = wait
		c.nextRefresh = now.Add(jwksRefreshWait)
		go c.refresh(context.WithoutCancel(ctx), wait)
	}
	c.mu.Unlock()

	if wait == nil {
		return nil, time.Time{}, errSigningKey
	}
	select {
	case <-ctx.Done():
		return nil, time.Time{}, ctx.Err()
	case <-wait:
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	key := c.keys[id]
	if key == nil || !c.now().Before(c.expires) {
		return nil, time.Time{}, errSigningKey
	}
	return key, c.expires, nil
}

func (c *jwksCache) refresh(ctx context.Context, wait chan struct{}) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	keys, err := c.fetch(ctx)

	c.mu.Lock()
	defer c.mu.Unlock()
	if err == nil {
		c.keys = keys
		c.expires = c.now().Add(jwksLifetime)
	}
	c.refreshing = nil
	close(wait)
}

func (c *jwksCache) fetch(ctx context.Context) (map[string]crypto.PublicKey, error) {
	var set jose.JSONWebKeySet
	if err := fetchJSON(ctx, c.client, c.url, "", &set); err != nil || len(set.Keys) > maxJWKSKeys {
		return nil, errSigningKey
	}
	keys := make(map[string]crypto.PublicKey, len(set.Keys))
	for _, jwk := range set.Keys {
		rsaKey, ok := jwk.Key.(*rsa.PublicKey)
		if !ok || (jwk.Use != "" && jwk.Use != "sig") ||
			(jwk.Algorithm != "" && jwk.Algorithm != string(jose.RS256)) {
			continue
		}
		if jwk.KeyID == "" || len(jwk.KeyID) > maxKeyID || keys[jwk.KeyID] != nil || rsaKey.N == nil ||
			rsaKey.N.BitLen() < 2048 || rsaKey.N.BitLen() > 8192 || rsaKey.E < 3 || rsaKey.E%2 == 0 {
			return nil, errSigningKey
		}
		keys[jwk.KeyID] = rsaKey
	}
	if len(keys) == 0 {
		return nil, errSigningKey
	}
	return keys, nil
}
