package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net/netip"
	"testing"
	"time"
)

func TestRegisteredProviderLimits(t *testing.T) {
	networks, err := parseProviderNetworks("10.10.0.10/32 203.0.113.0/24")
	if err != nil {
		t.Fatal(err)
	}
	s := Service{origin: "https://sigilo.example.test", providerNetworks: networks}
	input := Connection{Kind: "keycloak", Issuer: "https://oidc.example.test/realms/dev", ClientID: "browser",
		Callback: s.origin + "/auth/callback/registration"}
	cfg, err := s.connectionConfig("registration", input)
	if err != nil || !cfg.registered || len(cfg.AllowedOrigins) != 1 || cfg.AllowedOrigins[0] != "https://oidc.example.test" {
		t.Fatal("expected a registered profile bound to the issuer origin")
	}
	if roots, err := providerTrust(cfg); err != nil || roots != nil {
		t.Fatal("expected system TLS trust when no private CA is supplied")
	}
	before := profileRevision(cfg)
	cfg.caPEM = "different CA"
	if profileRevision(cfg) == before {
		t.Fatal("changing the CA did not invalidate the test")
	}
	for _, issuer := range []string{
		"https://sigilo.example.test:443", "http://oidc.example.test", "https://127.0.0.1",
		"https://[::1]", "https://oidc.example.test:8443", "https://oidc.example.test?next=/",
		"https://user@oidc.example.test", "https://oidc.example.test/#", "https://oidc.example.test/a/../b",
	} {
		rejected := input
		rejected.Issuer = issuer
		if _, err := s.connectionConfig("registration", rejected); err == nil {
			t.Errorf("accepted issuer %s", issuer)
		}
	}
	s.providerNetworks = nil
	if _, err := s.connectionConfig("registration", input); err == nil {
		t.Fatal("registered without an egress policy")
	}
	for _, addr := range []string{"127.0.0.1", "169.254.169.254", "::1", "10.10.0.11", "172.30.0.1"} {
		if providerIPAllowed(netip.MustParseAddr(addr), networks) {
			t.Errorf("accepted address %s outside approved networks", addr)
		}
	}
	if !providerIPAllowed(netip.MustParseAddr("10.10.0.10"), networks) {
		t.Fatal("refused approved ingress address")
	}
}

func TestRegisteredProviderPEM(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := x509.Certificate{SerialNumber: big.NewInt(1), BasicConstraintsValid: true, IsCA: true,
		KeyUsage: x509.KeyUsageCertSign, NotAfter: time.Now().Add(time.Hour)}
	encode := func() string {
		t.Helper()
		der, err := x509.CreateCertificate(rand.Reader, &cert, &cert, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	ca := encode()
	if _, err := parseProviderCA(ca + "\n" + ca); err != nil {
		t.Fatal("refused valid CA bundle")
	}
	cert.IsCA, cert.KeyUsage = false, x509.KeyUsageDigitalSignature
	for _, value := range []string{encode(), "junk\n" + ca, ca + "junk", "-----BEGIN PRIVATE KEY-----\nAQ==\n-----END PRIVATE KEY-----", ""} {
		if _, err := parseProviderCA(value); err == nil {
			t.Fatal("accepted content other than CA PEM")
		}
	}
}
