package auth

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/netip"
	"strings"

	"sigilo/backend/internal/secretproto"
)

const maxProviderCA = 16 << 10

func registrationIssuer(value string) (string, error) {
	u, err := endpoint(value)
	if err != nil || len(value) > 1024 || strings.HasSuffix(value, "/") ||
		u.RawPath != "" || strings.Contains(value, "%") || u.Host != strings.ToLower(u.Host) ||
		(u.Port() != "" && u.Port() != "443") || (u.Host != u.Hostname() && u.Host != u.Hostname()+":443") {
		return "", secretproto.ErrInvalid
	}
	host := u.Hostname()
	if len(host) > 253 || !strings.Contains(host, ".") || strings.HasSuffix(host, ".") ||
		strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") {
		return "", secretproto.ErrInvalid
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return "", secretproto.ErrInvalid
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' ||
			strings.ContainsFunc(label, func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' }) {
			return "", secretproto.ErrInvalid
		}
	}
	for _, part := range strings.Split(u.Path, "/") {
		if part == "." || part == ".." {
			return "", secretproto.ErrInvalid
		}
	}
	return u.Scheme + "://" + u.Host, nil
}

func parseProviderCA(value string) (*x509.CertPool, error) {
	if len(value) > maxProviderCA {
		return nil, secretproto.ErrInvalid
	}
	remaining := bytes.TrimSpace([]byte(value))
	roots := x509.NewCertPool()
	count := 0
	for len(remaining) > 0 {
		const begin = "-----BEGIN CERTIFICATE-----"
		const end = "-----END CERTIFICATE-----"
		until := bytes.Index(remaining, []byte(end))
		if !bytes.HasPrefix(remaining, []byte(begin)) || until < len(begin) ||
			bytes.Contains(remaining[len(begin):until], []byte("-----")) {
			return nil, secretproto.ErrInvalid
		}
		block, rest := pem.Decode(remaining[:until+len(end)])
		if block == nil || len(rest) != 0 || len(block.Headers) != 0 {
			return nil, secretproto.ErrInvalid
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.BasicConstraintsValid || !cert.IsCA ||
			(cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageCertSign == 0) {
			return nil, secretproto.ErrInvalid
		}
		roots.AddCert(cert)
		count++
		remaining = bytes.TrimSpace(remaining[until+len(end):])
	}
	if count == 0 {
		return nil, secretproto.ErrInvalid
	}
	return roots, nil
}

func parseProviderNetworks(value string) ([]netip.Prefix, error) {
	var networks []netip.Prefix
	for _, item := range strings.Fields(value) {
		prefix, err := netip.ParsePrefix(item)
		if err != nil || prefix.Bits() == 0 || prefix.Addr().Is4In6() {
			return nil, ErrUnavailable
		}
		networks = append(networks, prefix.Masked())
	}
	return networks, nil
}

func providerIPAllowed(ip netip.Addr, networks []netip.Prefix) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	for _, prefix := range networks {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func (s *Service) dialRegisteredProvider(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil || port != "443" {
		return nil, ErrProvider
	}
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host+".")
	if err != nil {
		return nil, ErrProvider
	}
	dialer := net.Dialer{}
	for _, ip := range addresses {
		if providerIPAllowed(ip, s.providerNetworks) {
			conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
			if err == nil {
				return conn, nil
			}
		}
	}
	return nil, ErrProvider
}
