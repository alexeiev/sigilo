package operational

import (
	"net"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
)

const clusterProfile = "cluster-single-primary"

var serviceDNS = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.svc(\.cluster\.local)?$`)

func IsClusterProfile() bool { return os.Getenv("SIGILO_TOPOLOGY") == clusterProfile }

func ValidTopology() bool {
	mode := os.Getenv("SIGILO_TOPOLOGY")
	return mode == "" || IsClusterProfile()
}

func ValidListen(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip.IsLoopback() || (IsClusterProfile() && ip.IsUnspecified())
}

// ValidPeer admits exact Kubernetes Service DNS names in the cluster profile.
// TLS hostname/certificate verification remains mandatory at each caller.
func ValidPeer(host string) bool {
	return net.ParseIP(host).IsLoopback() || (IsClusterProfile() && serviceDNS.MatchString(host))
}

func DistinctPeers(left, right string) bool {
	a, err := canonicalAddress(left)
	if err != nil {
		return false
	}
	b, err := canonicalAddress(right)
	return err == nil && a != b
}

func canonicalAddress(value string) (string, error) {
	host, port, err := net.SplitHostPort(value)
	if err != nil || !ValidPeer(host) {
		return "", ErrClosed
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return "", ErrClosed
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		host = ip.Unmap().String()
	} else {
		host = strings.TrimSuffix(host, ".cluster.local")
	}
	return net.JoinHostPort(host, strconv.FormatUint(n, 10)), nil
}
