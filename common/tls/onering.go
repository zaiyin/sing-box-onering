package tls

import (
	"fmt"
	"net"
	"strings"
)

// ParseOneRing splits the OneRing server name marker
// "onering:<origin>:<cover>" used by the WebSocket OneRing transport
// (ported from the original dharak36 build). Names that do not start with
// the marker are reported as not enabled and stay unchanged.
func ParseOneRing(name string) (origin, cover string, enabled bool, err error) {
	if !strings.HasPrefix(name, "onering:") {
		return "", "", false, nil
	}
	parts := strings.Split(name, ":")
	if len(parts) != 3 || !oneRingDomain(parts[1]) || !oneRingDomain(parts[2]) {
		return "", "", true, fmt.Errorf("OneRing requires onering:<origin DNS name>:<cover DNS name>")
	}
	return parts[1], parts[2], true, nil
}

func oneRingDomain(name string) bool {
	if len(name) == 0 || len(name) > 253 || net.ParseIP(name) != nil {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}
