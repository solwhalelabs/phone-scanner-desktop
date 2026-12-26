package tools

import (
	"context"
	"net"
	"testing"
)

func TestScamShieldSchemeAndSSRFGuard(t *testing.T) {
	// Non-http(s) schemes must be rejected
	for _, bad := range []string{"file:///etc/passwd", "javascript:alert(1)", "ftp://example.com/file"} {
		if _, err := CheckURL(context.Background(), ScamShieldRequest{Input: bad, Live: false}, nil); err == nil {
			t.Fatalf("expected CheckURL to reject non-http(s) input %q", bad)
		}
	}

	// Private, loopback, link-local, metadata, CGNAT, and reserved IPs must be blocked
	blocked := []string{
		"127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1",
		"169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1",
		"::1", "fe80::1", "fc00::1", "::",
	}
	for _, s := range blocked {
		if !isPrivateOrReservedIP(net.ParseIP(s)) {
			t.Fatalf("expected %s to be blocked as private/reserved", s)
		}
	}

	// Public IPs must be allowed
	for _, s := range []string{"1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:4700:4700::1111"} {
		if isPrivateOrReservedIP(net.ParseIP(s)) {
			t.Fatalf("expected public IP %s to be allowed", s)
		}
	}

	// safeDialContext must refuse localhost and private IPs immediately
	if _, err := safeDialContext(context.Background(), "tcp", "127.0.0.1:443"); err == nil {
		t.Fatalf("expected safeDialContext to reject 127.0.0.1:443")
	}
	if _, err := safeDialContext(context.Background(), "tcp", "169.254.169.254:80"); err == nil {
		t.Fatalf("expected safeDialContext to reject 169.254.169.254:80")
	}
	if _, err := safeDialContext(context.Background(), "tcp", "localhost:443"); err == nil {
		t.Fatalf("expected safeDialContext to reject localhost:443")
	}
}
