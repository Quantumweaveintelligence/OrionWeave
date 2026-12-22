package proxy

import (
	"strings"
	"testing"
	"time"
)

func TestCertPEMContainsNoPrivateKey(t *testing.T) {
	ca, err := NewEphemeralCA([]string{"example.com"}, nil, nil, time.Hour)
	if err != nil {
		t.Fatalf("NewEphemeralCA: %v", err)
	}
	pemText := string(ca.CertPEM())
	if !strings.Contains(pemText, "BEGIN CERTIFICATE") {
		t.Fatalf("CertPEM missing CERTIFICATE block: %q", pemText)
	}
	if strings.Contains(pemText, "PRIVATE KEY") {
		t.Fatalf("CertPEM must never expose a PRIVATE KEY block")
	}
}
