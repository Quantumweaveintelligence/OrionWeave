//go:build ignore

// Exports ephemeral CA and in-scope / out-of-scope leaf certificates for Spike 03.
package main

import (
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/quantumweave/orionweave/proxy"
)

func main() {
	outDir := "."
	if len(os.Args) > 1 {
		outDir = os.Args[1]
	}
	ca, err := proxy.NewEphemeralCA(
		[]string{"www.example.com"},
		[]string{"*.example.com"},
		[]string{"10.10.0.0/16"},
		time.Hour,
	)
	if err != nil {
		fmt.Fprintf(os.Stderr, "NewEphemeralCA: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(filepath.Join(outDir, "ca.pem"), ca.CertPEM(), 0o644); err != nil {
		os.Exit(1)
	}
	for name, host := range map[string]string{
		"in_scope_dns.pem":     "www.example.com",
		"out_of_scope_dns.pem": "evil.com",
		"in_scope_ip.pem":      "10.10.1.5",
		"out_of_scope_ip.pem":  "192.168.1.5",
	} {
		leaf, err := ca.LeafForHost(host)
		if err != nil {
			fmt.Fprintf(os.Stderr, "LeafForHost(%s): %v\n", host, err)
			os.Exit(1)
		}
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Certificate[0]})
		if err := os.WriteFile(filepath.Join(outDir, name), pemBytes, 0o644); err != nil {
			os.Exit(1)
		}
	}
}
