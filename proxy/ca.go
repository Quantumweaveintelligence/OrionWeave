// Package proxy implements OrionWeave's per-job transparent HTTP(S) proxy.
package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"strings"
	"sync"
	"time"
)

// EphemeralCA holds an in-memory per-job CA certificate and private key.
// The private key never leaves proxy memory; tool containers receive CertPEM only.
type EphemeralCA struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	certPEM []byte

	mu    sync.RWMutex
	cache map[string]*tls.Certificate
}

// NewEphemeralCA generates an ECDSA P-256 CA constrained to in-scope DNS names and CIDRs.
func NewEphemeralCA(hosts, wildcards, cidrs []string, validity time.Duration) (*EphemeralCA, error) {
	if validity <= 0 {
		validity = 24 * time.Hour
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ca key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("generate serial: %w", err)
	}

	var permittedDNS []string
	for _, h := range hosts {
		h = strings.TrimSpace(strings.ToLower(h))
		if h != "" && net.ParseIP(h) == nil {
			permittedDNS = append(permittedDNS, h)
		}
	}
	for _, w := range wildcards {
		w = strings.TrimSpace(strings.ToLower(w))
		if strings.HasPrefix(w, "*.") {
			permittedDNS = append(permittedDNS, strings.TrimPrefix(w, "*"))
		}
	}

	var permittedIPs []*net.IPNet
	for _, c := range cidrs {
		_, ipNet, err := net.ParseCIDR(c)
		if err == nil {
			permittedIPs = append(permittedIPs, ipNet)
		}
	}
	for _, h := range hosts {
		if ip := net.ParseIP(strings.TrimSpace(h)); ip != nil {
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			permittedIPs = append(permittedIPs, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
		}
	}

	var excludedIPs []*net.IPNet
	if len(permittedDNS) == 0 {
		// Constrain DNS names when engagement is IP/CIDR-only.
		permittedDNS = []string{"invalid.orionweave.local"}
	}
	if len(permittedIPs) == 0 {
		// Deny all IP SANs when engagement is DNS-only.
		_, v4All, _ := net.ParseCIDR("0.0.0.0/0")
		_, v6All, _ := net.ParseCIDR("::/0")
		excludedIPs = []*net.IPNet{v4All, v6All}
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "OrionWeave Ephemeral Job CA",
			Organization: []string{"OrionWeave"},
		},
		NotBefore:                   now.Add(-1 * time.Minute),
		NotAfter:                    now.Add(validity),
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLenZero:              true,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         permittedDNS,
		PermittedIPRanges:           permittedIPs,
		ExcludedIPRanges:            excludedIPs,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("create ca cert: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse ca cert: %w", err)
	}

	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return &EphemeralCA{
		cert:    cert,
		key:     key,
		certPEM: pemBytes,
		cache:   make(map[string]*tls.Certificate),
	}, nil
}

// CertPEM returns the public CA certificate PEM for installation in tool containers.
func (ca *EphemeralCA) CertPEM() []byte {
	out := make([]byte, len(ca.certPEM))
	copy(out, ca.certPEM)
	return out
}

// LeafForHost returns a cached or newly signed leaf certificate with DNS or IP SAN.
func (ca *EphemeralCA) LeafForHost(host string) (*tls.Certificate, error) {
	host = strings.TrimSpace(strings.ToLower(host))
	if host == "" {
		return nil, fmt.Errorf("empty host for leaf cert")
	}

	ca.mu.RLock()
	if cached, ok := ca.cache[host]; ok {
		ca.mu.RUnlock()
		return cached, nil
	}
	ca.mu.RUnlock()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate leaf key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("generate leaf serial: %w", err)
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"OrionWeave"},
		},
		NotBefore:   now.Add(-1 * time.Minute),
		NotAfter:    ca.cert.NotAfter,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		// Omit CommonName on IP-SAN certs so OpenSSL does not evaluate CN against PermittedDNSDomains.
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.Subject.CommonName = host
		tmpl.DNSNames = []string{host}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return nil, fmt.Errorf("sign leaf cert for %s: %w", host, err)
	}
	leafCert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse leaf cert: %w", err)
	}

	tlsCert := &tls.Certificate{
		Certificate: [][]byte{der, ca.cert.Raw},
		PrivateKey:  key,
		Leaf:        leafCert,
	}

	ca.mu.Lock()
	ca.cache[host] = tlsCert
	ca.mu.Unlock()
	return tlsCert, nil
}
