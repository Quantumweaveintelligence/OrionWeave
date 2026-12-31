package proxy

import (
	"fmt"
	"net/netip"
	"strings"

	contracts "github.com/quantumweave/orionweave/contracts/go"
)

var (
	alwaysDeniedPrefixes = mustPrefixes(
		"0.0.0.0/8",
		"100.64.0.0/10",
		"169.254.0.0/16",
		"fe80::/10",
		"fd00:ec2::254/128",
		"::/128",
	)
	privatePrefixes = mustPrefixes(
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"127.0.0.0/8",
		"::1/128",
		"fc00::/7",
	)
)

func mustPrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

// SSRFGuard validates IPs against unconditional metadata/link-local denylists,
// out-of-scope excluded CIDRs, and scope-permitted private ranges.
type SSRFGuard struct {
	scopeCIDRs    []netip.Prefix
	excludedCIDRs []netip.Prefix
	scopeHosts    map[string]struct{}
	allowV4       bool
	allowV6       bool
}

// NewSSRFGuard builds a guard from the engagement's in-scope CIDRs, excluded CIDRs, hosts, and IP versions.
func NewSSRFGuard(cidrs, excludedCIDRs, hosts []string, ipVersions []int) (*SSRFGuard, error) {
	g := &SSRFGuard{
		scopeHosts: make(map[string]struct{}, len(hosts)),
	}
	for _, c := range cidrs {
		p, err := contracts.ParseStrictCIDR(c)
		if err != nil {
			return nil, fmt.Errorf("invalid scope cidr %q: %w", c, err)
		}
		g.scopeCIDRs = append(g.scopeCIDRs, p)
	}
	for _, c := range excludedCIDRs {
		p, err := contracts.ParseStrictCIDR(c)
		if err != nil {
			return nil, fmt.Errorf("invalid excluded cidr %q: %w", c, err)
		}
		g.excludedCIDRs = append(g.excludedCIDRs, p)
	}
	for _, h := range hosts {
		g.scopeHosts[strings.ToLower(strings.TrimSpace(h))] = struct{}{}
	}
	for _, v := range ipVersions {
		if v == 4 {
			g.allowV4 = true
		} else if v == 6 {
			g.allowV6 = true
		}
	}
	return g, nil
}

// NormalizeIP parses an IP string, removes an IPv6 zone, and unmaps IPv4-mapped
// IPv6 addresses (::ffff:a.b.c.d -> a.b.c.d) for stable security-policy keys.
func NormalizeIP(raw string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid ip %q: %w", raw, err)
	}
	return addr.WithZone("").Unmap(), nil
}

// IPInScopeCIDRs reports whether the normalized IP falls inside any configured scope CIDR.
func (g *SSRFGuard) IPInScopeCIDRs(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, p := range g.scopeCIDRs {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// CheckDial validates that addr is permitted at dial time for host.
func (g *SSRFGuard) CheckDial(host string, rawIP string) (netip.Addr, error) {
	addr, err := NormalizeIP(rawIP)
	if err != nil {
		return netip.Addr{}, err
	}
	if addr.Is4() && !g.allowV4 {
		return netip.Addr{}, fmt.Errorf("ipv4 disabled in scope")
	}
	if addr.Is6() && !g.allowV6 {
		return netip.Addr{}, fmt.Errorf("ipv6 disabled in scope")
	}
	for _, p := range g.excludedCIDRs {
		if p.Contains(addr) {
			return netip.Addr{}, fmt.Errorf("ip %s in out_of_scope cidr %s", addr, p)
		}
	}
	for _, p := range alwaysDeniedPrefixes {
		if p.Contains(addr) {
			return netip.Addr{}, fmt.Errorf("ip %s in unconditionally denied SSRF range %s", addr, p)
		}
	}
	isPriv := false
	for _, p := range privatePrefixes {
		if p.Contains(addr) {
			isPriv = true
			break
		}
	}
	if isPriv {
		hostIP, hostIsIP := netip.ParseAddr(strings.TrimSpace(host))
		_, hostInScope := g.scopeHosts[strings.ToLower(strings.TrimSpace(host))]
		ipLiteralInScope := hostIsIP == nil && hostIP.Unmap() == addr && hostInScope
		if !g.IPInScopeCIDRs(addr) && !ipLiteralInScope {
			return netip.Addr{}, fmt.Errorf("private/loopback ip %s not in scope CIDRs or hosts", addr)
		}
	}
	return addr, nil
}
