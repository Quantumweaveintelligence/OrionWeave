package engine

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var (
	reValidJobID     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)
	reValidTableName = regexp.MustCompile(`^[a-zA-Z0-9_]{1,64}$`)
	reValidIfaceName = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,15}$`)
)

// AllowedDest is a typed IPv4 destination and sorted TCP port list.
type AllowedDest struct {
	IP    netip.Addr
	Ports []int
}

// NftRuleSpec holds typed inputs for generating a per-job-run nftables ruleset.
type NftRuleSpec struct {
	JobID               string
	BridgeName          string     // Dedicated per-job bridge (<= 15 chars, e.g. ow-br-<8hex>)
	TableName           string     // Dedicated inet table (e.g. ow_job_<8hex>)
	PauseIP             netip.Addr // Pause container IPv4 on BridgeName
	GatewayIP           netip.Addr // Bridge gateway IPv4 where proxy listens
	ProxyPort           int        // Transparent proxy TCP port (when SpeaksHTTP && !NeedsTLSPassthrough)
	ProxyUID            uint32     // Dedicated per-job host UID running the proxy (never shared across concurrent jobs)
	JobMark             uint32     // Non-zero conntrack mark for both sandbox and proxy flows
	DNSStubIP           netip.Addr // Optional local pinned DNS stub IPv4 (static map only, no upstream)
	DNSStubPort         int        // Optional local pinned DNS stub port
	AllowedDests        []AllowedDest
	ExcludedCIDRs       []netip.Prefix
	SpeaksHTTP          bool
	NeedsTLSPassthrough bool
	RateLimitPerSec     int
	RateLimitBurst      int // Defaults to RateLimitPerSec when RateLimitPerSec > 0
	AllowIPv6           bool
	ZAPAPIPort          int // Optional ZAP daemon port: loopback-only (non-local dropped)
}

// JobNetworkIDs deterministically derives a valid <=15-char bridge name,
// nft table name, and non-zero conntrack mark from jobID.
func JobNetworkIDs(jobID string) (bridgeName string, tableName string, jobMark uint32, err error) {
	if !reValidJobID.MatchString(jobID) {
		return "", "", 0, fmt.Errorf("invalid jobID %q", jobID)
	}
	sum := sha256.Sum256([]byte(jobID))
	short := fmt.Sprintf("%x", sum[:4]) // 8 hex chars
	bridgeName = "ow-br-" + short       // 14 chars <= 15 (IFNAMSIZ-1)
	tableName = "ow_job_" + short
	mark := binary.BigEndian.Uint32(sum[4:8])
	jobMark = 0x10000000 | (mark & 0x0fffffff)
	return bridgeName, tableName, jobMark, nil
}

// Validate checks all typed fields in NftRuleSpec before rendering nftables rules.
func (s NftRuleSpec) Validate() error {
	if !reValidJobID.MatchString(s.JobID) {
		return fmt.Errorf("invalid jobID %q", s.JobID)
	}
	if !reValidIfaceName.MatchString(s.BridgeName) {
		return fmt.Errorf("invalid bridgeName %q (must be 1..15 chars [a-zA-Z0-9_-])", s.BridgeName)
	}
	if !reValidTableName.MatchString(s.TableName) {
		return fmt.Errorf("invalid tableName %q", s.TableName)
	}
	if !s.PauseIP.IsValid() || !s.PauseIP.Is4() {
		return fmt.Errorf("invalid IPv4 PauseIP %v", s.PauseIP)
	}
	if !s.GatewayIP.IsValid() || !s.GatewayIP.Is4() {
		return fmt.Errorf("invalid IPv4 GatewayIP %v", s.GatewayIP)
	}
	if s.ProxyUID == 0 {
		return fmt.Errorf("ProxyUID must be non-zero")
	}
	if s.JobMark == 0 {
		return fmt.Errorf("JobMark must be non-zero")
	}
	if (s.SpeaksHTTP || s.NeedsTLSPassthrough) && (s.ProxyPort < 1 || s.ProxyPort > 65535) {
		return fmt.Errorf("invalid ProxyPort %d", s.ProxyPort)
	}
	if s.DNSStubPort != 0 {
		if s.DNSStubPort < 1 || s.DNSStubPort > 65535 {
			return fmt.Errorf("invalid DNSStubPort %d", s.DNSStubPort)
		}
		if !s.DNSStubIP.IsValid() || !s.DNSStubIP.Is4() {
			return fmt.Errorf("invalid IPv4 DNSStubIP %v", s.DNSStubIP)
		}
	}
	if s.ZAPAPIPort < 0 || s.ZAPAPIPort > 65535 {
		return fmt.Errorf("invalid ZAPAPIPort %d", s.ZAPAPIPort)
	}
	if s.RateLimitPerSec < 0 || s.RateLimitBurst < 0 {
		return fmt.Errorf("negative rate limit (%d, burst %d)", s.RateLimitPerSec, s.RateLimitBurst)
	}
	for _, d := range s.AllowedDests {
		if !d.IP.IsValid() || !d.IP.Is4() {
			return fmt.Errorf("invalid IPv4 destination %v", d.IP)
		}
		if len(d.Ports) == 0 {
			return fmt.Errorf("destination %s has no ports", d.IP)
		}
		for _, p := range d.Ports {
			if p < 1 || p > 65535 {
				return fmt.Errorf("invalid port %d for %s", p, d.IP)
			}
		}
	}
	for _, p := range s.ExcludedCIDRs {
		if !p.IsValid() {
			return fmt.Errorf("invalid excluded CIDR %v", p)
		}
		if p.Addr().Is4In6() {
			return fmt.Errorf("ipv4-mapped ipv6 excluded CIDR %s is not allowed", p)
		}
		if p.Masked() != p {
			return fmt.Errorf("excluded CIDR %s has host bits set (want %s)", p, p.Masked())
		}
	}
	return nil
}

func (s NftRuleSpec) normalizedExcludedCIDRs() (v4 []netip.Prefix, v6 []netip.Prefix) {
	seen := make(map[netip.Prefix]struct{}, len(s.ExcludedCIDRs))
	for _, p := range s.ExcludedCIDRs {
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	sort.Slice(v4, func(i, j int) bool { return v4[i].String() < v4[j].String() })
	sort.Slice(v6, func(i, j int) bool { return v6[i].String() < v6[j].String() })
	return v4, v6
}

func (s NftRuleSpec) normalizedDests() []AllowedDest {
	out := make([]AllowedDest, len(s.AllowedDests))
	for i, d := range s.AllowedDests {
		seen := make(map[int]struct{}, len(d.Ports))
		ports := make([]int, 0, len(d.Ports))
		for _, p := range d.Ports {
			if _, ok := seen[p]; !ok {
				seen[p] = struct{}{}
				ports = append(ports, p)
			}
		}
		sort.Ints(ports)
		out[i] = AllowedDest{IP: d.IP.Unmap(), Ports: ports}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].IP.Compare(out[j].IP) < 0
	})
	return out
}

func formatPortSet(ports []int) string {
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = strconv.Itoa(p)
	}
	if len(parts) == 1 {
		return parts[0]
	}
	return "{ " + strings.Join(parts, ", ") + " }"
}

// RenderSetupRuleset generates an atomic `nft -f -` transaction for a tool run.
// Caller must verify table non-existence first so a hash collision fails closed.
func RenderSetupRuleset(s NftRuleSpec) (string, error) {
	if err := s.Validate(); err != nil {
		return "", err
	}
	dests := s.normalizedDests()
	markHex := fmt.Sprintf("0x%08x", s.JobMark)
	redirectToProxy := s.SpeaksHTTP || s.NeedsTLSPassthrough

	var b strings.Builder
	// `create table` fails atomically with EEXIST if the table already exists, preventing silent merges.
	fmt.Fprintf(&b, "create table inet %s\n", s.TableName)
	fmt.Fprintf(&b, "table inet %s {\n", s.TableName)

	for _, cname := range []string{
		"allow_fwd",
		"antispoof_drop",
		"excluded_cidr_drop",
		"udp_drop",
		"default_drop_v6",
		"default_drop_fwd",
		"allow_proxy_in",
		"allow_dns_in",
		"default_drop_input",
		"allow_output",
		"default_drop_output",
		"redirect_cnt",
	} {
		fmt.Fprintf(&b, "  counter %s { }\n", cname)
	}
	if s.ZAPAPIPort > 0 {
		b.WriteString("  counter zap_api_drop { }\n")
	}

	v4Excl, v6Excl := s.normalizedExcludedCIDRs()

	// Prerouting filter chain: runs BEFORE dstnat (-10) so excluded CIDRs are dropped before DNAT/redirect.
	b.WriteString("\n  chain prerouting_filter {\n")
	b.WriteString("    type filter hook prerouting priority dstnat - 20; policy accept;\n")
	if !s.AllowIPv6 {
		fmt.Fprintf(&b, "    iifname %q meta nfproto ipv6 counter name default_drop_v6 drop\n", s.BridgeName)
	}
	for _, p := range v4Excl {
		fmt.Fprintf(&b, "    iifname %q ip daddr %s counter name excluded_cidr_drop drop\n", s.BridgeName, p)
	}
	for _, p := range v6Excl {
		fmt.Fprintf(&b, "    iifname %q ip6 daddr %s counter name excluded_cidr_drop drop\n", s.BridgeName, p)
	}
	b.WriteString("  }\n")

	// Declare one bounded (size 1) dynamic set for the shared per-job rate budget.
	if !redirectToProxy && s.RateLimitPerSec > 0 && len(dests) > 0 {
		b.WriteString("  set job_rate {\n")
		b.WriteString("    type ipv4_addr\n")
		b.WriteString("    flags dynamic\n")
		b.WriteString("    size 1\n")
		b.WriteString("  }\n")
	}

	// Forward chain: priority -10 ahead of Docker's FORWARD rules.
	// When redirectToProxy is true, DNAT moves HTTP traffic to `input`, so NO allow_fwd
	// rules are emitted here (a broken DNAT fails closed).
	b.WriteString("\n  chain forward {\n")
	b.WriteString("    type filter hook forward priority -10; policy accept;\n")
	b.WriteString("    ct state established,related accept\n")
	if !s.AllowIPv6 {
		fmt.Fprintf(&b, "    iifname %q meta nfproto ipv6 counter name default_drop_v6 drop\n", s.BridgeName)
	}
	fmt.Fprintf(&b, "    iifname %q ip saddr != %s counter name antispoof_drop drop\n", s.BridgeName, s.PauseIP)
	fmt.Fprintf(&b, "    iifname %q ct mark set %s\n", s.BridgeName, markHex)
	fmt.Fprintf(&b, "    iifname %q meta l4proto udp counter name udp_drop drop\n", s.BridgeName)
	if s.ZAPAPIPort > 0 {
		fmt.Fprintf(&b, "    iifname %q tcp dport %d counter name zap_api_drop drop\n", s.BridgeName, s.ZAPAPIPort)
	}
	for _, p := range v4Excl {
		fmt.Fprintf(&b, "    iifname %q ip daddr %s counter name excluded_cidr_drop drop\n", s.BridgeName, p)
	}
	for _, p := range v6Excl {
		fmt.Fprintf(&b, "    iifname %q ip6 daddr %s counter name excluded_cidr_drop drop\n", s.BridgeName, p)
	}

	if !redirectToProxy {
		rateClause := ""
		if s.RateLimitPerSec > 0 {
			burst := s.RateLimitBurst
			if burst == 0 {
				burst = s.RateLimitPerSec
			}
			rateClause = fmt.Sprintf(" ct state new update @job_rate { ip saddr limit rate %d/second burst %d packets }",
				s.RateLimitPerSec, burst)
		}
		for _, d := range dests {
			fmt.Fprintf(&b, "    iifname %q ip saddr %s ip daddr %s tcp dport %s%s counter name allow_fwd accept\n",
				s.BridgeName, s.PauseIP, d.IP, formatPortSet(d.Ports), rateClause)
		}
	}
	fmt.Fprintf(&b, "    iifname %q counter name default_drop_fwd drop\n", s.BridgeName)
	b.WriteString("  }\n")

	// Input chain: allows only return traffic, proxy listener (when HTTP), and pinned DNS stub.
	b.WriteString("\n  chain input {\n")
	b.WriteString("    type filter hook input priority -10; policy accept;\n")
	b.WriteString("    ct state established,related accept\n")
	if !s.AllowIPv6 {
		fmt.Fprintf(&b, "    iifname %q meta nfproto ipv6 counter name default_drop_v6 drop\n", s.BridgeName)
	}
	fmt.Fprintf(&b, "    iifname %q ip saddr != %s counter name antispoof_drop drop\n", s.BridgeName, s.PauseIP)
	fmt.Fprintf(&b, "    iifname %q ct mark set %s\n", s.BridgeName, markHex)
	if s.ZAPAPIPort > 0 {
		fmt.Fprintf(&b, "    iifname != \"lo\" tcp dport %d counter name zap_api_drop drop\n", s.ZAPAPIPort)
	}
	if redirectToProxy {
		fmt.Fprintf(&b, "    iifname %q ip saddr %s ip daddr %s tcp dport %d counter name allow_proxy_in accept\n",
			s.BridgeName, s.PauseIP, s.GatewayIP, s.ProxyPort)
	}
	if s.DNSStubPort > 0 {
		fmt.Fprintf(&b, "    iifname %q ip saddr %s ip daddr %s udp dport %d counter name allow_dns_in accept\n",
			s.BridgeName, s.PauseIP, s.DNSStubIP, s.DNSStubPort)
		fmt.Fprintf(&b, "    iifname %q ip saddr %s ip daddr %s tcp dport %d counter name allow_dns_in accept\n",
			s.BridgeName, s.PauseIP, s.DNSStubIP, s.DNSStubPort)
	}
	fmt.Fprintf(&b, "    iifname %q counter name default_drop_input drop\n", s.BridgeName)
	b.WriteString("  }\n")

	// Output chain: marks proxy-originated flows with JobMark and default-drops unallowed proxy egress.
	b.WriteString("\n  chain output {\n")
	b.WriteString("    type filter hook output priority -10; policy accept;\n")
	b.WriteString("    ct state established,related accept\n")
	fmt.Fprintf(&b, "    meta skuid %d ct mark set %s\n", s.ProxyUID, markHex)
	for _, p := range v4Excl {
		fmt.Fprintf(&b, "    meta skuid %d ip daddr %s counter name excluded_cidr_drop drop\n", s.ProxyUID, p)
	}
	for _, p := range v6Excl {
		fmt.Fprintf(&b, "    meta skuid %d ip6 daddr %s counter name excluded_cidr_drop drop\n", s.ProxyUID, p)
	}
	for _, d := range dests {
		fmt.Fprintf(&b, "    meta skuid %d ip daddr %s tcp dport %s counter name allow_output accept\n",
			s.ProxyUID, d.IP, formatPortSet(d.Ports))
	}
	fmt.Fprintf(&b, "    meta skuid %d counter name default_drop_output drop\n", s.ProxyUID)
	b.WriteString("  }\n")

	// Prerouting NAT chain: requires kernel >= 5.2 for inet-family nat.
	b.WriteString("\n  chain prerouting {\n")
	b.WriteString("    type nat hook prerouting priority dstnat - 10; policy accept;\n")
	if redirectToProxy {
		for _, d := range dests {
			fmt.Fprintf(&b, "    iifname %q ip saddr %s ip daddr %s tcp dport %s counter name redirect_cnt dnat ip to %s:%d\n",
				s.BridgeName, s.PauseIP, d.IP, formatPortSet(d.Ports), s.GatewayIP, s.ProxyPort)
		}
	}
	b.WriteString("  }\n")

	b.WriteString("}\n")
	return b.String(), nil
}

// RenderAbortRuleset generates an atomic `nft -f -` transaction that deletes and recreates
// the job table with drop-only chains (no ct state established,related accept, no DNAT).
func RenderAbortRuleset(s NftRuleSpec) (string, error) {
	if err := s.Validate(); err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "add table inet %s\n", s.TableName)
	fmt.Fprintf(&b, "delete table inet %s\n", s.TableName)
	fmt.Fprintf(&b, "table inet %s {\n", s.TableName)
	b.WriteString("  counter default_drop_fwd { }\n")
	b.WriteString("  counter default_drop_input { }\n")
	b.WriteString("  counter default_drop_output { }\n")

	b.WriteString("\n  chain forward {\n")
	b.WriteString("    type filter hook forward priority -10; policy accept;\n")
	fmt.Fprintf(&b, "    iifname %q counter name default_drop_fwd drop\n", s.BridgeName)
	b.WriteString("  }\n")

	b.WriteString("\n  chain input {\n")
	b.WriteString("    type filter hook input priority -10; policy accept;\n")
	fmt.Fprintf(&b, "    iifname %q counter name default_drop_input drop\n", s.BridgeName)
	b.WriteString("  }\n")

	b.WriteString("\n  chain output {\n")
	b.WriteString("    type filter hook output priority -10; policy accept;\n")
	fmt.Fprintf(&b, "    meta skuid %d counter name default_drop_output drop\n", s.ProxyUID)
	b.WriteString("  }\n")

	b.WriteString("\n  chain prerouting {\n")
	b.WriteString("    type nat hook prerouting priority dstnat - 10; policy accept;\n")
	b.WriteString("  }\n")
	b.WriteString("}\n")
	return b.String(), nil
}

// ConntrackDeleteArgs returns scoped `conntrack -D` argument lists for a job abort
// (by pause IP and shared job ct mark, never a global `conntrack -F`).
func ConntrackDeleteArgs(pauseIP netip.Addr, jobMark uint32) ([][]string, error) {
	if !pauseIP.IsValid() || !pauseIP.Is4() {
		return nil, fmt.Errorf("invalid IPv4 pauseIP %v", pauseIP)
	}
	if jobMark == 0 {
		return nil, fmt.Errorf("jobMark must be non-zero")
	}
	markHex := fmt.Sprintf("0x%08x", jobMark)
	return [][]string{
		{"-D", "-s", pauseIP.String()},
		{"-D", "-d", pauseIP.String()},
		{"-D", "-m", markHex},
	}, nil
}

var deniedIntelPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

var nat64Prefix = netip.MustParsePrefix("64:ff9b::/96")

func isDeniedIntelIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	ip = ip.Unmap()
	if !ip.Is4() {
		return true
	}
	for _, p := range deniedIntelPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// isDeniedOrNonPublicIP rejects invalid, IPv4-mapped non-public, loopback, RFC1918,
// CGNAT, link-local, multicast, unspecified, TEST-NET, metadata, and NAT64 addresses.
func isDeniedOrNonPublicIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	ip = ip.Unmap()
	if ip.Is4() {
		return isDeniedIntelIP(ip)
	}
	if nat64Prefix.Contains(ip) {
		return true
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified()
}

// RenderIntelRuleset generates an atomic `nft -f -` transaction for passive intel tools
// (such as subfinder). It permits outbound TCP 443 only to pinned public intel API IPs,
// explicitly rejects private/loopback/link-local/metadata IPs and any client target IPs,
// and drops all other IPv4/IPv6 traffic.
func RenderIntelRuleset(s NftRuleSpec, intelIPs []netip.Addr, targetIPs []netip.Addr) (string, error) {
	if err := s.Validate(); err != nil {
		return "", err
	}
	blocked := make(map[netip.Addr]struct{}, len(targetIPs))
	normalizedTargets := make([]netip.Addr, 0, len(targetIPs))
	for _, tip := range targetIPs {
		if tip.IsValid() {
			u := tip.Unmap()
			blocked[u] = struct{}{}
			if u.Is4() {
				normalizedTargets = append(normalizedTargets, u)
			}
		}
	}
	allowed := make([]netip.Addr, 0, len(intelIPs))
	seen := make(map[netip.Addr]struct{}, len(intelIPs))
	for _, ip := range intelIPs {
		ip = ip.Unmap()
		if isDeniedIntelIP(ip) {
			return "", fmt.Errorf("intel allowlist IP %v is private, reserved, or invalid", ip)
		}
		if _, isTarget := blocked[ip]; isTarget {
			return "", fmt.Errorf("intel allowlist IP %v overlaps with client target IP", ip)
		}
		if _, dup := seen[ip]; !dup {
			seen[ip] = struct{}{}
			allowed = append(allowed, ip)
		}
	}
	sort.Slice(allowed, func(i, j int) bool { return allowed[i].Compare(allowed[j]) < 0 })

	markHex := fmt.Sprintf("0x%08x", s.JobMark)
	var b strings.Builder
	fmt.Fprintf(&b, "create table inet %s\n", s.TableName)
	fmt.Fprintf(&b, "table inet %s {\n", s.TableName)
	b.WriteString("  counter antispoof_drop { }\n")
	b.WriteString("  counter allow_intel_fwd { }\n")
	b.WriteString("  counter default_drop_fwd { }\n")
	b.WriteString("  counter default_drop_input { }\n")
	b.WriteString("  counter default_drop_output { }\n")
	b.WriteString("  counter default_drop_v6 { }\n")
	if s.DNSStubPort > 0 {
		b.WriteString("  counter allow_dns_in { }\n")
	}

	b.WriteString("\n  chain forward {\n")
	b.WriteString("    type filter hook forward priority -10; policy accept;\n")
	b.WriteString("    ct state established,related accept\n")
	fmt.Fprintf(&b, "    iifname %q meta nfproto ipv6 counter name default_drop_v6 drop\n", s.BridgeName)
	fmt.Fprintf(&b, "    iifname %q ip saddr != %s counter name antispoof_drop drop\n", s.BridgeName, s.PauseIP)
	fmt.Fprintf(&b, "    iifname %q ct mark set %s\n", s.BridgeName, markHex)
	for _, tip := range normalizedTargets {
		fmt.Fprintf(&b, "    iifname %q ip daddr %s counter name default_drop_fwd drop\n", s.BridgeName, tip)
	}
	for _, ip := range allowed {
		fmt.Fprintf(&b, "    iifname %q ip saddr %s ip daddr %s tcp dport 443 counter name allow_intel_fwd accept\n",
			s.BridgeName, s.PauseIP, ip)
	}
	fmt.Fprintf(&b, "    iifname %q counter name default_drop_fwd drop\n", s.BridgeName)
	b.WriteString("  }\n")

	b.WriteString("\n  chain input {\n")
	b.WriteString("    type filter hook input priority -10; policy accept;\n")
	b.WriteString("    ct state established,related accept\n")
	fmt.Fprintf(&b, "    iifname %q meta nfproto ipv6 counter name default_drop_v6 drop\n", s.BridgeName)
	fmt.Fprintf(&b, "    iifname %q ip saddr != %s counter name antispoof_drop drop\n", s.BridgeName, s.PauseIP)
	fmt.Fprintf(&b, "    iifname %q ct mark set %s\n", s.BridgeName, markHex)
	if s.DNSStubPort > 0 {
		fmt.Fprintf(&b, "    iifname %q ip saddr %s ip daddr %s udp dport %d counter name allow_dns_in accept\n",
			s.BridgeName, s.PauseIP, s.DNSStubIP, s.DNSStubPort)
		fmt.Fprintf(&b, "    iifname %q ip saddr %s ip daddr %s tcp dport %d counter name allow_dns_in accept\n",
			s.BridgeName, s.PauseIP, s.DNSStubIP, s.DNSStubPort)
	}
	fmt.Fprintf(&b, "    iifname %q counter name default_drop_input drop\n", s.BridgeName)
	b.WriteString("  }\n")

	b.WriteString("\n  chain output {\n")
	b.WriteString("    type filter hook output priority -10; policy accept;\n")
	fmt.Fprintf(&b, "    meta skuid %d counter name default_drop_output drop\n", s.ProxyUID)
	b.WriteString("  }\n")

	b.WriteString("\n  chain prerouting {\n")
	b.WriteString("    type nat hook prerouting priority dstnat - 10; policy accept;\n")
	b.WriteString("  }\n")
	b.WriteString("}\n")
	return b.String(), nil
}
