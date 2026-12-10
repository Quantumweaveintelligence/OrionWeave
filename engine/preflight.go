package engine

import (
	"fmt"
	"strconv"
	"strings"
)

const ExpectedRunscVersion = "release-20261207.2"

// PreflightDeps abstracts host OS checks so Preflight is unit-testable on any platform.
type PreflightDeps struct {
	KernelRelease         func() (string, error)
	RunscVersion          func() (string, error)
	DockerFirewallBackend func() (string, error)
	ReadSysctl            func(key string) (string, error)
	WriteSysctl           func(key, val string) error
	Modprobe              func(module string) error
	HasStaleFlows         func(subnet string) (bool, error)
	ExpectedRunsc         string
	JobSubnet             string
	RequireGVisor         bool
}

// ParseKernelMajorMinor extracts major and minor version numbers from uname -r (e.g. "7.0.0-1020-azure").
func ParseKernelMajorMinor(rel string) (int, int, error) {
	rel = strings.TrimSpace(rel)
	parts := strings.SplitN(rel, ".", 3)
	if len(parts) < 2 {
		return 0, 0, fmt.Errorf("unparsable kernel release %q", rel)
	}
	maj, err := strconv.Atoi(parts[0])
	if err != nil {
		return 0, 0, fmt.Errorf("invalid kernel major %q: %w", parts[0], err)
	}
	minStr := parts[1]
	for i, ch := range minStr {
		if ch < '0' || ch > '9' {
			minStr = minStr[:i]
			break
		}
	}
	min, err := strconv.Atoi(minStr)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid kernel minor %q: %w", parts[1], err)
	}
	return maj, min, nil
}

// Preflight asserts kernel >= 5.2, pinned runsc, br_netfilter, bridge sysctls,
// nf_conntrack_helper=0, and no stale conntrack entries on JobSubnet. Fails closed.
func Preflight(d PreflightDeps) error {
	rel, err := d.KernelRelease()
	if err != nil {
		return fmt.Errorf("preflight kernel release: %w", err)
	}
	maj, min, err := ParseKernelMajorMinor(rel)
	if err != nil {
		return fmt.Errorf("preflight kernel version: %w", err)
	}
	if maj < 5 || (maj == 5 && min < 2) {
		return fmt.Errorf("kernel %d.%d < 5.2 (required for inet-family nat)", maj, min)
	}

	if d.RequireGVisor {
		expected := d.ExpectedRunsc
		if expected == "" {
			expected = ExpectedRunscVersion
		}
		ver, err := d.RunscVersion()
		if err != nil {
			return fmt.Errorf("preflight runsc version: %w", err)
		}
		if !strings.Contains(ver, expected) {
			return fmt.Errorf("runsc version mismatch: expected %q, got %q", expected, strings.TrimSpace(ver))
		}
	}

	// Ensure br_netfilter is loaded before checking bridge sysctls.
	if _, err := d.ReadSysctl("net.bridge.bridge-nf-call-iptables"); err != nil {
		if err := d.Modprobe("br_netfilter"); err != nil {
			return fmt.Errorf("br_netfilter kernel module required for bridge traffic filtering: %w", err)
		}
	}

	for _, key := range []string{
		"net.bridge.bridge-nf-call-iptables",
		"net.bridge.bridge-nf-call-ip6tables",
	} {
		val, err := d.ReadSysctl(key)
		if err != nil {
			return fmt.Errorf("read sysctl %s: %w", key, err)
		}
		if strings.TrimSpace(val) != "1" {
			if err := d.WriteSysctl(key, "1"); err != nil {
				return fmt.Errorf("set sysctl %s=1: %w", key, err)
			}
			val2, err := d.ReadSysctl(key)
			if err != nil || strings.TrimSpace(val2) != "1" {
				return fmt.Errorf("sysctl %s failed to remain 1", key)
			}
		}
	}

	// Disable automatic conntrack helper assignment so `related` cannot admit helper expectations.
	// Linux 6.0+ removed nf_conntrack_helper (always off); on 5.x kernels it must be readable and 0.
	ctHelperVal, err := d.ReadSysctl("net.netfilter.nf_conntrack_helper")
	if err != nil && maj < 6 {
		_ = d.Modprobe("nf_conntrack")
		ctHelperVal, err = d.ReadSysctl("net.netfilter.nf_conntrack_helper")
		if err != nil {
			return fmt.Errorf("read sysctl net.netfilter.nf_conntrack_helper: %w", err)
		}
	}
	if err == nil && strings.TrimSpace(ctHelperVal) != "0" {
		if err := d.WriteSysctl("net.netfilter.nf_conntrack_helper", "0"); err != nil {
			return fmt.Errorf("disable net.netfilter.nf_conntrack_helper: %w", err)
		}
	}

	if d.DockerFirewallBackend != nil {
		backend, err := d.DockerFirewallBackend()
		if err != nil {
			return fmt.Errorf("preflight docker firewall backend: %w", err)
		}
		b := strings.ToLower(strings.TrimSpace(backend))
		switch b {
		case "iptables", "iptables-nft", "iptables-legacy":
		default:
			return fmt.Errorf("untested docker firewall backend %q (only iptables supported)", strings.TrimSpace(backend))
		}
	}

	if d.JobSubnet != "" && d.HasStaleFlows != nil {
		stale, err := d.HasStaleFlows(d.JobSubnet)
		if err != nil {
			return fmt.Errorf("check stale conntrack flows for %s: %w", d.JobSubnet, err)
		}
		if stale {
			return fmt.Errorf("stale conntrack entries still present for job subnet %s", d.JobSubnet)
		}
	}
	return nil
}
