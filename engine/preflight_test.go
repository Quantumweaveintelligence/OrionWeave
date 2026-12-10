package engine

import (
	"errors"
	"strings"
	"testing"
)

func healthyPreflightDeps(sysctls map[string]string) PreflightDeps {
	return PreflightDeps{
		KernelRelease: func() (string, error) { return "7.0.0-1020-azure", nil },
		RunscVersion:  func() (string, error) { return "runsc version release-20261207.2", nil },
		ReadSysctl: func(k string) (string, error) {
			v, ok := sysctls[k]
			if !ok {
				return "", errors.New("not found")
			}
			return v, nil
		},
		WriteSysctl: func(k, v string) error {
			sysctls[k] = v
			return nil
		},
		Modprobe:      func(string) error { return nil },
		HasStaleFlows: func(string) (bool, error) { return false, nil },
		ExpectedRunsc:         ExpectedRunscVersion,
		DockerFirewallBackend: func() (string, error) { return "iptables", nil },
		JobSubnet:             "172.31.0.0/24",
		RequireGVisor:         true,
	}
}

func TestPreflightPassesAndAutoCorrectsSysctls(t *testing.T) {
	sysctls := map[string]string{
		"net.bridge.bridge-nf-call-iptables":  "0",
		"net.bridge.bridge-nf-call-ip6tables": "0",
		"net.netfilter.nf_conntrack_helper":   "1",
	}
	if err := Preflight(healthyPreflightDeps(sysctls)); err != nil {
		t.Fatalf("expected preflight to auto-correct sysctls and pass: %v", err)
	}
	if sysctls["net.bridge.bridge-nf-call-iptables"] != "1" ||
		sysctls["net.bridge.bridge-nf-call-ip6tables"] != "1" ||
		sysctls["net.netfilter.nf_conntrack_helper"] != "0" {
		t.Fatalf("unexpected final sysctl state: %+v", sysctls)
	}
}

func TestPreflightFailsClosed(t *testing.T) {
	t.Run("kernel_below_5_2", func(t *testing.T) {
		d := healthyPreflightDeps(map[string]string{
			"net.bridge.bridge-nf-call-iptables":  "1",
			"net.bridge.bridge-nf-call-ip6tables": "1",
		})
		d.KernelRelease = func() (string, error) { return "4.19.0-gvisor", nil }
		if err := Preflight(d); err == nil || !strings.Contains(err.Error(), "5.2") {
			t.Fatalf("expected kernel < 5.2 error, got %v", err)
		}
	})

	t.Run("runsc_version_mismatch", func(t *testing.T) {
		d := healthyPreflightDeps(map[string]string{
			"net.bridge.bridge-nf-call-iptables":  "1",
			"net.bridge.bridge-nf-call-ip6tables": "1",
			"net.netfilter.nf_conntrack_helper":   "0",
		})
		d.RunscVersion = func() (string, error) { return "runsc version release-20250101.0", nil }
		if err := Preflight(d); err == nil || !strings.Contains(err.Error(), "mismatch") {
			t.Fatalf("expected runsc version mismatch, got %v", err)
		}
	})

	t.Run("br_netfilter_missing", func(t *testing.T) {
		d := healthyPreflightDeps(map[string]string{})
		d.Modprobe = func(string) error { return errors.New("modprobe failed") }
		if err := Preflight(d); err == nil || !strings.Contains(err.Error(), "br_netfilter") {
			t.Fatalf("expected br_netfilter error, got %v", err)
		}
	})

	t.Run("bridge_nf_call_iptables_0_unwritable", func(t *testing.T) {
		d := healthyPreflightDeps(map[string]string{
			"net.bridge.bridge-nf-call-iptables":  "0",
			"net.bridge.bridge-nf-call-ip6tables": "1",
			"net.netfilter.nf_conntrack_helper":   "0",
		})
		d.WriteSysctl = func(string, string) error { return errors.New("permission denied") }
		if err := Preflight(d); err == nil || !strings.Contains(err.Error(), "bridge-nf-call-iptables") {
			t.Fatalf("expected iptables sysctl error, got %v", err)
		}
	})

	t.Run("bridge_nf_call_ip6tables_0_unwritable", func(t *testing.T) {
		d := healthyPreflightDeps(map[string]string{
			"net.bridge.bridge-nf-call-iptables":  "1",
			"net.bridge.bridge-nf-call-ip6tables": "0",
			"net.netfilter.nf_conntrack_helper":   "0",
		})
		d.WriteSysctl = func(string, string) error { return errors.New("permission denied") }
		if err := Preflight(d); err == nil || !strings.Contains(err.Error(), "bridge-nf-call-ip6tables") {
			t.Fatalf("expected ip6tables sysctl error, got %v", err)
		}
	})

	t.Run("stale_conntrack_flows", func(t *testing.T) {
		d := healthyPreflightDeps(map[string]string{
			"net.bridge.bridge-nf-call-iptables":  "1",
			"net.bridge.bridge-nf-call-ip6tables": "1",
			"net.netfilter.nf_conntrack_helper":   "0",
		})
		d.HasStaleFlows = func(string) (bool, error) { return true, nil }
		if err := Preflight(d); err == nil || !strings.Contains(err.Error(), "stale conntrack") {
			t.Fatalf("expected stale conntrack error, got %v", err)
		}
	})

	t.Run("untested_docker_firewall_backend", func(t *testing.T) {
		d := healthyPreflightDeps(map[string]string{
			"net.bridge.bridge-nf-call-iptables":  "1",
			"net.bridge.bridge-nf-call-ip6tables": "1",
			"net.netfilter.nf_conntrack_helper":   "0",
		})
		d.DockerFirewallBackend = func() (string, error) { return "nftables", nil }
		if err := Preflight(d); err == nil || !strings.Contains(err.Error(), "untested docker firewall backend") {
			t.Fatalf("expected untested docker firewall backend error, got %v", err)
		}
	})

	t.Run("empty_docker_firewall_backend_fails_closed", func(t *testing.T) {
		d := healthyPreflightDeps(map[string]string{
			"net.bridge.bridge-nf-call-iptables":  "1",
			"net.bridge.bridge-nf-call-ip6tables": "1",
			"net.netfilter.nf_conntrack_helper":   "0",
		})
		d.DockerFirewallBackend = func() (string, error) { return "", nil }
		if err := Preflight(d); err == nil || !strings.Contains(err.Error(), "untested docker firewall backend") {
			t.Fatalf("expected empty docker firewall backend to fail closed, got %v", err)
		}
	})

	t.Run("nf_conntrack_helper_unreadable_fails_closed", func(t *testing.T) {
		d := healthyPreflightDeps(map[string]string{
			"net.bridge.bridge-nf-call-iptables":  "1",
			"net.bridge.bridge-nf-call-ip6tables": "1",
		})
		d.KernelRelease = func() (string, error) { return "5.15.0-generic", nil }
		if err := Preflight(d); err == nil || !strings.Contains(err.Error(), "nf_conntrack_helper") {
			t.Fatalf("expected nf_conntrack_helper fail-closed error on 5.x kernel, got %v", err)
		}
	})
}

func TestPreflightKernelVersionIntegerComparison(t *testing.T) {
	baseSysctls := func() map[string]string {
		return map[string]string{
			"net.bridge.bridge-nf-call-iptables":  "1",
			"net.bridge.bridge-nf-call-ip6tables": "1",
			"net.netfilter.nf_conntrack_helper":   "0",
		}
	}
	for _, tc := range []struct {
		rel  string
		pass bool
	}{
		{"5.2.0-generic", true},
		{"5.10.0-28-amd64", true},
		{"6.1.0", true},
		{"7.0.0-1020-azure", true},
		{"5.1.99", false},
	} {
		t.Run(tc.rel, func(t *testing.T) {
			d := healthyPreflightDeps(baseSysctls())
			d.KernelRelease = func() (string, error) { return tc.rel, nil }
			err := Preflight(d)
			if tc.pass && err != nil {
				t.Fatalf("expected %s to pass, got %v", tc.rel, err)
			}
			if !tc.pass && err == nil {
				t.Fatalf("expected %s to fail, got nil", tc.rel)
			}
		})
	}
}
