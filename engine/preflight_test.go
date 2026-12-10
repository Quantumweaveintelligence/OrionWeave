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
		ExpectedRunsc: ExpectedRunscVersion,
		JobSubnet:     "172.31.0.0/24",
		RequireGVisor: true,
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
		})
		d.HasStaleFlows = func(string) (bool, error) { return true, nil }
		if err := Preflight(d); err == nil || !strings.Contains(err.Error(), "stale conntrack") {
			t.Fatalf("expected stale conntrack error, got %v", err)
		}
	})
}
