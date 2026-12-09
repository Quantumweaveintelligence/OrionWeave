package engine

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	contracts "github.com/quantumweave/orionweave/contracts/go"
)

// forbiddenFlags are flags that could redirect output, read config, or reroute traffic.
// A manifest must not contain these unless explicitly allowed in a future allowlist mechanism.
var forbiddenFlags = []string{"-o", "--output", "-list", "-config", "-proxy", "-http-proxy", "-resume"}

var shellMetachars = regexp.MustCompile("[;|&$`(){}\\[\\]<>!#~*?]")

// BuildArgv constructs the command argv from a manifest template, substituting typed slots.
// Targets must be valid netip.Addr values (no hostnames).
// Ports must be valid uint16 values.
// Returns an error if any target is a hostname, contains shell metacharacters,
// or if the template contains forbidden flags.
func BuildArgv(m contracts.ToolManifest, targets []netip.Addr, ports []uint16, rate int) ([]string, error) {
	if err := checkForbiddenFlags(m.CommandTemplate); err != nil {
		return nil, err
	}

	targetStrs := make([]string, len(targets))
	for i, t := range targets {
		targetStrs[i] = t.String()
	}

	portStrs := make([]string, len(ports))
	for i, p := range ports {
		portStrs[i] = strconv.Itoa(int(p))
	}

	var argv []string
	for _, part := range m.CommandTemplate {
		expanded, err := expandSlot(part, targetStrs, portStrs, rate)
		if err != nil {
			return nil, err
		}
		argv = append(argv, expanded...)
	}

	argv = append(argv, "--")
	for _, t := range targetStrs {
		argv = append(argv, t)
	}

	return argv, nil
}

// ParseTargets parses a list of target strings as netip.Addr values.
// Hostnames, IPs with shell metacharacters, and invalid addresses are rejected.
func ParseTargets(raw []string) ([]netip.Addr, error) {
	addrs := make([]netip.Addr, 0, len(raw))
	for _, s := range raw {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if shellMetachars.MatchString(s) {
			return nil, fmt.Errorf("target %q contains shell metacharacters", s)
		}
		if strings.ContainsAny(s, " \t\n\r") {
			return nil, fmt.Errorf("target %q contains whitespace (possible injection)", s)
		}
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("target %q is not a valid IP address (hostnames not allowed): %w", s, err)
		}
		addrs = append(addrs, addr)
	}
	return addrs, nil
}

func expandSlot(slot string, targets, ports []string, rate int) ([]string, error) {
	switch slot {
	case "{{targets}}":
		return nil, nil
	case "{{ports}}":
		return []string{strings.Join(ports, ",")}, nil
	case "{{rate}}":
		if rate < 1 {
			rate = 1
		}
		return []string{strconv.Itoa(rate)}, nil
	default:
		if strings.Contains(slot, "{{") {
			return nil, fmt.Errorf("unknown template slot in %q", slot)
		}
		return []string{slot}, nil
	}
}

func checkForbiddenFlags(template []string) error {
	for _, part := range template {
		lower := strings.ToLower(part)
		for _, f := range forbiddenFlags {
			if lower == f || strings.HasPrefix(lower, f+"=") {
				return fmt.Errorf("forbidden flag %q in command template", part)
			}
		}
	}
	return nil
}
