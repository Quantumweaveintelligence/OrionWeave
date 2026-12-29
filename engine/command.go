package engine

import (
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	contracts "github.com/quantumweave/orionweave/contracts/go"
)

var shellMetachars = regexp.MustCompile("[;|&$`(){}\\[\\]<>!#~*?]")
var domainLabelRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var numericLabelRe = regexp.MustCompile(`^(?:0x[0-9a-f]+|0[0-7]+|[0-9]+)$`)

// BuildArgv constructs the command argv from a manifest template, substituting typed slots.
// Targets must be valid netip.Addr values (no hostnames).
// Ports must be valid uint16 values.
// Returns an error if any target is a hostname, contains shell metacharacters,
// or if the template contains flags absent from the manifest's explicit allowlist.
func BuildArgv(m contracts.ToolManifest, targets []netip.Addr, ports []uint16, rate int) ([]string, error) {
	if err := checkAllowedFlags(m.CommandTemplate, m.AllowedFlags, m.ValueFlags...); err != nil {
		return nil, err
	}
	if isZAPManifest(m) {
		if err := validateZAPCommandTemplate(m.CommandTemplate); err != nil {
			return nil, err
		}
	}

	targetStrs := make([]string, len(targets))
	for i, t := range targets {
		targetStrs[i] = t.String()
	}

	return buildTemplateArgv(m.CommandTemplate, targetStrs, ports, rate)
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

func checkAllowedFlags(template, allowedFlags []string, valueFlags ...string) error {
	if len(allowedFlags) == 0 {
		return fmt.Errorf("manifest allowed_flags must not be empty")
	}
	bareAllowed := make(map[string]struct{}, len(allowedFlags))
	pinnedAllowed := make(map[string]map[string]struct{})
	seenEntries := make(map[string]struct{}, len(allowedFlags))

	for _, entry := range allowedFlags {
		if !validManifestFlag(entry) {
			return fmt.Errorf("invalid allowed flag %q", entry)
		}
		if _, exists := seenEntries[entry]; exists {
			return fmt.Errorf("duplicate allowed flag %q", entry)
		}
		seenEntries[entry] = struct{}{}

		if idx := strings.IndexByte(entry, '='); idx >= 0 {
			name := entry[:idx]
			val := entry[idx+1:]
			if strings.Contains(val, "..") {
				return fmt.Errorf("invalid allowed flag value in %q", entry)
			}
			if pinnedAllowed[name] == nil {
				pinnedAllowed[name] = make(map[string]struct{})
			}
			pinnedAllowed[name][entry] = struct{}{}
		} else {
			bareAllowed[entry] = struct{}{}
		}
	}

	valueSet := make(map[string]struct{}, len(valueFlags))
	for _, vf := range valueFlags {
		if _, ok := bareAllowed[vf]; !ok {
			return fmt.Errorf("value flag %q must be in manifest allowed_flags", vf)
		}
		if _, dup := valueSet[vf]; dup {
			return fmt.Errorf("duplicate value flag %q", vf)
		}
		valueSet[vf] = struct{}{}
	}

	seenPinned := make(map[string]struct{})
	for i := 0; i < len(template); i++ {
		part := template[i]
		if !strings.HasPrefix(part, "-") || part == "-" || part == "--" {
			continue
		}
		if idx := strings.IndexByte(part, '='); idx >= 0 {
			name := part[:idx]
			allowedVals, hasPinned := pinnedAllowed[name]
			if !hasPinned {
				return fmt.Errorf("flag %q with '=' value is not explicitly pinned in manifest allowed_flags", name)
			}
			if _, ok := allowedVals[part]; !ok {
				return fmt.Errorf("flag %q value is not in manifest allowed_flags", part)
			}
			if _, dup := seenPinned[name]; dup {
				return fmt.Errorf("duplicate pinned flag %q in command_template", name)
			}
			seenPinned[name] = struct{}{}
			continue
		}
		if _, hasPinned := pinnedAllowed[part]; hasPinned {
			return fmt.Errorf("pinned flag %q must use exact flag=value form from manifest allowed_flags", part)
		}
		if _, ok := bareAllowed[part]; !ok {
			return fmt.Errorf("flag %q is not in manifest allowed_flags", part)
		}
		if _, isVal := valueSet[part]; isVal {
			if i+1 >= len(template) {
				return fmt.Errorf("value flag %q is missing its value token", part)
			}
			i++ // next token is the flag's value, not an independent flag
		}
	}
	return nil
}

// manifestFlagRe allows either a bare flag (-x, --flag, --json_out) or an exact
// pinned flag=value entry. Comma-separated values support exact list flags such
// as Nuclei's protocol/tag filters. Values still reject '/', ':', whitespace,
// empty list items, and '..'.
var manifestFlagRe = regexp.MustCompile(`^--?[A-Za-z][A-Za-z0-9_-]*(?:=[A-Za-z0-9._-]+(?:,[A-Za-z0-9._-]+)*)?$`)

func validManifestFlag(flag string) bool {
	return manifestFlagRe.MatchString(flag)
}

func hasTemplateTargetSlot(template []string) bool {
	for _, token := range template {
		if token == "{{targets}}" {
			return true
		}
	}
	return false
}

// NormalizeInputTargets validates inputs and returns the canonical strings used by
// command argv and stdin, so tools cannot receive different targets through each path.
func NormalizeInputTargets(inputType string, raw []string) ([]string, error) {
	switch inputType {
	case "domains":
		out := make([]string, 0, len(raw))
		for _, target := range raw {
			domain, err := ValidateDomain(target)
			if err != nil {
				return nil, err
			}
			out = append(out, domain)
		}
		return out, nil
	case "urls":
		out := make([]string, 0, len(raw))
		for _, target := range raw {
			url, err := ValidateURL(target)
			if err != nil {
				return nil, err
			}
			out = append(out, url)
		}
		return out, nil
	default:
		addrs, err := ParseTargets(raw)
		if err != nil {
			return nil, err
		}
		out := make([]string, len(addrs))
		for i, addr := range addrs {
			out[i] = addr.String()
		}
		return out, nil
	}
}

// ValidateDomain checks that raw is a clean ASCII RFC 1123 hostname (no wildcards,
// no leading dash, no IP literals or ambiguous inet_aton forms, no whitespace, no shell metachars).
// ASCII punycode labels (xn--...) are accepted as-is; non-ASCII Unicode is rejected.
func ValidateDomain(raw string) (string, error) {
	if strings.ContainsAny(raw, " \t\n\r") {
		return "", fmt.Errorf("domain %q contains whitespace", raw)
	}
	for _, r := range raw {
		if r > 0x7f {
			return "", fmt.Errorf("non-ASCII domain %q rejected (use punycode xn-- form)", raw)
		}
	}
	d := strings.ToLower(strings.TrimSuffix(raw, "."))
	if d == "" || len(d) > 253 {
		return "", fmt.Errorf("domain %q has invalid length", raw)
	}
	if strings.HasPrefix(d, "-") {
		return "", fmt.Errorf("domain %q must not start with '-'", raw)
	}
	if shellMetachars.MatchString(raw) {
		return "", fmt.Errorf("domain %q contains shell metacharacters", raw)
	}
	if _, err := netip.ParseAddr(d); err == nil {
		return "", fmt.Errorf("domain %q is an IP literal, not a hostname", raw)
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("domain %q must have at least two labels", raw)
	}
	allNumeric := true
	for _, lbl := range labels {
		if !domainLabelRe.MatchString(lbl) {
			return "", fmt.Errorf("domain %q has invalid label %q", raw, lbl)
		}
		if !numericLabelRe.MatchString(lbl) {
			allNumeric = false
		}
	}
	if allNumeric || numericLabelRe.MatchString(labels[len(labels)-1]) {
		return "", fmt.Errorf("domain %q looks like a numeric/ambiguous IP notation", raw)
	}
	return d, nil
}

// ValidateURL checks that raw is a clean http/https URL without userinfo, fragments,
// whitespace, shell metachars, or control characters, and with a valid domain or IP host.
func ValidateURL(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", fmt.Errorf("URL is empty")
	}
	if strings.ContainsAny(raw, " \t\n\r") {
		return "", fmt.Errorf("URL %q contains whitespace", raw)
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("URL %q contains control character", raw)
		}
	}
	if strings.HasPrefix(raw, "-") {
		return "", fmt.Errorf("URL %q must not start with '-'", raw)
	}
	if strings.ContainsAny(raw, ";|`$<>\\") {
		return "", fmt.Errorf("URL %q contains forbidden metacharacters", raw)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("parse URL %q: %w", raw, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("URL %q scheme %q not allowed (only http/https)", raw, u.Scheme)
	}
	if u.User != nil {
		return "", fmt.Errorf("URL %q must not contain userinfo", raw)
	}
	host := u.Hostname()
	if host == "" {
		return "", fmt.Errorf("URL %q has empty host", raw)
	}
	if _, err := netip.ParseAddr(host); err != nil {
		if _, derr := ValidateDomain(host); derr != nil {
			return "", fmt.Errorf("URL %q has invalid host: %w", raw, derr)
		}
	}
	u.Fragment = ""
	return u.String(), nil
}

// BuildDomainArgv constructs argv for domain-input tools (subfinder, dnsx, tlsx, cdncheck).
func BuildDomainArgv(m contracts.ToolManifest, domains []string, ports []uint16, rate int) ([]string, error) {
	if err := checkAllowedFlags(m.CommandTemplate, m.AllowedFlags, m.ValueFlags...); err != nil {
		return nil, err
	}
	if isZAPManifest(m) {
		if err := validateZAPCommandTemplate(m.CommandTemplate); err != nil {
			return nil, err
		}
	}
	validated := make([]string, 0, len(domains))
	for _, raw := range domains {
		d, err := ValidateDomain(raw)
		if err != nil {
			return nil, err
		}
		validated = append(validated, d)
	}
	return buildTemplateArgv(m.CommandTemplate, validated, ports, rate)
}

// BuildURLArgv constructs argv for URL-input tools (httpx, katana, nuclei, zap).
func BuildURLArgv(m contracts.ToolManifest, urls []string, ports []uint16, rate int) ([]string, error) {
	if err := checkAllowedFlags(m.CommandTemplate, m.AllowedFlags, m.ValueFlags...); err != nil {
		return nil, err
	}
	if isZAPManifest(m) {
		if err := validateZAPCommandTemplate(m.CommandTemplate); err != nil {
			return nil, err
		}
	}
	validated := make([]string, 0, len(urls))
	for _, raw := range urls {
		u, err := ValidateURL(raw)
		if err != nil {
			return nil, err
		}
		validated = append(validated, u)
	}
	return buildTemplateArgv(m.CommandTemplate, validated, ports, rate)
}

var repeatableTargetFlags = map[string]struct{}{
	"-u": {}, "-d": {}, "-host": {}, "-target": {}, "-t": {}, "-i": {},
}

func buildTemplateArgv(template, targets []string, ports []uint16, rate int) ([]string, error) {
	portStrs := make([]string, len(ports))
	for i, p := range ports {
		portStrs[i] = strconv.Itoa(int(p))
	}
	var argv []string
	usedTargetFlag := false
	hasStandaloneTargets := false
	for i := 0; i < len(template); i++ {
		part := template[i]
		if part == "{{targets}}" {
			if i > 0 {
				if _, ok := repeatableTargetFlags[strings.ToLower(template[i-1])]; ok {
					flag := template[i-1]
					// Remove the flag already appended on the previous iteration and repeat per target.
					argv = argv[:len(argv)-1]
					for _, t := range targets {
						argv = append(argv, flag, t)
					}
					usedTargetFlag = true
					continue
				}
			}
			hasStandaloneTargets = true
			continue
		}
		expanded, err := expandSlot(part, targets, portStrs, rate)
		if err != nil {
			return nil, err
		}
		argv = append(argv, expanded...)
	}
	if hasStandaloneTargets && !usedTargetFlag {
		argv = append(argv, "--")
		argv = append(argv, targets...)
	}
	return argv, nil
}

func isZAPManifest(m contracts.ToolManifest) bool {
	return strings.EqualFold(m.Name, "zap") || strings.EqualFold(m.EngineFamily, "owasp-zap")
}

func validateZAPCommandTemplate(template []string) error {
	seenZ := false
	for i := 0; i < len(template); i++ {
		part := template[i]
		trimmed := strings.TrimSpace(part)
		lower := strings.ToLower(trimmed)
		if strings.Contains(lower, "zap-full-scan.py") || strings.Contains(lower, "zap-api-scan.py") {
			return fmt.Errorf("ZAP manifest may not invoke active scan script %q", part)
		}
		// -j (lowercase) enables modern/ajax spider in zap-baseline.py; -J (uppercase) is JSON report output.
		if trimmed == "-j" || lower == "-a" || lower == "--ajax" || lower == "--ajax-spider" {
			return fmt.Errorf("ZAP manifest may not include forbidden flag %q", part)
		}
		if trimmed == "-z" {
			if seenZ {
				return fmt.Errorf("duplicate ZAP -z flag")
			}
			seenZ = true
			if i+1 >= len(template) {
				return fmt.Errorf("ZAP -z flag missing value")
			}
			if err := validateZAPConfigArg(template[i+1]); err != nil {
				return err
			}
			i++
			continue
		}
		if strings.HasPrefix(trimmed, "-z") {
			return fmt.Errorf("ZAP -z flag must be a separate token from its value, got %q", part)
		}
		for _, sub := range strings.Fields(trimmed) {
			subLower := strings.ToLower(sub)
			if sub == "-j" || subLower == "-a" || subLower == "--ajax" || subLower == "--ajax-spider" ||
				subLower == "-addoninstall" || subLower == "-addonupdate" || subLower == "-cmd" ||
				strings.Contains(subLower, "ajaxspider.enabled=true") {
				return fmt.Errorf("ZAP manifest -z option contains forbidden token %q", sub)
			}
		}
	}
	return nil
}

func validateZAPConfigArg(val string) error {
	if strings.TrimSpace(val) == "" {
		return fmt.Errorf("ZAP -z value must not be empty")
	}
	if strings.ContainsAny(val, "\"'`;$|&\n\r") {
		return fmt.Errorf("ZAP -z value contains forbidden characters")
	}
	tokens := strings.Fields(val)
	if len(tokens) < 2 || len(tokens)%2 != 0 {
		return fmt.Errorf("ZAP -z value must consist of -config key=value pairs")
	}
	seen := make(map[string]bool, len(tokens)/2)
	for i := 0; i < len(tokens); i += 2 {
		if tokens[i] != "-config" {
			return fmt.Errorf("ZAP -z only allows -config pairs, got %q", tokens[i])
		}
		key, v, ok := strings.Cut(tokens[i+1], "=")
		if !ok || key == "" || v == "" {
			return fmt.Errorf("ZAP -z -config entry %q must be key=value", tokens[i+1])
		}
		if seen[key] {
			return fmt.Errorf("duplicate ZAP -z -config key %q", key)
		}
		seen[key] = true
		switch key {
		case "ajaxSpider.enabled":
			if v != "false" {
				return fmt.Errorf("ZAP -z -config %s must be false, got %q", key, v)
			}
		case "spider.maxChildren":
			if strings.ContainsAny(v, "+-") {
				return fmt.Errorf("ZAP -z -config %s must be 1..500, got %q", key, v)
			}
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > 500 {
				return fmt.Errorf("ZAP -z -config %s must be 1..500, got %q", key, v)
			}
		case "spider.maxDepth":
			if strings.ContainsAny(v, "+-") {
				return fmt.Errorf("ZAP -z -config %s must be 1..5, got %q", key, v)
			}
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > 5 {
				return fmt.Errorf("ZAP -z -config %s must be 1..5, got %q", key, v)
			}
		case "api.addrs.addr.name":
			if v != "127.0.0.1" {
				return fmt.Errorf("ZAP -z -config %s must be 127.0.0.1, got %q", key, v)
			}
		case "api.addrs.addr.regex":
			if v != "false" {
				return fmt.Errorf("ZAP -z -config %s must be false, got %q", key, v)
			}
		case "api.disablekey":
			if v != "true" {
				return fmt.Errorf("ZAP -z -config %s must be true, got %q", key, v)
			}
		default:
			return fmt.Errorf("disallowed ZAP -z -config key %q", key)
		}
	}
	return nil
}
