package orionweave.scope

import rego.v1

default allowed := false

allowed if {
	tier_allowed
	window_allowed
	ip_version_allowed
	ip_not_excluded
	ssrf_safe
	host_allowed
	port_allowed
	protocol_allowed
}

tier_allowed if {
	input.tier in data.scope.tiers_allowed
}

window_allowed if {
	now := time.parse_rfc3339_ns(input.time)
	start := time.parse_rfc3339_ns(data.scope.limits.window.start)
	end := time.parse_rfc3339_ns(data.scope.limits.window.end)
	now >= start
	now < end
}

ip_version_allowed if {
	not contains(input.ip, ":")
	4 in data.scope.in_scope.ip_versions
}

ip_version_allowed if {
	contains(input.ip, ":")
	6 in data.scope.in_scope.ip_versions
}

# Unconditionally blocked SSRF ranges (metadata, link-local, unspecified, CGNAT).
always_denied_cidrs := [
	"169.254.0.0/16",
	"0.0.0.0/8",
	"100.64.0.0/10",
	"fe80::/10",
	"fd00:ec2::254/128",
	"::/128",
]

private_cidrs := [
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"127.0.0.0/8",
	"::1/128",
	"fc00::/7",
]

is_always_denied_ip if {
	some cidr in always_denied_cidrs
	net.cidr_contains(cidr, input.ip)
}

is_private_ip if {
	some cidr in private_cidrs
	net.cidr_contains(cidr, input.ip)
}

ip_in_scope_cidrs if {
	some cidr in object.get(data.scope.in_scope, "cidrs", [])
	net.cidr_contains(cidr, input.ip)
}

has_excluded_cidrs if {
	count(object.get(data.scope.out_of_scope, "cidrs", [])) > 0
}

valid_input_ip if {
	is_string(input.ip)
	input.ip != ""
	net.cidr_contains("0.0.0.0/0", input.ip)
}

valid_input_ip if {
	is_string(input.ip)
	input.ip != ""
	net.cidr_contains("::/0", input.ip)
}

ip_in_excluded_cidrs if {
	some cidr in object.get(data.scope.out_of_scope, "cidrs", [])
	net.cidr_contains(cidr, input.ip)
}

ip_not_excluded if {
	not has_excluded_cidrs
	object.get(input, "ip", "") == ""
}

ip_not_excluded if {
	valid_input_ip
	not ip_in_excluded_cidrs
}

ssrf_safe if {
	not is_always_denied_ip
	not is_private_ip
}

ssrf_safe if {
	not is_always_denied_ip
	is_private_ip
	ip_in_scope_cidrs
}

ssrf_safe if {
	not is_always_denied_ip
	is_private_ip
	lower(input.host) in [lower(h) | some h in data.scope.in_scope.hosts]
}

host_not_excluded if {
	h := lower(input.host)
	not h in [lower(x) | some x in data.scope.out_of_scope.hosts]
}

host_allowed if {
	host_not_excluded
	lower(input.host) in [lower(h) | some h in data.scope.in_scope.hosts]
}

host_allowed if {
	host_not_excluded
	data.scope.in_scope.wildcard_policy == "auto_include"
	some wc in object.get(data.scope.in_scope, "wildcards", [])
	suffix := trim_prefix(lower(wc), "*")
	endswith(lower(input.host), suffix)
	lower(input.host) != trim_prefix(suffix, ".")
}

host_allowed if {
	host_not_excluded
	input.host == input.ip
	ip_in_scope_cidrs
}

port_allowed if {
	input.port in data.scope.in_scope.ports
}

# Passthrough tools skip HTTP path/method inspection; host/IP/port/tier/time already enforced above.
protocol_allowed if {
	object.get(input, "is_passthrough", false) == true
}

protocol_allowed if {
	object.get(input, "is_passthrough", false) == false
	not object.get(input, "is_connect", false)
	websocket_allowed
	not path_excluded
	not dangerous_url_hit
	method_allowed
}

websocket_allowed if {
	not object.get(input, "is_websocket_upgrade", false)
}

websocket_allowed if {
	input.tier == "intrusive"
}

matches_pattern(path, pattern) if {
	p := lower(pattern)
	endswith(p, "*")
	prefix := trim_suffix(p, "*")
	startswith(lower(path), prefix)
}

matches_pattern(path, pattern) if {
	p := lower(pattern)
	not endswith(p, "*")
	lower(path) == p
}

path_excluded if {
	some pat in data.scope.out_of_scope.paths
	matches_pattern(input.path, pat)
}

path_excluded if {
	some pat in object.get(data.scope.out_of_scope, "api_endpoints_excluded", [])
	matches_pattern(input.path, pat)
}

dangerous_url_hit if {
	some pat in data.scope.out_of_scope.dangerous_urls
	matches_pattern(input.path, pat)
}

method_not_blocked if {
	not upper(input.method) in [upper(m) | some m in data.scope.out_of_scope.methods_blocked]
}

is_login_endpoint if {
	ep := object.get(data.scope.in_scope, "login_endpoint", "")
	ep != ""
	lower(input.path) == lower(ep)
}

is_graphql_endpoint if {
	some ep in object.get(data.scope.in_scope, "graphql_endpoints", [])
	matches_pattern(input.path, ep)
}

graphql_ops_safe if {
	not object.get(input, "graphql_unparsable", false)
	ops := object.get(input, "graphql_ops", [])
	not "mutation" in ops
	not "subscription" in ops
}

method_allowed if {
	method_not_blocked
	input.tier == "intrusive"
}

method_allowed if {
	method_not_blocked
	input.tier in ["passive", "safe-active"]
	upper(input.method) in ["GET", "HEAD", "OPTIONS"]
	not is_graphql_endpoint
}

method_allowed if {
	method_not_blocked
	input.tier in ["passive", "safe-active"]
	upper(input.method) in ["GET", "HEAD", "OPTIONS"]
	is_graphql_endpoint
	graphql_ops_safe
	count(object.get(input, "graphql_ops", [])) > 0
}

method_allowed if {
	method_not_blocked
	input.tier in ["passive", "safe-active"]
	upper(input.method) == "POST"
	is_login_endpoint
}

method_allowed if {
	method_not_blocked
	input.tier in ["passive", "safe-active"]
	upper(input.method) == "POST"
	is_graphql_endpoint
	graphql_ops_safe
	count(object.get(input, "graphql_ops", [])) > 0
}
