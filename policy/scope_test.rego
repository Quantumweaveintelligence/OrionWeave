package orionweave.scope_test

import data.orionweave.scope.allowed
import rego.v1

base_scope := {
	"version": "1.0.0",
	"engagement_id": "eng-test",
	"in_scope": {
		"hosts": ["www.example.com", "api.example.com"],
		"wildcards": ["*.example.com"],
		"cidrs": ["10.10.0.0/16"],
		"ports": [80, 443, 8443],
		"ip_versions": [4],
		"wildcard_policy": "queue_for_admin",
		"login_endpoint": "/api/login",
		"graphql_endpoints": ["/graphql"],
	},
	"out_of_scope": {
		"hosts": ["payments.example.com"],
		"paths": ["/admin*"],
		"dangerous_urls": ["/logout", "/delete*"],
		"methods_blocked": ["DELETE"],
	},
	"tiers_allowed": ["passive", "safe-active"],
	"limits": {
		"max_rps": 10,
		"max_queue_depth": 50,
		"max_wait_ms": 2000,
		"window": {
			"tz": "Asia/Kolkata",
			"start": "2026-12-12T22:00:00+05:30",
			"end": "2026-12-13T04:00:00+05:30",
		},
		"hard_stop": true,
	},
}

test_safe_active_get_allowed if {
	allowed with data.scope as base_scope with input as {
		"host": "www.example.com",
		"ip": "93.184.216.34",
		"port": 443,
		"method": "GET",
		"path": "/",
		"tier": "safe-active",
		"time": "2026-12-12T23:00:00+05:30",
	}
}

test_dangerous_url_blocked if {
	not allowed with data.scope as base_scope with input as {
		"host": "www.example.com",
		"ip": "93.184.216.34",
		"port": 443,
		"method": "GET",
		"path": "/logout",
		"tier": "safe-active",
		"time": "2026-12-12T23:00:00+05:30",
	}
}

test_post_blocked_except_login if {
	not allowed with data.scope as base_scope with input as {
		"host": "api.example.com",
		"ip": "93.184.216.34",
		"port": 443,
		"method": "POST",
		"path": "/v1/users",
		"tier": "safe-active",
		"time": "2026-12-12T23:00:00+05:30",
	}
	allowed with data.scope as base_scope with input as {
		"host": "api.example.com",
		"ip": "93.184.216.34",
		"port": 443,
		"method": "POST",
		"path": "/api/login",
		"tier": "safe-active",
		"time": "2026-12-12T23:00:00+05:30",
	}
}

test_graphql_query_allowed_mutation_blocked if {
	allowed with data.scope as base_scope with input as {
		"host": "api.example.com",
		"ip": "93.184.216.34",
		"port": 8443,
		"method": "POST",
		"path": "/graphql",
		"tier": "safe-active",
		"time": "2026-12-12T23:00:00+05:30",
		"graphql_ops": ["query"],
	}
	not allowed with data.scope as base_scope with input as {
		"host": "api.example.com",
		"ip": "93.184.216.34",
		"port": 8443,
		"method": "POST",
		"path": "/graphql",
		"tier": "safe-active",
		"time": "2026-12-12T23:00:00+05:30",
		"graphql_ops": ["query", "mutation"],
	}
	not allowed with data.scope as base_scope with input as {
		"host": "api.example.com",
		"ip": "93.184.216.34",
		"port": 8443,
		"method": "POST",
		"path": "/graphql",
		"tier": "safe-active",
		"time": "2026-12-12T23:00:00+05:30",
		"graphql_unparsable": true,
	}
}

test_ssrf_private_in_cidr_allowed_metadata_always_denied if {
	allowed with data.scope as base_scope with input as {
		"host": "10.10.1.5",
		"ip": "10.10.1.5",
		"port": 80,
		"method": "GET",
		"path": "/",
		"tier": "safe-active",
		"time": "2026-12-12T23:00:00+05:30",
	}
	not allowed with data.scope as base_scope with input as {
		"host": "192.168.1.5",
		"ip": "192.168.1.5",
		"port": 80,
		"method": "GET",
		"path": "/",
		"tier": "safe-active",
		"time": "2026-12-12T23:00:00+05:30",
	}
	# Metadata denied even if added to cidrs
	scope_with_meta := json.patch(base_scope, [{"op": "add", "path": "/in_scope/cidrs/-", "value": "169.254.0.0/16"}])
	not allowed with data.scope as scope_with_meta with input as {
		"host": "169.254.169.254",
		"ip": "169.254.169.254",
		"port": 80,
		"method": "GET",
		"path": "/latest/meta-data/",
		"tier": "safe-active",
		"time": "2026-12-12T23:00:00+05:30",
	}
}

# Window boundary: request at exact start time must be allowed.
test_window_exact_start_boundary_allowed if {
	allowed with data.scope as base_scope with input as {
		"host": "www.example.com",
		"ip": "93.184.216.34",
		"port": 443,
		"method": "GET",
		"path": "/",
		"tier": "safe-active",
		"time": "2026-12-12T22:00:00+05:30",
	}
}

test_window_midnight_crossing_and_hard_stop if {
	not allowed with data.scope as base_scope with input as {
		"host": "www.example.com",
		"ip": "93.184.216.34",
		"port": 443,
		"method": "GET",
		"path": "/",
		"tier": "safe-active",
		"time": "2026-12-13T04:00:00+05:30",
	}
}

test_wildcard_queue_for_admin_blocks_unapproved_subdomain if {
	not allowed with data.scope as base_scope with input as {
		"host": "staging.example.com",
		"ip": "93.184.216.34",
		"port": 443,
		"method": "GET",
		"path": "/",
		"tier": "safe-active",
		"time": "2026-12-12T23:00:00+05:30",
	}
}

# --- New tests from must-fix item 5 ---

# DST duplicate hour: 2026-11-01 01:00-02:00 ET repeats on fall-back.
# Window: 00:30 EDT (-04:00) to 04:00 EST (-05:00). Both offsets of 01:30 are inside.
test_dst_fall_back_duplicate_hour_both_offsets_allowed if {
	dst_scope := json.patch(base_scope, [
		{"op": "replace", "path": "/limits/window/start", "value": "2026-11-01T00:30:00-04:00"},
		{"op": "replace", "path": "/limits/window/end", "value": "2026-11-01T04:00:00-05:00"},
	])
	# First 01:30 (still EDT, -04:00)
	allowed with data.scope as dst_scope with input as {
		"host": "www.example.com",
		"ip": "93.184.216.34",
		"port": 443,
		"method": "GET",
		"path": "/",
		"tier": "safe-active",
		"time": "2026-11-01T01:30:00-04:00",
	}
	# Second 01:30 (after fall-back, EST, -05:00)
	allowed with data.scope as dst_scope with input as {
		"host": "www.example.com",
		"ip": "93.184.216.34",
		"port": 443,
		"method": "GET",
		"path": "/",
		"tier": "safe-active",
		"time": "2026-11-01T01:30:00-05:00",
	}
}

# Intrusive tier: blocked when only passive/safe-active allowed.
test_intrusive_tier_blocked_when_not_in_tiers_allowed if {
	not allowed with data.scope as base_scope with input as {
		"host": "www.example.com",
		"ip": "93.184.216.34",
		"port": 443,
		"method": "GET",
		"path": "/",
		"tier": "intrusive",
		"time": "2026-12-12T23:00:00+05:30",
	}
}

# Intrusive tier: allowed when added to tiers_allowed, POST permitted.
test_intrusive_tier_allowed_when_in_tiers if {
	intrusive_scope := json.patch(base_scope, [
		{"op": "replace", "path": "/tiers_allowed", "value": ["passive", "safe-active", "intrusive"]},
	])
	allowed with data.scope as intrusive_scope with input as {
		"host": "www.example.com",
		"ip": "93.184.216.34",
		"port": 443,
		"method": "POST",
		"path": "/v1/update",
		"tier": "intrusive",
		"time": "2026-12-12T23:00:00+05:30",
	}
}

# auto_include wildcard: subdomain auto-allowed, but not bare domain or excluded host.
test_auto_include_wildcard_allows_subdomain if {
	auto_scope := json.patch(base_scope, [
		{"op": "replace", "path": "/in_scope/wildcard_policy", "value": "auto_include"},
	])
	allowed with data.scope as auto_scope with input as {
		"host": "staging.example.com",
		"ip": "93.184.216.34",
		"port": 443,
		"method": "GET",
		"path": "/",
		"tier": "safe-active",
		"time": "2026-12-12T23:00:00+05:30",
	}
	# excluded host still blocked even with auto_include
	not allowed with data.scope as auto_scope with input as {
		"host": "payments.example.com",
		"ip": "93.184.216.34",
		"port": 443,
		"method": "GET",
		"path": "/",
		"tier": "safe-active",
		"time": "2026-12-12T23:00:00+05:30",
	}
}

# Passthrough: host/IP/port/tier/time enforced, HTTP method/path skipped.
test_passthrough_skips_http_inspection if {
	allowed with data.scope as base_scope with input as {
		"host": "www.example.com",
		"ip": "93.184.216.34",
		"port": 443,
		"method": "POST",
		"path": "/admin/secret",
		"tier": "safe-active",
		"time": "2026-12-12T23:00:00+05:30",
		"is_passthrough": true,
	}
	# passthrough still blocked if host not in scope
	not allowed with data.scope as base_scope with input as {
		"host": "evil.com",
		"ip": "1.2.3.4",
		"port": 443,
		"method": "GET",
		"path": "/",
		"tier": "safe-active",
		"time": "2026-12-12T23:00:00+05:30",
		"is_passthrough": true,
	}
}

# WebSocket upgrade: blocked for non-intrusive, allowed for intrusive.
test_websocket_upgrade_blocked_non_intrusive if {
	not allowed with data.scope as base_scope with input as {
		"host": "www.example.com",
		"ip": "93.184.216.34",
		"port": 443,
		"method": "GET",
		"path": "/ws",
		"tier": "safe-active",
		"time": "2026-12-12T23:00:00+05:30",
		"is_websocket_upgrade": true,
	}
	intrusive_scope := json.patch(base_scope, [
		{"op": "replace", "path": "/tiers_allowed", "value": ["intrusive"]},
	])
	allowed with data.scope as intrusive_scope with input as {
		"host": "www.example.com",
		"ip": "93.184.216.34",
		"port": 443,
		"method": "GET",
		"path": "/ws",
		"tier": "intrusive",
		"time": "2026-12-12T23:00:00+05:30",
		"is_websocket_upgrade": true,
	}
}

# IPv6: allowed when 6 in ip_versions, blocked when only 4.
test_ipv6_allowed_when_configured if {
	v6_scope := json.patch(base_scope, [
		{"op": "replace", "path": "/in_scope/ip_versions", "value": [4, 6]},
		{"op": "add", "path": "/in_scope/cidrs/-", "value": "2001:db8::/32"},
	])
	allowed with data.scope as v6_scope with input as {
		"host": "2001:db8::1",
		"ip": "2001:db8::1",
		"port": 80,
		"method": "GET",
		"path": "/",
		"tier": "safe-active",
		"time": "2026-12-12T23:00:00+05:30",
	}
	# IPv6 blocked when only v4 allowed
	not allowed with data.scope as base_scope with input as {
		"host": "2001:db8::1",
		"ip": "2001:db8::1",
		"port": 80,
		"method": "GET",
		"path": "/",
		"tier": "safe-active",
		"time": "2026-12-12T23:00:00+05:30",
	}
}

# hard_stop false: window still enforced for new requests. hard_stop only
# controls in-flight drain vs kill at the proxy layer, not in Rego.
test_hard_stop_false_still_denies_after_window if {
	soft_scope := json.patch(base_scope, [
		{"op": "replace", "path": "/limits/hard_stop", "value": false},
	])
	not allowed with data.scope as soft_scope with input as {
		"host": "www.example.com",
		"ip": "93.184.216.34",
		"port": 443,
		"method": "GET",
		"path": "/",
		"tier": "safe-active",
		"time": "2026-12-13T10:00:00+05:30",
	}
}

# hard_stop missing: defaults to window enforced (fail closed).
test_hard_stop_missing_defaults_to_enforced if {
	no_hs_scope := json.remove(base_scope, ["/limits/hard_stop"])
	not allowed with data.scope as no_hs_scope with input as {
		"host": "www.example.com",
		"ip": "93.184.216.34",
		"port": 443,
		"method": "GET",
		"path": "/",
		"tier": "safe-active",
		"time": "2026-12-13T10:00:00+05:30",
	}
}

# CONNECT method: blocked (is_connect true triggers protocol_allowed denial).
test_connect_method_blocked if {
	not allowed with data.scope as base_scope with input as {
		"host": "www.example.com",
		"ip": "93.184.216.34",
		"port": 443,
		"method": "CONNECT",
		"path": "/",
		"tier": "safe-active",
		"time": "2026-12-12T23:00:00+05:30",
		"is_connect": true,
	}
}

# out_of_scope.cidrs: excluded /25 inside in-scope /24 denied even when host is in_scope.hosts;
# invalid/missing input.ip denied when exclusions exist.
test_out_of_scope_cidrs_and_invalid_input_ip if {
	excl_scope := json.patch(base_scope, [
		{"op": "add", "path": "/in_scope/cidrs/-", "value": "198.51.100.0/24"},
		{"op": "add", "path": "/out_of_scope/cidrs", "value": ["198.51.100.128/25"]},
	])
	# Allowed .10 inside /24 outside /25
	allowed with data.scope as excl_scope with input as {
		"host": "www.example.com",
		"ip": "198.51.100.10",
		"port": 443,
		"method": "GET",
		"path": "/",
		"tier": "safe-active",
		"time": "2026-12-12T23:00:00+05:30",
	}
	# Excluded .130 inside /25 denied even when host matches in_scope.hosts
	not allowed with data.scope as excl_scope with input as {
		"host": "www.example.com",
		"ip": "198.51.100.130",
		"port": 443,
		"method": "GET",
		"path": "/",
		"tier": "safe-active",
		"time": "2026-12-12T23:00:00+05:30",
	}
	# Unparseable "<nil>" and empty "" input.ip denied when exclusions exist
	not allowed with data.scope as excl_scope with input as {
		"host": "www.example.com",
		"ip": "<nil>",
		"port": 443,
		"method": "GET",
		"path": "/",
		"tier": "safe-active",
		"time": "2026-12-12T23:00:00+05:30",
	}
	not allowed with data.scope as excl_scope with input as {
		"host": "www.example.com",
		"ip": "",
		"port": 443,
		"method": "GET",
		"path": "/",
		"tier": "safe-active",
		"time": "2026-12-12T23:00:00+05:30",
	}
	# Unparseable "<nil>" denied even without exclusions
	not allowed with data.scope as base_scope with input as {
		"host": "www.example.com",
		"ip": "<nil>",
		"port": 443,
		"method": "GET",
		"path": "/",
		"tier": "safe-active",
		"time": "2026-12-12T23:00:00+05:30",
	}
}
