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
