package contracts

import (
	"encoding/json"
	"testing"
)

func TestScopeRecordRoundTripAndHash(t *testing.T) {
	scope := ScopeRecord{
		Version:      "1.0.0",
		EngagementID: "eng-001",
		InScope: InScope{
			Hosts:          []string{"www.example.com", "api.example.com"},
			Ports:          []int{80, 443, 8443},
			IPVersions:     []int{4},
			WildcardPolicy: "queue_for_admin",
		},
		OutOfScope: OutOfScope{
			Hosts:          []string{"payments.example.com"},
			Paths:          []string{"/admin*"},
			DangerousURLs:  []string{"/logout", "/unsubscribe"},
			MethodsBlocked: []string{"DELETE"},
		},
		TiersAllowed: []Tier{TierPassive, TierSafeActive},
		Limits: ScopeLimits{
			MaxRPS:        10,
			MaxQueueDepth: 100,
			MaxWaitMS:     5000,
			Window: ScopeWindow{
				TZ:    "Asia/Kolkata",
				Start: "2026-12-12T22:00:00+05:30",
				End:   "2026-12-13T04:00:00+05:30",
			},
			HardStop: true,
		},
	}

	b, err := json.Marshal(scope)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got ScopeRecord
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.EngagementID != scope.EngagementID {
		t.Fatalf("expected engagement_id %q, got %q", scope.EngagementID, got.EngagementID)
	}
	h1, err := scope.SHA256()
	if err != nil || len(h1) != 64 {
		t.Fatalf("expected 64-char sha256, got %q, err=%v", h1, err)
	}
}

func TestScopeRecord_OutOfScopeCIDRsAndStrictValidation(t *testing.T) {
	base := ScopeRecord{
		Version:      "1.0.0",
		EngagementID: "eng-cidr",
		InScope: InScope{
			Hosts:          []string{"www.example.com"},
			CIDRs:          []string{"198.51.100.0/24"},
			Ports:          []int{443},
			IPVersions:     []int{4, 6},
			WildcardPolicy: "queue_for_admin",
		},
		OutOfScope: OutOfScope{
			Hosts:          []string{},
			Paths:          []string{},
			DangerousURLs:  []string{},
			MethodsBlocked: []string{},
		},
		TiersAllowed: []Tier{TierPassive},
		Limits: ScopeLimits{
			MaxRPS:        5,
			MaxQueueDepth: 10,
			MaxWaitMS:     1000,
			Window: ScopeWindow{
				TZ:    "UTC",
				Start: "2026-12-12T00:00:00Z",
				End:   "2026-12-13T00:00:00Z",
			},
			HardStop: true,
		},
	}

	if err := base.Validate(); err != nil {
		t.Fatalf("1.0.0 base failed: %v", err)
	}
	h100, err := base.SHA256()
	if err != nil {
		t.Fatal(err)
	}

	// 1.1.0 with empty cidrs must hash identically to 1.1.0 without cidrs (omitted when empty).
	v110 := base
	v110.Version = "1.1.0"
	v110.OutOfScope.CIDRs = nil
	hEmpty, err := v110.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	v110.OutOfScope.CIDRs = []string{}
	hEmptySlice, err := v110.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	if hEmpty != hEmptySlice || hEmpty == h100 {
		t.Fatalf("unexpected hash behavior: h100=%s hEmpty=%s hEmptySlice=%s", h100, hEmpty, hEmptySlice)
	}

	// 1.1.0 with valid IPv4 + IPv6 excluded CIDRs passes and changes SHA256.
	v110.OutOfScope.CIDRs = []string{"198.51.100.128/25", "2001:db8:1:8000::/49"}
	if err := v110.Validate(); err != nil {
		t.Fatalf("1.1.0 with valid out_of_scope.cidrs failed: %v", err)
	}
	hWithExcl, err := v110.SHA256()
	if err != nil || hWithExcl == hEmpty {
		t.Fatalf("expected SHA256 to include out_of_scope.cidrs, got %s vs %s", hWithExcl, hEmpty)
	}

	// 1.0.0 rejects non-empty out_of_scope.cidrs.
	v100Bad := base
	v100Bad.OutOfScope.CIDRs = []string{"198.51.100.128/25"}
	if err := v100Bad.Validate(); err == nil {
		t.Fatal("expected 1.0.0 with out_of_scope.cidrs to fail")
	}

	// Reject malformed, host-bit, and IPv4-mapped IPv6 CIDRs in both in_scope and out_of_scope.
	badCIDRs := []string{
		"not-a-cidr",
		"198.51.100.1",
		"198.51.100.1/33",
		"198.51.100.5/24",
		"2001:db8::1/64",
		"::ffff:198.51.100.0/120",
		"::ffff:0:0/96",
	}
	for _, bad := range badCIDRs {
		s1 := v110
		s1.OutOfScope.CIDRs = []string{bad}
		if err := s1.Validate(); err == nil {
			t.Fatalf("expected out_of_scope.cidrs=%q to fail validation", bad)
		}
		s2 := v110
		s2.InScope.CIDRs = []string{bad}
		if err := s2.Validate(); err == nil {
			t.Fatalf("expected in_scope.cidrs=%q to fail validation", bad)
		}
	}
}
