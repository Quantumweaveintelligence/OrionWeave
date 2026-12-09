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
