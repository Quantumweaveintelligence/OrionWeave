package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"

	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/storage/inmem"
	"github.com/quantumweave/orionweave/contracts/go"
)

// PolicyInput matches the input object expected by policy/scope.rego.
type PolicyInput struct {
	Host               string   `json:"host"`
	IP                 string   `json:"ip"`
	Port               int      `json:"port"`
	Method             string   `json:"method,omitempty"`
	Path               string   `json:"path,omitempty"`
	Tier               string   `json:"tier"`
	Time               string   `json:"time"`
	IsWebSocketUpgrade bool     `json:"is_websocket_upgrade,omitempty"`
	IsConnect          bool     `json:"is_connect,omitempty"`
	IsPassthrough      bool     `json:"is_passthrough,omitempty"`
	GraphQLOps         []string `json:"graphql_ops,omitempty"`
	GraphQLUnparsable  bool     `json:"graphql_unparsable,omitempty"`
}

// OPAEvaluator embeds OPA with a pre-prepared query for sub-millisecond scope decisions.
type OPAEvaluator struct {
	prepared         rego.PreparedEvalQuery
	hasExcludedCIDRs bool
}

// NewOPAEvaluator compiles policy/scope.rego with the given ScopeRecord into memory.
func NewOPAEvaluator(ctx context.Context, regoSource string, scope contracts.ScopeRecord) (*OPAEvaluator, error) {
	b, err := json.Marshal(scope)
	if err != nil {
		return nil, fmt.Errorf("marshal scope: %w", err)
	}
	var scopeMap map[string]any
	if err := json.Unmarshal(b, &scopeMap); err != nil {
		return nil, fmt.Errorf("unmarshal scope map: %w", err)
	}

	store := inmem.NewFromObject(map[string]any{
		"scope": scopeMap,
	})

	pq, err := rego.New(
		rego.Query("data.orionweave.scope.allowed"),
		rego.Module("scope.rego", regoSource),
		rego.Store(store),
	).PrepareForEval(ctx)
	if err != nil {
		return nil, fmt.Errorf("prepare opa query: %w", err)
	}
	return &OPAEvaluator{
		prepared:         pq,
		hasExcludedCIDRs: len(scope.OutOfScope.CIDRs) > 0,
	}, nil
}

// Allowed evaluates data.orionweave.scope.allowed for a single request.
func (e *OPAEvaluator) Allowed(ctx context.Context, in PolicyInput) (bool, error) {
	ipStr := strings.TrimSpace(in.IP)
	if ipStr == "" {
		if e.hasExcludedCIDRs {
			return false, fmt.Errorf("policy input ip is required when out_of_scope.cidrs is configured")
		}
	} else if _, err := netip.ParseAddr(ipStr); err != nil {
		return false, fmt.Errorf("invalid policy input ip %q: %w", in.IP, err)
	}
	rs, err := e.prepared.Eval(ctx, rego.EvalInput(in))
	if err != nil {
		return false, fmt.Errorf("eval opa: %w", err)
	}
	if len(rs) == 0 || len(rs[0].Expressions) == 0 {
		return false, nil
	}
	allowed, ok := rs[0].Expressions[0].Value.(bool)
	if !ok {
		return false, nil
	}
	return allowed, nil
}
