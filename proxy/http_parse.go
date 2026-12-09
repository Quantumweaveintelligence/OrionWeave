package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"

	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/parser"
)

var reQuerySecret = regexp.MustCompile(`(?i)([?&](?:token|access_token|api_key|apikey|secret|password|auth|key)=)([^&\s]+)`)

// ValidateRequestSmuggling rejects ambiguous HTTP requests (CL+TE, duplicate Host, absolute-URI mismatch).
func ValidateRequestSmuggling(req *http.Request) error {
	if len(req.Header["Host"]) > 1 {
		return fmt.Errorf("ambiguous request: duplicate Host header")
	}
	if len(req.TransferEncoding) > 0 && req.ContentLength > 0 {
		return fmt.Errorf("ambiguous request: both Content-Length and Transfer-Encoding present")
	}
	if len(req.Header["Content-Length"]) > 1 {
		return fmt.Errorf("ambiguous request: multiple Content-Length headers")
	}
	if req.URL.IsAbs() && req.Host != "" {
		if !strings.EqualFold(req.URL.Host, req.Host) {
			return fmt.Errorf("ambiguous request: absolute-URI host %q mismatches Host %q", req.URL.Host, req.Host)
		}
	}
	return nil
}

// NormalizePath validates raw escapedPath (rejecting double-encoding %25), decodes once,
// strips matrix parameters (;param), collapses slashes/dots, and strips trailing dots.
func NormalizePath(escapedPath string) (string, error) {
	if escapedPath == "" {
		return "/", nil
	}
	if strings.Contains(strings.ToLower(escapedPath), "%25") || strings.Contains(strings.ToLower(escapedPath), "%00") {
		return "", fmt.Errorf("suspicious encoding in path")
	}
	decoded, err := url.PathUnescape(escapedPath)
	if err != nil {
		return "", fmt.Errorf("invalid percent-encoding in path: %w", err)
	}
	if strings.ContainsRune(decoded, '\x00') {
		return "", fmt.Errorf("null byte in path")
	}
	// Strip matrix parameters (e.g. /logout;jsessionid=1 -> /logout) per segment.
	rawSegs := strings.Split(strings.ReplaceAll(decoded, "\\", "/"), "/")
	for i, seg := range rawSegs {
		if idx := strings.IndexByte(seg, ';'); idx >= 0 {
			rawSegs[i] = seg[:idx]
		}
	}
	cleaned := path.Clean("/" + strings.Join(rawSegs, "/"))
	cleaned = strings.TrimRight(cleaned, ".")
	if cleaned == "" {
		cleaned = "/"
	}
	return cleaned, nil
}

// InspectGraphQL parses GraphQL operations using a full GraphQL AST parser.
// Supports GET queries, POST JSON objects, and batched JSON arrays.
// Returns (ops, unparsable). Any unparsable body or persisted query without query text is blocked.
func InspectGraphQL(method string, rawQuery string, body []byte) ([]string, bool) {
	if strings.EqualFold(method, http.MethodGet) {
		if strings.TrimSpace(rawQuery) == "" {
			return []string{"query"}, false
		}
		vals, err := url.ParseQuery(rawQuery)
		if err != nil {
			return nil, true
		}
		q := strings.TrimSpace(vals.Get("query"))
		if q == "" {
			// Persisted query or unknown params on GET without explicit query text -> block.
			return nil, true
		}
		return parseGraphQLDocument(q)
	}

	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, true
	}

	var payloads []map[string]any
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &payloads); err != nil || len(payloads) == 0 {
			return nil, true
		}
	} else if trimmed[0] == '{' {
		var single map[string]any
		if err := json.Unmarshal(trimmed, &single); err != nil {
			return nil, true
		}
		payloads = []map[string]any{single}
	} else {
		return nil, true
	}

	seen := make(map[string]struct{})
	for _, item := range payloads {
		qVal, hasQuery := item["query"]
		if !hasQuery {
			return nil, true
		}
		qStr, ok := qVal.(string)
		if !ok || strings.TrimSpace(qStr) == "" {
			return nil, true
		}
		ops, unparsable := parseGraphQLDocument(qStr)
		if unparsable {
			return nil, true
		}
		for _, op := range ops {
			seen[op] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return nil, true
	}
	ops := make([]string, 0, len(seen))
	for op := range seen {
		ops = append(ops, op)
	}
	return ops, false
}

func parseGraphQLDocument(doc string) ([]string, bool) {
	parsed, err := parser.ParseQuery(&ast.Source{Input: doc})
	if err != nil || len(parsed.Operations) == 0 {
		return nil, true
	}
	seen := make(map[string]struct{})
	var ops []string
	for _, op := range parsed.Operations {
		opType := string(op.Operation)
		if opType == "" {
			opType = "query"
		}
		if _, ok := seen[opType]; !ok {
			seen[opType] = struct{}{}
			ops = append(ops, opType)
		}
	}
	return ops, false
}

// RedactForLog removes Authorization, Cookie, Set-Cookie headers and secret query params.
func RedactForLog(rawURL string, headers http.Header) (string, http.Header) {
	redactedURL := reQuerySecret.ReplaceAllString(rawURL, `${1}[REDACTED]`)
	out := make(http.Header, len(headers))
	for k, vals := range headers {
		lk := strings.ToLower(k)
		if lk == "authorization" || lk == "cookie" || lk == "set-cookie" || lk == "x-api-key" {
			out[k] = []string{"[REDACTED]"}
			continue
		}
		cp := make([]string, len(vals))
		copy(cp, vals)
		out[k] = cp
	}
	return redactedURL, out
}
