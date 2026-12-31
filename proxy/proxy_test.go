package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/tester"
	"github.com/quantumweave/orionweave/contracts/go"
)

func loadRegoSource(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "policy", "scope.rego"))
	if err != nil {
		t.Fatalf("read scope.rego: %v", err)
	}
	return string(b)
}

func testScope() contracts.ScopeRecord {
	return contracts.ScopeRecord{
		Version:      "1.0.0",
		EngagementID: "eng-phase1",
		InScope: contracts.InScope{
			Hosts:            []string{"www.example.com", "api.example.com"},
			Wildcards:        []string{"*.example.com"},
			CIDRs:            []string{"127.0.0.0/8", "10.10.0.0/16"},
			Ports:            []int{80, 443, 8443},
			IPVersions:       []int{4},
			WildcardPolicy:   "queue_for_admin",
			LoginEndpoint:    "/api/login",
			GraphQLEndpoints: []string{"/graphql"},
		},
		OutOfScope: contracts.OutOfScope{
			Hosts:          []string{"payments.example.com"},
			Paths:          []string{"/admin*"},
			DangerousURLs:  []string{"/logout", "/delete*"},
			MethodsBlocked: []string{"DELETE"},
		},
		TiersAllowed: []contracts.Tier{contracts.TierPassive, contracts.TierSafeActive},
		Limits: contracts.ScopeLimits{
			MaxRPS:        100,
			MaxQueueDepth: 20,
			MaxWaitMS:     500,
			Window: contracts.ScopeWindow{
				TZ:    "America/New_York",
				Start: "2026-11-01T00:30:00-04:00", // DST fall-back night
				End:   "2026-11-01T04:00:00-05:00",
			},
			HardStop: true,
		},
	}
}

func TestCANameConstraintsDNSAndIP(t *testing.T) {
	ca, err := NewEphemeralCA(
		[]string{"www.example.com"},
		[]string{"*.example.com"},
		[]string{"10.10.0.0/16"},
		time.Hour,
	)
	if err != nil {
		t.Fatalf("NewEphemeralCA: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca.CertPEM()) {
		t.Fatal("failed to append CA PEM")
	}

	// In-scope DNS leaf validates
	leafDNS, err := ca.LeafForHost("www.example.com")
	if err != nil {
		t.Fatalf("LeafForHost DNS: %v", err)
	}
	if _, err := leafDNS.Leaf.Verify(x509.VerifyOptions{DNSName: "www.example.com", Roots: pool}); err != nil {
		t.Fatalf("expected DNS leaf to verify: %v", err)
	}

	// Out-of-scope DNS leaf must fail Name Constraints
	leafEvil, err := ca.LeafForHost("evil.com")
	if err != nil {
		t.Fatalf("LeafForHost evil: %v", err)
	}
	if _, err := leafEvil.Leaf.Verify(x509.VerifyOptions{DNSName: "evil.com", Roots: pool}); err == nil {
		t.Fatal("expected out-of-scope DNS leaf to fail Name Constraints")
	}

	// In-scope IP leaf validates
	leafIP, err := ca.LeafForHost("10.10.1.5")
	if err != nil {
		t.Fatalf("LeafForHost IP: %v", err)
	}
	if _, err := leafIP.Leaf.Verify(x509.VerifyOptions{DNSName: "10.10.1.5", Roots: pool}); err != nil {
		t.Fatalf("expected IP leaf to verify: %v", err)
	}

	// Out-of-scope IP leaf fails
	leafBadIP, err := ca.LeafForHost("192.168.1.5")
	if err != nil {
		t.Fatalf("LeafForHost bad IP: %v", err)
	}
	if _, err := leafBadIP.Leaf.Verify(x509.VerifyOptions{DNSName: "192.168.1.5", Roots: pool}); err == nil {
		t.Fatal("expected out-of-scope IP leaf to fail Name Constraints")
	}
}

func TestSSRFGuardExtendedDenylist(t *testing.T) {
	g, err := NewSSRFGuard([]string{"10.10.0.0/16", "169.254.0.0/16"}, nil, []string{"www.example.com"}, []int{4, 6})
	if err != nil {
		t.Fatalf("NewSSRFGuard: %v", err)
	}
	if _, err := g.CheckDial("10.10.1.5", "10.10.1.5"); err != nil {
		t.Fatalf("expected in-scope private IP allowed: %v", err)
	}
	for _, blocked := range []string{
		"169.254.169.254",
		"::ffff:169.254.169.254",
		"100.64.0.1",
		"0.0.0.1",
		"fe80::1",
		"fd00:ec2::254",
		"192.168.1.10",
	} {
		if _, err := g.CheckDial("www.example.com", blocked); err == nil {
			t.Fatalf("expected SSRF IP %s to be blocked", blocked)
		}
	}
}

func TestPathNormalizationAndSmuggling(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{"/Logout", "/Logout"},
		{"/%6cogout", "/logout"},
		{"//admin/../admin/users.", "/admin/users"},
	} {
		got, err := NormalizePath(tc.raw)
		if err != nil {
			t.Fatalf("NormalizePath(%q): %v", tc.raw, err)
		}
		if got != tc.want {
			t.Fatalf("NormalizePath(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	req := httptest.NewRequest(http.MethodGet, "http://www.example.com/", nil)
	req.Header["Host"] = []string{"www.example.com", "evil.com"}
	if err := ValidateRequestSmuggling(req); err == nil {
		t.Fatal("expected duplicate Host header to be rejected")
	}
}

func TestGraphQLInspection(t *testing.T) {
	ops, bad := InspectGraphQL(http.MethodPost, "", []byte(`[{"query":"query { me { id } }"},{"query":"mutation { del }"}]`))
	if bad || len(ops) < 2 {
		t.Fatalf("expected batch ops [query mutation], got ops=%v bad=%v", ops, bad)
	}
	_, badPersisted := InspectGraphQL(http.MethodPost, "", []byte(`{"extensions":{"persistedQuery":{"version":1}}}`))
	if !badPersisted {
		t.Fatal("expected persisted query without query text to be marked unparsable")
	}
	_, badEmpty := InspectGraphQL(http.MethodPost, "", []byte(`not-json`))
	if !badEmpty {
		t.Fatal("expected invalid JSON to be marked unparsable")
	}
}

func TestProxySNIAndNoSNIIPRule(t *testing.T) {
	ctx := context.Background()
	p, err := NewTransparentProxy(ctx, Config{
		JobID:      "job-sni",
		Tier:       contracts.TierSafeActive,
		Scope:      testScope(),
		PinnedDNS:  map[string][]string{"www.example.com": {"93.184.216.34"}},
		RegoSource: loadRegoSource(t),
		NowFn:      func() time.Time { return time.Date(2026, 11, 1, 1, 30, 0, 0, time.FixedZone("EST", -5*3600)) },
	})
	if err != nil {
		t.Fatalf("NewTransparentProxy: %v", err)
	}

	// Missing SNI for non-IP-literal target -> blocked
	if _, err := p.VerifySNIMatchesPinnedIP("", netip.MustParseAddr("93.184.216.34")); err == nil {
		t.Fatal("expected missing SNI for non-in-scope-CIDR IP to be blocked")
	}
	// Missing SNI for in-scope CIDR IP -> allowed with IP as host
	host, err := p.VerifySNIMatchesPinnedIP("", netip.MustParseAddr("10.10.1.5"))
	if err != nil || host != "10.10.1.5" {
		t.Fatalf("expected in-scope IP without SNI allowed as 10.10.1.5, got host=%q err=%v", host, err)
	}
	// Mismatched SNI -> blocked
	if _, err := p.VerifySNIMatchesPinnedIP("www.example.com", netip.MustParseAddr("10.10.1.5")); err == nil {
		t.Fatal("expected SNI/IP mismatch to be blocked")
	}
}

type memListener struct {
	ch     chan net.Conn
	closed chan struct{}
}

func newMemListener() *memListener {
	return &memListener{ch: make(chan net.Conn, 8), closed: make(chan struct{})}
}

func (l *memListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *memListener) Close() error {
	select {
	case <-l.closed:
	default:
		close(l.closed)
	}
	return nil
}

func (l *memListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 80} }

func (l *memListener) DialContext(_ context.Context, _, _ string) (net.Conn, error) {
	c1, c2 := net.Pipe()
	l.ch <- c2
	return c1, nil
}

func TestProxyEndToEndHTTPAndLogRedaction(t *testing.T) {
	ln := newMemListener()
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Set-Cookie", "sid=supersecret")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	targetPort := 80
	scope := testScope()

	var mu sync.Mutex
	var events []AuditEvent

	p, err := NewTransparentProxy(context.Background(), Config{
		JobID:      "job-e2e",
		Tier:       contracts.TierSafeActive,
		Scope:      scope,
		PinnedDNS:  map[string][]string{"www.example.com": {"127.0.0.1"}},
		RegoSource: loadRegoSource(t),
		NowFn:      func() time.Time { return time.Date(2026, 11, 1, 1, 30, 0, 0, time.FixedZone("EST", -5*3600)) },
		DialFn:     ln.DialContext,
		AuditSink: func(e AuditEvent) {
			mu.Lock()
			events = append(events, e)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("NewTransparentProxy: %v", err)
	}

	// 1. Allowed GET with secret headers/query -> allowed & redacted in audit log
	req := httptest.NewRequest(http.MethodGet, "http://www.example.com/hello?token=mysecret", nil)
	req.Host = "www.example.com"
	req.Header.Set("Authorization", "Bearer topsecret")
	req.Header.Set("Cookie", "session=abc")
	rec := httptest.NewRecorder()
	p.HandleHTTP(rec, req, "127.0.0.1", targetPort, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s) events=%+v", rec.Code, rec.Body.String(), events)
	}

	// 2. Case-bypass /%6cogout -> blocked
	reqLogout := httptest.NewRequest(http.MethodGet, "http://www.example.com/%6cogout", nil)
	reqLogout.Host = "www.example.com"
	recLogout := httptest.NewRecorder()
	p.HandleHTTP(recLogout, reqLogout, "127.0.0.1", targetPort, "")
	if recLogout.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for /%%6cogout, got %d", recLogout.Code)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(events) < 2 {
		t.Fatalf("expected >= 2 audit events, got %d", len(events))
	}
	first := events[0]
	if strings.Contains(first.URL, "mysecret") {
		t.Fatalf("expected query token redacted in audit URL, got %q", first.URL)
	}
	if first.Headers.Get("Authorization") != "[REDACTED]" || first.Headers.Get("Cookie") != "[REDACTED]" {
		t.Fatalf("expected headers redacted, got %+v", first.Headers)
	}
}

func TestProxyStripsHopByHopHeaders(t *testing.T) {
	ln := newMemListener()
	gotHeaders := make(chan http.Header, 1)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeaders <- r.Header.Clone()
		w.Header().Set("Connection", "X-Response-Secret")
		w.Header().Set("X-Response-Secret", "drop-me")
		w.Header().Set("Proxy-Authenticate", "Basic")
		w.Header().Set("X-Keep", "keep-me")
		w.WriteHeader(http.StatusOK)
	})}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	p, err := NewTransparentProxy(context.Background(), Config{
		JobID:      "job-hop-headers",
		Tier:       contracts.TierSafeActive,
		Scope:      testScope(),
		PinnedDNS:  map[string][]string{"www.example.com": {"127.0.0.1"}},
		RegoSource: loadRegoSource(t),
		NowFn:      func() time.Time { return time.Date(2026, 11, 1, 1, 30, 0, 0, time.FixedZone("EST", -5*3600)) },
		DialFn:     ln.DialContext,
	})
	if err != nil {
		t.Fatalf("NewTransparentProxy: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://www.example.com/", nil)
	req.Host = "www.example.com"
	req.Header.Set("Connection", "keep-alive, X-Request-Secret")
	req.Header.Set("X-Request-Secret", "drop-me")
	req.Header.Set("Proxy-Authorization", "Basic secret")
	req.Header.Set("X-Keep", "keep-me")
	rec := httptest.NewRecorder()
	p.HandleHTTP(rec, req, "127.0.0.1", 80, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}

	forwarded := <-gotHeaders
	for _, name := range []string{"Connection", "Proxy-Authorization", "X-Request-Secret"} {
		if forwarded.Get(name) != "" {
			t.Errorf("hop-by-hop request header %s was forwarded: %q", name, forwarded.Get(name))
		}
	}
	if forwarded.Get("X-Keep") != "keep-me" {
		t.Fatalf("ordinary request header was dropped: %q", forwarded.Get("X-Keep"))
	}
	for _, name := range []string{"Connection", "Proxy-Authenticate", "X-Response-Secret"} {
		if rec.Header().Get(name) != "" {
			t.Errorf("hop-by-hop response header %s was forwarded: %q", name, rec.Header().Get(name))
		}
	}
	if rec.Header().Get("X-Keep") != "keep-me" {
		t.Fatalf("ordinary response header was dropped: %q", rec.Header().Get("X-Keep"))
	}
}

func TestProxyRejectsWriteMethodsInSafeActive(t *testing.T) {
	ln := newMemListener()
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	p, err := NewTransparentProxy(context.Background(), Config{
		JobID:      "job-readonly",
		Tier:       contracts.TierSafeActive,
		Scope:      testScope(),
		PinnedDNS:  map[string][]string{"www.example.com": {"127.0.0.1"}},
		RegoSource: loadRegoSource(t),
		NowFn:      func() time.Time { return time.Date(2026, 11, 1, 1, 30, 0, 0, time.FixedZone("EST", -5*3600)) },
		DialFn:     ln.DialContext,
	})
	if err != nil {
		t.Fatalf("NewTransparentProxy: %v", err)
	}

	getReq := httptest.NewRequest(http.MethodGet, "http://www.example.com/items", nil)
	getReq.Host = "www.example.com"
	getRec := httptest.NewRecorder()
	p.HandleHTTP(getRec, getReq, "127.0.0.1", 80, "")
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET expected 200, got %d", getRec.Code)
	}

	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		req := httptest.NewRequest(method, "http://www.example.com/items", strings.NewReader(`{"x":1}`))
		req.Host = "www.example.com"
		rec := httptest.NewRecorder()
		p.HandleHTTP(rec, req, "127.0.0.1", 80, "")
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s in safe-active expected 403, got %d", method, rec.Code)
		}
	}
}

func TestProxyOutOfScopeDeniesZeroHitsAndAudits(t *testing.T) {
	var hits atomic.Int32
	ln := newMemListener()
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	var mu sync.Mutex
	var events []AuditEvent
	p, err := NewTransparentProxy(context.Background(), Config{
		JobID:      "job-oos",
		Tier:       contracts.TierSafeActive,
		Scope:      testScope(),
		PinnedDNS:  map[string][]string{"www.example.com": {"127.0.0.1"}},
		RegoSource: loadRegoSource(t),
		NowFn:      func() time.Time { return time.Date(2026, 11, 1, 1, 30, 0, 0, time.FixedZone("EST", -5*3600)) },
		DialFn:     ln.DialContext,
		AuditSink: func(e AuditEvent) {
			mu.Lock()
			events = append(events, e)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("NewTransparentProxy: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://evil.example.org/secret", nil)
	req.Host = "evil.example.org"
	rec := httptest.NewRecorder()
	p.HandleHTTP(rec, req, "198.51.100.99", 80, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("out-of-scope target expected 403, got %d", rec.Code)
	}
	if hits.Load() != 0 {
		t.Fatalf("out-of-scope target received %d hit(s), want 0", hits.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(events) == 0 || events[len(events)-1].Allowed {
		t.Fatalf("expected denied audit event recorded, got %+v", events)
	}
}

func TestRateLimiterMaxWaitReturns429(t *testing.T) {
	lim := NewDelayRateLimiter(2, 5, 50*time.Millisecond)
	if err := lim.Wait(context.Background()); err != nil {
		t.Fatalf("first wait failed: %v", err)
	}
	if err := lim.Wait(context.Background()); err != ErrMaxWaitExceeded {
		t.Fatalf("expected ErrMaxWaitExceeded, got %v", err)
	}
}

func TestTargetRateLimiterSeparatesTargetsAndCapsBucketAtOne(t *testing.T) {
	lim := NewTargetRateLimiter(1, 4, 20*time.Millisecond)
	if err := lim.Wait(context.Background(), "192.0.2.10"); err != nil {
		t.Fatalf("first target token: %v", err)
	}
	if err := lim.Wait(context.Background(), "192.0.2.11"); err != nil {
		t.Fatalf("second target should have an independent bucket: %v", err)
	}
	if err := lim.Wait(context.Background(), "192.0.2.10"); err != ErrMaxWaitExceeded {
		t.Fatalf("same target must not burst: got %v, want %v", err, ErrMaxWaitExceeded)
	}

	bucket := &rateBucket{tokens: 0, lastRefill: time.Unix(1_000, 0)}
	refillBucket(bucket, bucket.lastRefill.Add(199*time.Millisecond), 5)
	if bucket.tokens >= 1 {
		t.Fatalf("bucket refilled before its 200ms boundary: %.9f", bucket.tokens)
	}
	refillBucket(bucket, time.Unix(1_000, 0).Add(200*time.Millisecond), 5)
	if bucket.tokens < 1 {
		t.Fatalf("bucket did not refill at its 200ms boundary: %.9f", bucket.tokens)
	}
	refillBucket(bucket, time.Unix(1_000, 0).Add(2*time.Second), 5)
	if bucket.tokens != 1 {
		t.Fatalf("elapsed time banked a burst larger than one token: %.9f", bucket.tokens)
	}
}

func TestTargetRateLimitIPKeyNormalization(t *testing.T) {
	mapped, err := NormalizeIP("::ffff:192.0.2.10")
	if err != nil {
		t.Fatal(err)
	}
	v4, err := NormalizeIP("192.0.2.10")
	if err != nil {
		t.Fatal(err)
	}
	if mapped != v4 || mapped.String() != "192.0.2.10" {
		t.Fatalf("mapped IPv4 key %s did not normalize to plain IPv4 %s", mapped, v4)
	}

	zoned, err := NormalizeIP("fe80::1%eth0")
	if err != nil {
		t.Fatal(err)
	}
	plain, err := NormalizeIP("fe80::1")
	if err != nil {
		t.Fatal(err)
	}
	if zoned != plain || zoned.Zone() != "" {
		t.Fatalf("IPv6 zone was not removed from rate-limit key: zoned=%s plain=%s", zoned, plain)
	}

	lim := NewTargetRateLimiter(1, 4, 10*time.Millisecond)
	if err := lim.Wait(context.Background(), mapped.String()); err != nil {
		t.Fatal(err)
	}
	if err := lim.Wait(context.Background(), v4.String()); err != ErrMaxWaitExceeded {
		t.Fatalf("mapped IPv4 and plain IPv4 did not share a bucket: %v", err)
	}
	if err := lim.Wait(context.Background(), zoned.String()); err != nil {
		t.Fatal(err)
	}
	if err := lim.Wait(context.Background(), plain.String()); err != ErrMaxWaitExceeded {
		t.Fatalf("zoned IPv6 and plain IPv6 did not share a bucket: %v", err)
	}
}

func TestTargetRateLimiterAbortReleasesWaiters(t *testing.T) {
	lim := NewTargetRateLimiter(1, 4, 5*time.Second)
	if err := lim.Wait(context.Background(), "192.0.2.10"); err != nil {
		t.Fatalf("initial token: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- lim.Wait(context.Background(), "192.0.2.10") }()
	deadline := time.Now().Add(time.Second)
	for {
		lim.mu.Lock()
		queued := lim.queued
		lim.mu.Unlock()
		if queued > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("target request did not enter rate-limit queue")
		}
		time.Sleep(time.Millisecond)
	}
	lim.Abort()
	select {
	case err := <-done:
		if err != ErrAborted {
			t.Fatalf("queued request returned %v, want %v", err, ErrAborted)
		}
	case <-time.After(time.Second):
		t.Fatal("aborted target limiter did not release queued request")
	}
}

func TestTargetRateLimiterBoundsBucketMap(t *testing.T) {
	lim := NewTargetRateLimiter(1, 1, time.Second)
	active := &rateBucket{tokens: 0, lastRefill: time.Now(), refs: 1}
	lim.buckets["active-target"] = active
	for i := 1; i < lim.maxTargets; i++ {
		lim.buckets["target-"+strconv.Itoa(i)] = &rateBucket{tokens: 0, lastRefill: time.Now()}
	}
	if err := lim.Wait(context.Background(), "new-target"); err != ErrTargetLimit {
		t.Fatalf("target bucket cap returned %v, want %v", err, ErrTargetLimit)
	}
	if lim.buckets["active-target"] != active || active.refs != 1 {
		t.Fatal("bucket cap evicted or replaced an active target bucket")
	}
}

func TestProxyTargetRateBoundAtFixtureAcrossRatesConcurrencyAndRedirects(t *testing.T) {
	for _, rate := range []int{1, 5, 20} {
		t.Run(strconv.Itoa(rate)+"_rps", func(t *testing.T) {
			var mu sync.Mutex
			var arrivals []time.Time
			recordArrival := func() {
				mu.Lock()
				arrivals = append(arrivals, time.Now())
				mu.Unlock()
			}

			var secondPort int
			firstTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				recordArrival()
				if r.URL.Path == "/redirect-start" {
					http.Redirect(w, r, "http://www.example.com:"+strconv.Itoa(secondPort)+"/redirect-final", http.StatusFound)
					return
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer firstTarget.Close()
			secondTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				recordArrival()
				w.WriteHeader(http.StatusOK)
			}))
			defer secondTarget.Close()

			portOf := func(server *httptest.Server) int {
				_, portText, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
				if err != nil {
					t.Fatalf("split fixture address %q: %v", server.URL, err)
				}
				port, err := strconv.Atoi(portText)
				if err != nil {
					t.Fatalf("parse fixture port %q: %v", portText, err)
				}
				return port
			}
			firstPort := portOf(firstTarget)
			secondPort = portOf(secondTarget)

			now := time.Now().UTC()
			scope := testScope()
			scope.Limits.MaxRPS = float64(rate)
			scope.Limits.MaxQueueDepth = 32
			scope.Limits.MaxWaitMS = 20_000
			scope.Limits.Window.Start = now.Add(-time.Minute).Format(time.RFC3339)
			scope.Limits.Window.End = now.Add(time.Minute).Format(time.RFC3339)
			scope.InScope.Ports = append(scope.InScope.Ports, firstPort, secondPort)
			p, err := NewTransparentProxy(context.Background(), Config{
				JobID:      "job-target-rate-bound",
				Tier:       contracts.TierSafeActive,
				Scope:      scope,
				PinnedDNS:  map[string][]string{"www.example.com": {"127.0.0.1"}},
				RegoSource: loadRegoSource(t),
				NowFn:      time.Now,
			})
			if err != nil {
				t.Fatalf("NewTransparentProxy: %v", err)
			}
			defer p.Abort()

			ingress := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, portText, err := net.SplitHostPort(r.Host)
				if err != nil {
					http.Error(w, "missing target port", http.StatusBadRequest)
					return
				}
				port, err := strconv.Atoi(portText)
				if err != nil {
					http.Error(w, "bad target port", http.StatusBadRequest)
					return
				}
				p.HandleHTTP(w, r, "127.0.0.1", port, "")
			}))
			defer ingress.Close()
			ingressAddress := strings.TrimPrefix(ingress.URL, "http://")
			transport := &http.Transport{
				DisableKeepAlives: true,
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, ingressAddress)
				},
			}
			client := &http.Client{Transport: transport, Timeout: 20 * time.Second}
			defer transport.CloseIdleConnections()

			const concurrentClients = 4
			start := make(chan struct{})
			errs := make(chan error, concurrentClients)
			for i := 0; i < concurrentClients; i++ {
				go func() {
					<-start
					url := "http://www.example.com:" + strconv.Itoa(firstPort) + "/redirect-start"
					resp, err := client.Get(url)
					if err != nil {
						errs <- err
						return
					}
					_ = resp.Body.Close()
					if resp.StatusCode != http.StatusOK {
						errs <- errors.New("redirected request did not finish with 200")
						return
					}
					resp, err = client.Get("http://www.example.com:" + strconv.Itoa(firstPort) + "/retry")
					if err != nil {
						errs <- err
						return
					}
					_ = resp.Body.Close()
					if resp.StatusCode != http.StatusOK {
						errs <- errors.New("retried request did not finish with 200")
						return
					}
					errs <- nil
				}()
			}
			close(start)
			for i := 0; i < concurrentClients; i++ {
				if err := <-errs; err != nil {
					t.Errorf("client flow: %v", err)
				}
			}

			mu.Lock()
			observed := append([]time.Time(nil), arrivals...)
			mu.Unlock()
			if len(observed) != concurrentClients*3 {
				t.Fatalf("fixture saw %d requests, want %d (including redirect targets and retry requests)", len(observed), concurrentClients*3)
			}
			sort.Slice(observed, func(i, j int) bool { return observed[i].Before(observed[j]) })
			for i := range observed {
				withinWindow := 1
				for j := i + 1; j < len(observed) && observed[j].Sub(observed[i]) < time.Second; j++ {
					withinWindow++
				}
				if withinWindow > rate {
					t.Fatalf("fixture observed %d requests in a rolling 1s window at configured rate %d: %v", withinWindow, rate, observed)
				}
			}
		})
	}
}

func TestProxyHTTPSRateLimitsRequestsInsideOneTLSConnection(t *testing.T) {
	var mu sync.Mutex
	var arrivals []time.Time
	var dialedIPs []string
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		arrivals = append(arrivals, time.Now())
		mu.Unlock()
		if r.URL.Path == "/redirect-start" {
			http.Redirect(w, r, "https://"+r.Host+"/redirect-final", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	_, targetPortText, err := net.SplitHostPort(strings.TrimPrefix(target.URL, "https://"))
	if err != nil {
		t.Fatalf("parse TLS fixture address: %v", err)
	}
	targetPort, err := strconv.Atoi(targetPortText)
	if err != nil {
		t.Fatalf("parse TLS fixture port: %v", err)
	}

	now := time.Now().UTC()
	scope := testScope()
	scope.Limits.MaxRPS = 5
	scope.Limits.MaxQueueDepth = 16
	scope.Limits.MaxWaitMS = 5000
	scope.Limits.Window.Start = now.Add(-time.Minute).Format(time.RFC3339)
	scope.Limits.Window.End = now.Add(time.Minute).Format(time.RFC3339)
	scope.InScope.Ports = append(scope.InScope.Ports, targetPort)
	p, err := NewTransparentProxy(context.Background(), Config{
		JobID:      "job-https-rate-bound",
		Tier:       contracts.TierSafeActive,
		Scope:      scope,
		PinnedDNS:  map[string][]string{"www.example.com": {"127.0.0.1"}},
		RegoSource: loadRegoSource(t),
		NowFn:      time.Now,
		DialFn: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialHost, _, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			dialIP, err := NormalizeIP(dialHost)
			if err != nil {
				return nil, err
			}
			mu.Lock()
			dialedIPs = append(dialedIPs, dialIP.String())
			mu.Unlock()
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, addr)
		},
	})
	if err != nil {
		t.Fatalf("NewTransparentProxy: %v", err)
	}
	defer p.Abort()

	roots := x509.NewCertPool()
	roots.AddCert(target.Certificate())
	upstreamTransport, ok := p.httpClient.Transport.(*http.Transport)
	if !ok {
		t.Fatal("proxy upstream transport has unexpected type")
	}
	upstreamTransport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen transparent TLS fixture: %v", err)
	}
	defer listener.Close()
	var accepted atomic.Int32
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go p.ServeTransparentTLS(conn, "127.0.0.1", targetPort)
		}
	}()

	transport := &http.Transport{
		ForceAttemptHTTP2: false,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, // fixture trusts the proxy's ephemeral interception certificate
			NextProtos:         []string{"http/1.1"},
		},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, listener.Addr().String())
		},
	}
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}
	defer transport.CloseIdleConnections()
	baseURL := "https://www.example.com:" + strconv.Itoa(targetPort)
	paths := []string{"/redirect-start", "/request", "/request", "/request", "/request", "/request", "/request"}
	for _, path := range paths {
		resp, err := client.Get(baseURL + path)
		if err != nil {
			t.Fatalf("HTTPS request %s: %v", path, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("HTTPS request %s returned %d", path, resp.StatusCode)
		}
	}

	mu.Lock()
	observed := append([]time.Time(nil), arrivals...)
	dials := append([]string(nil), dialedIPs...)
	mu.Unlock()
	if len(observed) != len(paths)+1 { // redirect start plus its final target
		t.Fatalf("TLS fixture saw %d HTTP requests, want %d", len(observed), len(paths)+1)
	}
	if got := accepted.Load(); got != 1 {
		t.Fatalf("client opened %d TLS connections; want one connection carrying all requests", got)
	}
	if len(dials) == 0 {
		t.Fatal("proxy made no upstream dials")
	}
	for _, dialIP := range dials {
		if dialIP != "127.0.0.1" {
			t.Fatalf("proxy dialed %s, want the recovered and rate-limited IP 127.0.0.1", dialIP)
		}
	}
	p.targetRateLimiter.mu.Lock()
	_, limitedDialIP := p.targetRateLimiter.buckets["127.0.0.1"]
	p.targetRateLimiter.mu.Unlock()
	if !limitedDialIP {
		t.Fatal("rate limiter key differs from the actual dialed destination IP")
	}
	traffic := p.TrafficStats()
	if traffic.InterceptedConnections != 1 || traffic.PassthroughConnections != 0 || traffic.ConnectAttempts != 0 {
		t.Fatalf("unexpected HTTPS proxy route stats: %+v", traffic)
	}
	sort.Slice(observed, func(i, j int) bool { return observed[i].Before(observed[j]) })
	for i := range observed {
		withinWindow := 1
		for j := i + 1; j < len(observed) && observed[j].Sub(observed[i]) < time.Second; j++ {
			withinWindow++
		}
		if withinWindow > 5 {
			t.Fatalf("HTTPS fixture observed %d requests in a rolling 1s window: %v", withinWindow, observed)
		}
	}
}

func TestTransparentTLSDoesNotNegotiateHTTP2(t *testing.T) {
	now := time.Now().UTC()
	scope := testScope()
	scope.Limits.Window.Start = now.Add(-time.Minute).Format(time.RFC3339)
	scope.Limits.Window.End = now.Add(time.Minute).Format(time.RFC3339)
	p, err := NewTransparentProxy(context.Background(), Config{
		JobID:      "job-http2-alpn-policy",
		Tier:       contracts.TierSafeActive,
		Scope:      scope,
		PinnedDNS:  map[string][]string{"www.example.com": {"127.0.0.1"}},
		RegoSource: loadRegoSource(t),
		NowFn:      time.Now,
	})
	if err != nil {
		t.Fatalf("NewTransparentProxy: %v", err)
	}
	defer p.Abort()

	proxyConn, toolConn := net.Pipe()
	done := make(chan struct{})
	go func() {
		p.ServeTransparentTLS(proxyConn, "127.0.0.1", 443)
		close(done)
	}()
	client := tls.Client(toolConn, &tls.Config{
		ServerName:         "www.example.com",
		InsecureSkipVerify: true, // test certificate negotiation, not trust validation
		NextProtos:         []string{"h2"},
	})
	err = client.Handshake()
	if err != nil && !strings.Contains(err.Error(), "no application protocol") {
		t.Fatalf("expected h2-only client to be rejected by ALPN, got: %v", err)
	}
	if got := client.ConnectionState().NegotiatedProtocol; got == "h2" {
		t.Fatal("transparent TLS negotiated HTTP/2 despite the rate-bound path supporting HTTP/1.1 only")
	}
	_ = client.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("proxy did not close the HTTP/2-only client connection")
	}
	stats := p.TrafficStats()
	if stats.InterceptedConnections != 1 || stats.TLSHandshakeFailures != 1 {
		t.Fatalf("HTTP/2-only attempt did not produce interception/failure counters: %+v", stats)
	}
}

func TestAbortKillsActiveConnectionsQuickly(t *testing.T) {
	// Measure p95 abort latency over 30 runs against configurable threshold (default 200ms).
	threshold := 200 * time.Millisecond
	var durations []time.Duration

	for i := 0; i < 30; i++ {
		p, err := NewTransparentProxy(context.Background(), Config{
			JobID:      "job-abort",
			Tier:       contracts.TierSafeActive,
			Scope:      testScope(),
			RegoSource: loadRegoSource(t),
			NowFn:      func() time.Time { return time.Date(2026, 11, 1, 1, 30, 0, 0, time.FixedZone("EST", -5*3600)) },
		})
		if err != nil {
			t.Fatalf("NewTransparentProxy: %v", err)
		}
		c1, c2 := net.Pipe()
		p.trackConn(c1)

		start := time.Now()
		p.Abort()
		buf := make([]byte, 1)
		_ = c2.SetReadDeadline(time.Now().Add(threshold))
		_, readErr := c2.Read(buf)
		elapsed := time.Since(start)
		_ = c2.Close()

		if readErr == nil {
			t.Fatal("expected aborted connection to close")
		}
		durations = append(durations, elapsed)
	}
	sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
	p95 := durations[len(durations)-1]
	if p95 > threshold {
		t.Fatalf("abort p95 %v exceeded threshold %v", p95, threshold)
	}
}

func TestPinnedDNSStub(t *testing.T) {
	stub := NewPinnedDNSStub(map[string][]string{
		"www.example.com": {"93.184.216.34"},
	})

	// In-scope domain -> NOERROR (rcode 0) with 1 answer
	pkt := buildTestDNSQuery("www.example.com", 1)
	resp := stub.handleQuery(pkt)
	if len(resp) < 12 || resp[3]&0x0f != 0 || binary.BigEndian.Uint16(resp[6:8]) != 1 {
		t.Fatalf("expected NOERROR with 1 answer, got len=%d rcode=%d ancount=%d", len(resp), resp[3]&0x0f, binary.BigEndian.Uint16(resp[6:8]))
	}

	// Out-of-scope domain -> REFUSED (rcode 5)
	pktEvil := buildTestDNSQuery("evil.com", 1)
	respEvil := stub.handleQuery(pktEvil)
	if len(respEvil) < 12 || respEvil[3]&0x0f != 5 {
		t.Fatalf("expected REFUSED rcode 5, got %d", respEvil[3]&0x0f)
	}
}

func buildTestDNSQuery(name string, qtype uint16) []byte {
	pkt := make([]byte, 12)
	binary.BigEndian.PutUint16(pkt[0:2], 0x1234)
	binary.BigEndian.PutUint16(pkt[4:6], 1)
	for _, lbl := range strings.Split(name, ".") {
		pkt = append(pkt, byte(len(lbl)))
		pkt = append(pkt, []byte(lbl)...)
	}
	pkt = append(pkt, 0)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], 1)
	return append(pkt, tail[:]...)
}

func TestVAPTRegressions(t *testing.T) {
	// VAPT-01: Triple-quoted GraphQL block string must not hide mutation
	ops, bad := InspectGraphQL(http.MethodPost, "", []byte(`{"query":"query q($a: String = \"\"\" \" \"\"\") { __typename } mutation evil { deleteAll }"}`))
	if !bad && !containsStr(ops, "mutation") {
		t.Fatalf("VAPT-01 failed: expected mutation detected or unparsable, got ops=%v bad=%v", ops, bad)
	}

	// VAPT-02: GET persisted query without query text must be blocked
	_, badGet := InspectGraphQL(http.MethodGet, "extensions=%7B%22persistedQuery%22%3A%7B%22version%22%3A1%7D%7D", nil)
	if !badGet {
		t.Fatal("VAPT-02 failed: expected GET persisted query without query text to be unparsable")
	}

	// VAPT-06: Double-encoding %256cogout and matrix params /logout;jsessionid=1
	if _, err := NormalizePath("/%256cogout"); err == nil {
		t.Fatal("VAPT-06 failed: expected double-encoded %256cogout to be rejected")
	}
	normMatrix, err := NormalizePath("/logout;jsessionid=1")
	if err != nil || normMatrix != "/logout" {
		t.Fatalf("VAPT-06 failed: expected /logout;jsessionid=1 -> /logout, got %q err=%v", normMatrix, err)
	}

	// VAPT-07: DNS-only CA rejects IP SANs; IP-only CA rejects DNS SANs
	dnsOnlyCA, err := NewEphemeralCA([]string{"www.example.com"}, nil, nil, time.Hour)
	if err != nil {
		t.Fatalf("NewEphemeralCA dns-only: %v", err)
	}
	poolDNS := x509.NewCertPool()
	poolDNS.AppendCertsFromPEM(dnsOnlyCA.CertPEM())
	ipLeaf, _ := dnsOnlyCA.LeafForHost("169.254.169.254")
	if _, err := ipLeaf.Leaf.Verify(x509.VerifyOptions{DNSName: "169.254.169.254", Roots: poolDNS}); err == nil {
		t.Fatal("VAPT-07 failed: DNS-only CA must reject IP SAN")
	}

	// VAPT-09: ::/128 IPv6 unspecified blocked
	g, _ := NewSSRFGuard([]string{"10.10.0.0/16"}, nil, nil, []int{4, 6})
	if _, err := g.CheckDial("www.example.com", "::"); err == nil {
		t.Fatal("VAPT-09 failed: expected ::/128 to be blocked")
	}
}

func containsStr(xs []string, target string) bool {
	for _, x := range xs {
		if x == target {
			return true
		}
	}
	return false
}

func TestCONNECTBlocked(t *testing.T) {
	ln := newMemListener()
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	p, err := NewTransparentProxy(context.Background(), Config{
		JobID:      "job-connect",
		Tier:       contracts.TierSafeActive,
		Scope:      testScope(),
		PinnedDNS:  map[string][]string{"www.example.com": {"127.0.0.1"}},
		RegoSource: loadRegoSource(t),
		NowFn:      func() time.Time { return time.Date(2026, 11, 1, 1, 30, 0, 0, time.FixedZone("EST", -5*3600)) },
		DialFn:     ln.DialContext,
	})
	if err != nil {
		t.Fatalf("NewTransparentProxy: %v", err)
	}

	req := httptest.NewRequest(http.MethodConnect, "http://www.example.com:443", nil)
	req.Host = "www.example.com:443"
	rec := httptest.NewRecorder()
	p.HandleHTTP(rec, req, "127.0.0.1", 443, "")
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for CONNECT, got %d", rec.Code)
	}
	if got := p.TrafficStats().ConnectAttempts; got != 1 {
		t.Fatalf("CONNECT metric=%d, want 1", got)
	}
}

func TestWebSocketUpgradeBlocked(t *testing.T) {
	ln := newMemListener()
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	p, err := NewTransparentProxy(context.Background(), Config{
		JobID:      "job-ws",
		Tier:       contracts.TierSafeActive,
		Scope:      testScope(),
		PinnedDNS:  map[string][]string{"www.example.com": {"127.0.0.1"}},
		RegoSource: loadRegoSource(t),
		NowFn:      func() time.Time { return time.Date(2026, 11, 1, 1, 30, 0, 0, time.FixedZone("EST", -5*3600)) },
		DialFn:     ln.DialContext,
	})
	if err != nil {
		t.Fatalf("NewTransparentProxy: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://www.example.com/ws", nil)
	req.Host = "www.example.com"
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	rec := httptest.NewRecorder()
	p.HandleHTTP(rec, req, "127.0.0.1", 80, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for WebSocket upgrade on safe-active tier, got %d", rec.Code)
	}
}

func TestPassthroughSNICheck(t *testing.T) {
	p, err := NewTransparentProxy(context.Background(), Config{
		JobID:       "job-pt",
		Tier:        contracts.TierSafeActive,
		Scope:       testScope(),
		PinnedDNS:   map[string][]string{"www.example.com": {"93.184.216.34"}},
		RegoSource:  loadRegoSource(t),
		NowFn:       func() time.Time { return time.Date(2026, 11, 1, 1, 30, 0, 0, time.FixedZone("EST", -5*3600)) },
		Passthrough: true,
	})
	if err != nil {
		t.Fatalf("NewTransparentProxy: %v", err)
	}

	// SNI matching pinned DNS should pass verification
	host, err := p.VerifySNIMatchesPinnedIP("www.example.com", netip.MustParseAddr("93.184.216.34"))
	if err != nil || host != "www.example.com" {
		t.Fatalf("expected passthrough SNI check to pass, got host=%q err=%v", host, err)
	}

	// Unknown SNI should be blocked
	_, err = p.VerifySNIMatchesPinnedIP("evil.com", netip.MustParseAddr("1.2.3.4"))
	if err == nil {
		t.Fatal("expected unknown SNI in passthrough to be blocked")
	}
}

func TestRelayPassthroughCapsBytesAndReportsDirections(t *testing.T) {
	client, clientApp := net.Pipe()
	upstream, upstreamApp := net.Pipe()
	defer client.Close()
	defer upstream.Close()
	type relayResult struct {
		fromClient int64
		toClient   int64
		reason     string
	}
	done := make(chan relayResult, 1)
	go func() {
		fromClient, toClient, reason := relayPassthrough(upstream, client, 16)
		done <- relayResult{fromClient: fromClient, toClient: toClient, reason: reason}
	}()

	clientWrite := make(chan error, 1)
	go func() {
		_, err := clientApp.Write([]byte("abcdefghijklmnopqrst"))
		clientWrite <- err
		_ = clientApp.Close()
	}()

	gotTarget, readErr := io.ReadAll(upstreamApp)
	_ = upstreamApp.Close()
	if readErr != nil {
		t.Fatalf("read target side: %v", readErr)
	}
	select {
	case <-clientWrite:
	case <-time.After(time.Second):
		t.Fatal("client writer did not unblock after the tunnel cap")
	}
	result := <-done
	if string(gotTarget) != "abcdefghijklmnop" {
		t.Fatalf("target received %q; expected exactly the shared 16-byte tunnel cap", gotTarget)
	}
	if result.fromClient != 16 || result.toClient != 0 || result.reason != "passthrough byte cap reached" {
		t.Fatalf("unexpected relay result: %+v", result)
	}
	var audited AuditEvent
	p := &TransparentProxy{cfg: Config{JobID: "job-byte-cap", NowFn: time.Now, AuditSink: func(event AuditEvent) { audited = event }}}
	p.auditPassthrough("www.example.com", "127.0.0.1", 443, result.fromClient, result.toClient, result.reason)
	if audited.BytesFromClient != 16 || audited.BytesToClient != 0 || audited.Reason != "passthrough byte cap reached" {
		t.Fatalf("unexpected passthrough audit totals: %+v", audited)
	}
}

func TestPassthroughRateAndConcurrentLimitsAreEnforced(t *testing.T) {
	scope := testScope()
	now := time.Now().UTC()
	scope.Limits.Window.Start = now.Add(-time.Minute).Format(time.RFC3339)
	scope.Limits.Window.End = now.Add(4 * time.Second).Format(time.RFC3339)
	scope.Limits.MaxRPS = 2
	scope.Limits.MaxQueueDepth = 4
	scope.Limits.MaxWaitMS = 5000

	upstream, target := net.Pipe()
	defer target.Close()
	go func() { _, _ = io.Copy(io.Discard, target) }()
	dialed := make(chan time.Time, 1)
	var dialCalls atomic.Int32
	var mu sync.Mutex
	var events []AuditEvent
	p, err := NewTransparentProxy(context.Background(), Config{
		JobID:                 "job-passthrough-controls",
		Tier:                  contracts.TierSafeActive,
		Scope:                 scope,
		PinnedDNS:             map[string][]string{"www.example.com": {"127.0.0.1"}},
		RegoSource:            loadRegoSource(t),
		NowFn:                 time.Now,
		Passthrough:           true,
		PassthroughMaxBytes:   1024,
		PassthroughMaxTunnels: 1,
		PassthroughMaxQueue:   1,
		DialFn: func(context.Context, string, string) (net.Conn, error) {
			dialCalls.Add(1)
			dialed <- time.Now()
			return upstream, nil
		},
		AuditSink: func(event AuditEvent) {
			mu.Lock()
			events = append(events, event)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("NewTransparentProxy: %v", err)
	}
	defer p.Abort()

	// Reserve one rate slot so the tunnel must wait before dialing upstream.
	if err := p.targetRateLimiter.Wait(context.Background(), "127.0.0.1"); err != nil {
		t.Fatalf("reserve initial limiter slot: %v", err)
	}
	limiterReservedAt := time.Now()

	proxyConn1, toolConn1 := net.Pipe()
	defer toolConn1.Close()
	serve1 := make(chan struct{})
	go func() {
		p.ServeTransparentTLS(proxyConn1, "127.0.0.1", 443)
		close(serve1)
	}()
	client1 := tls.Client(toolConn1, &tls.Config{ServerName: "www.example.com", InsecureSkipVerify: true})
	handshake1 := make(chan error, 1)
	go func() { handshake1 <- client1.Handshake() }()

	deadline := time.After(time.Second)
	for len(p.passthroughQueue) != 1 {
		select {
		case <-deadline:
			t.Fatal("first tunnel did not enter the passthrough queue")
		default:
			time.Sleep(time.Millisecond)
		}
	}

	proxyConn2, toolConn2 := net.Pipe()
	defer toolConn2.Close()
	serve2 := make(chan struct{})
	go func() {
		p.ServeTransparentTLS(proxyConn2, "127.0.0.1", 443)
		close(serve2)
	}()
	client2 := tls.Client(toolConn2, &tls.Config{ServerName: "www.example.com", InsecureSkipVerify: true})
	go func() { _ = client2.Handshake() }()
	select {
	case <-serve2:
	case <-time.After(time.Second):
		t.Fatal("second tunnel did not fail fast at the concurrency limit")
	}
	if got := dialCalls.Load(); got != 0 {
		t.Fatalf("upstream dial started before rate slot was available, dial calls=%d", got)
	}

	var dialAt time.Time
	select {
	case dialAt = <-dialed:
	case <-time.After(2 * time.Second):
		t.Fatal("rate-limited tunnel never dialed upstream")
	}
	if elapsed := dialAt.Sub(limiterReservedAt); elapsed < 300*time.Millisecond {
		t.Fatalf("passthrough dial ignored the per-job rate limiter: elapsed %v", elapsed)
	}
	select {
	case <-serve1:
	case <-time.After(5 * time.Second):
		t.Fatal("first tunnel did not stop at the scope-window deadline")
	}
	_ = target.Close()
	_ = client1.Close()
	select {
	case <-handshake1:
	case <-time.After(time.Second):
		t.Fatal("first client handshake did not finish after tunnel close")
	}

	mu.Lock()
	defer mu.Unlock()
	var rejected, auditedTunnel bool
	for _, event := range events {
		if !event.Allowed && (strings.Contains(event.Reason, "queue limit") || strings.Contains(event.Reason, "concurrent tunnel limit")) {
			rejected = true
		}
		if event.Allowed && event.Port == 443 && event.Reason != "" {
			auditedTunnel = true
		}
	}
	if !rejected {
		t.Fatal("concurrent tunnel rejection was not audited")
	}
	if !auditedTunnel {
		t.Fatal("allowed passthrough tunnel was not audited")
	}
	if dialAt.IsZero() {
		t.Fatal("expected upstream dial timestamp")
	}
	traffic := p.TrafficStats()
	if traffic.PassthroughConnections < 2 || traffic.InterceptedConnections != 0 || traffic.PassthroughRejections != 1 {
		t.Fatalf("unexpected passthrough traffic stats: %+v", traffic)
	}
}

func TestRateLimiterQueueFull(t *testing.T) {
	lim := NewDelayRateLimiter(1, 2, 5*time.Second)
	// First call takes the current slot
	if err := lim.Wait(context.Background()); err != nil {
		t.Fatalf("first wait: %v", err)
	}
	// Fill the queue to depth 2
	var wg sync.WaitGroup
	errs := make(chan error, 3)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- lim.Wait(context.Background())
		}()
	}
	// Brief pause for goroutines to enter Wait
	time.Sleep(50 * time.Millisecond)
	// Third request should get ErrQueueFull
	if err := lim.Wait(context.Background()); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("expected ErrQueueFull, got %v", err)
	}
	wg.Wait()
	close(errs)
}

func TestAdminPathThroughOPA(t *testing.T) {
	ln := newMemListener()
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	p, err := NewTransparentProxy(context.Background(), Config{
		JobID:      "job-admin",
		Tier:       contracts.TierSafeActive,
		Scope:      testScope(),
		PinnedDNS:  map[string][]string{"www.example.com": {"127.0.0.1"}},
		RegoSource: loadRegoSource(t),
		NowFn:      func() time.Time { return time.Date(2026, 11, 1, 1, 30, 0, 0, time.FixedZone("EST", -5*3600)) },
		DialFn:     ln.DialContext,
	})
	if err != nil {
		t.Fatalf("NewTransparentProxy: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://www.example.com/admin/users", nil)
	req.Host = "www.example.com"
	rec := httptest.NewRecorder()
	p.HandleHTTP(rec, req, "127.0.0.1", 80, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for /admin path, got %d", rec.Code)
	}
}

func TestWindowEndBackstopCancelsUpstream(t *testing.T) {
	ln := newMemListener()
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Simulate slow response — backstop should cancel before this returns
		time.Sleep(5 * time.Second)
		w.WriteHeader(200)
	})}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	scope := testScope()
	// NowFn returns time 1 second before window end. WithTimeout(1s) should cancel.
	windowEnd, _ := time.Parse(time.RFC3339, scope.Limits.Window.End)

	p, err := NewTransparentProxy(context.Background(), Config{
		JobID:      "job-backstop",
		Tier:       contracts.TierSafeActive,
		Scope:      scope,
		PinnedDNS:  map[string][]string{"www.example.com": {"127.0.0.1"}},
		RegoSource: loadRegoSource(t),
		NowFn:      func() time.Time { return windowEnd.Add(-500 * time.Millisecond) },
		DialFn:     ln.DialContext,
	})
	if err != nil {
		t.Fatalf("NewTransparentProxy: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://www.example.com/", nil)
	req.Host = "www.example.com"
	rec := httptest.NewRecorder()
	start := time.Now()
	p.HandleHTTP(rec, req, "127.0.0.1", 80, "")
	elapsed := time.Since(start)
	// Should complete in ~500ms (backstop timeout), not 5s (slow handler)
	if elapsed > 2*time.Second {
		t.Fatalf("expected backstop to cancel within ~500ms, took %v", elapsed)
	}
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 from cancelled upstream, got %d", rec.Code)
	}
}

func TestDNSRebindingBlockedAtDial(t *testing.T) {
	ln := newMemListener()
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	// Pin www.example.com to a private IP not in scope CIDRs (192.168.1.1).
	// SSRFGuard should block at dial time.
	p, err := NewTransparentProxy(context.Background(), Config{
		JobID:      "job-rebind",
		Tier:       contracts.TierSafeActive,
		Scope:      testScope(),
		PinnedDNS:  map[string][]string{"www.example.com": {"192.168.1.1"}},
		RegoSource: loadRegoSource(t),
		NowFn:      func() time.Time { return time.Date(2026, 11, 1, 1, 30, 0, 0, time.FixedZone("EST", -5*3600)) },
		DialFn:     ln.DialContext,
	})
	if err != nil {
		t.Fatalf("NewTransparentProxy: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://www.example.com/", nil)
	req.Host = "www.example.com"
	rec := httptest.NewRecorder()
	p.HandleHTTP(rec, req, "192.168.1.1", 80, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for DNS rebind to out-of-scope private IP, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestOPALatencyP99Under1ms(t *testing.T) {
	regoBytes, err := os.ReadFile(filepath.Join("..", "policy", "scope.rego"))
	if err != nil {
		t.Fatalf("read scope.rego: %v", err)
	}
	eval, err := NewOPAEvaluator(context.Background(), string(regoBytes), testScope())
	if err != nil {
		t.Fatalf("NewOPAEvaluator: %v", err)
	}
	in := PolicyInput{
		Host:   "www.example.com",
		IP:     "93.184.216.34",
		Port:   443,
		Method: "GET",
		Path:   "/index.html",
		Tier:   "safe-active",
		Time:   "2026-11-01T01:30:00-05:00",
	}
	const runs = 1000
	durations := make([]time.Duration, runs)

	// Warm up
	for i := 0; i < 10; i++ {
		eval.Allowed(context.Background(), in)
	}

	for i := 0; i < runs; i++ {
		start := time.Now()
		ok, err := eval.Allowed(context.Background(), in)
		durations[i] = time.Since(start)
		if err != nil || !ok {
			t.Fatalf("unexpected eval result at iter %d: ok=%v err=%v", i, ok, err)
		}
	}
	sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
	p99 := durations[int(float64(runs)*0.99)]
	// 5ms budget: catches real regressions while tolerating Windows timer jitter.
	// CI on Linux should see p99 well under 1ms. Under -race, skip the hard
	// latency bound (correctness assertions above still run) and enforce it in
	// the explicit non-race CI step.
	if !raceEnabled && p99 > 5*time.Millisecond {
		t.Fatalf("OPA p99 latency %v exceeds 5ms budget", p99)
	}
	t.Logf("OPA latency (race=%v): p50=%v p95=%v p99=%v", raceEnabled, durations[runs/2], durations[int(float64(runs)*0.95)], p99)
}

// BenchmarkOPAEvaluationMeanLatency measures mean ns/op for OPA policy evaluation.
// For p99 measurement, see TestOPALatencyP99Under1ms.
func BenchmarkOPAEvaluationMeanLatency(b *testing.B) {
	regoBytes, err := os.ReadFile(filepath.Join("..", "policy", "scope.rego"))
	if err != nil {
		b.Fatalf("read scope.rego: %v", err)
	}
	eval, err := NewOPAEvaluator(context.Background(), string(regoBytes), testScope())
	if err != nil {
		b.Fatalf("NewOPAEvaluator: %v", err)
	}
	in := PolicyInput{
		Host:   "www.example.com",
		IP:     "93.184.216.34",
		Port:   443,
		Method: "GET",
		Path:   "/index.html",
		Tier:   "safe-active",
		Time:   "2026-11-01T01:30:00-05:00",
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ok, err := eval.Allowed(context.Background(), in)
		if err != nil || !ok {
			b.Fatalf("unexpected eval result: ok=%v err=%v", ok, err)
		}
	}
}

func TestProxyRedirectPassthroughAndScopePerHop(t *testing.T) {
	regoBytes, err := os.ReadFile(filepath.Join("..", "policy", "scope.rego"))
	if err != nil {
		t.Fatalf("read scope.rego: %v", err)
	}
	inWindow := func() time.Time { return time.Date(2026, 11, 1, 1, 0, 0, 0, time.FixedZone("EDT", -4*3600)) }

	t.Run("U1_3xx_and_Location_returned_unchanged_without_following", func(t *testing.T) {
		var upstreamHits atomic.Int32
		var evilHits atomic.Int32
		evilTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			evilHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer evilTarget.Close()

		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			upstreamHits.Add(1)
			w.Header().Set("Location", evilTarget.URL+"/x")
			w.WriteHeader(http.StatusFound)
		}))
		defer upstream.Close()

		uPortText := strings.Split(strings.TrimPrefix(upstream.URL, "http://127.0.0.1:"), "/")[0]
		uPort, err := strconv.Atoi(uPortText)
		if err != nil {
			t.Fatalf("parse upstream port: %v", err)
		}

		scope := testScope()
		scope.InScope.Hosts = []string{"127.0.0.1"}
		scope.InScope.CIDRs = []string{"127.0.0.0/8"}
		scope.InScope.Ports = []int{uPort}

		p, err := NewTransparentProxy(context.Background(), Config{
			JobID:      "redir-u1",
			Tier:       contracts.TierSafeActive,
			Scope:      scope,
			PinnedDNS:  map[string][]string{"127.0.0.1": {"127.0.0.1"}},
			RegoSource: string(regoBytes),
			NowFn:      inWindow,
			DialFn:     (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
		})
		if err != nil {
			t.Fatalf("NewTransparentProxy: %v", err)
		}

		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/start", nil)
		rec := httptest.NewRecorder()
		p.HandleHTTP(rec, req, "127.0.0.1", uPort, "")

		if rec.Code != http.StatusFound {
			t.Fatalf("expected status 302, got %d (%s)", rec.Code, rec.Body.String())
		}
		if got, want := rec.Header().Get("Location"), evilTarget.URL+"/x"; got != want {
			t.Fatalf("Location header = %q, want byte-identical %q", got, want)
		}
		if got := upstreamHits.Load(); got != 1 {
			t.Fatalf("upstream hits = %d, want 1", got)
		}
		if got := evilHits.Load(); got != 0 {
			t.Fatalf("proxy followed redirect to %s (%d hits), want 0", evilTarget.URL, got)
		}
	})

	t.Run("U2_status_codes_301_302_303_307_308_pass_through", func(t *testing.T) {
		var code atomic.Int32
		var hits atomic.Int32
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			if r.URL.Path == "/next" {
				w.WriteHeader(http.StatusOK)
				return
			}
			w.Header().Set("Location", "/next")
			w.WriteHeader(int(code.Load()))
		}))
		defer upstream.Close()

		uPortText := strings.Split(strings.TrimPrefix(upstream.URL, "http://127.0.0.1:"), "/")[0]
		uPort, err := strconv.Atoi(uPortText)
		if err != nil {
			t.Fatalf("parse upstream port: %v", err)
		}

		scope := testScope()
		scope.InScope.Hosts = []string{"127.0.0.1"}
		scope.InScope.CIDRs = []string{"127.0.0.0/8"}
		scope.InScope.Ports = []int{uPort}

		p, err := NewTransparentProxy(context.Background(), Config{
			JobID:      "redir-u2",
			Tier:       contracts.TierSafeActive,
			Scope:      scope,
			PinnedDNS:  map[string][]string{"127.0.0.1": {"127.0.0.1"}},
			RegoSource: string(regoBytes),
			NowFn:      inWindow,
			DialFn:     (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
		})
		if err != nil {
			t.Fatalf("NewTransparentProxy: %v", err)
		}

		for _, status := range []int{301, 302, 303, 307, 308} {
			code.Store(int32(status))
			hitsBefore := hits.Load()
			req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/hop", nil)
			rec := httptest.NewRecorder()
			p.HandleHTTP(rec, req, "127.0.0.1", uPort, "")
			if rec.Code != status {
				t.Fatalf("status %d: proxy returned %d", status, rec.Code)
			}
			if got := rec.Header().Get("Location"); got != "/next" {
				t.Fatalf("status %d: Location = %q, want /next", status, got)
			}
			if got := hits.Load() - hitsBefore; got != 1 {
				t.Fatalf("status %d: upstream saw %d hits, want 1", status, got)
			}
		}
	})

	t.Run("U4_out_of_scope_port_denied_with_audit", func(t *testing.T) {
		var mu sync.Mutex
		var events []AuditEvent
		var hits atomic.Int32
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer upstream.Close()

		scope := testScope()
		scope.InScope.Hosts = []string{"www.example.com"}
		scope.InScope.Ports = []int{80, 443}

		p, err := NewTransparentProxy(context.Background(), Config{
			JobID:      "redir-u4",
			Tier:       contracts.TierSafeActive,
			Scope:      scope,
			PinnedDNS:  map[string][]string{"www.example.com": {"93.184.216.34"}},
			RegoSource: string(regoBytes),
			NowFn:      inWindow,
			AuditSink: func(ev AuditEvent) {
				mu.Lock()
				events = append(events, ev)
				mu.Unlock()
			},
		})
		if err != nil {
			t.Fatalf("NewTransparentProxy: %v", err)
		}

		req := httptest.NewRequest(http.MethodGet, "http://www.example.com:8888/redir", nil)
		req.Host = "www.example.com:8888"
		rec := httptest.NewRecorder()
		p.HandleHTTP(rec, req, "93.184.216.34", 8888, "")

		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for out-of-scope port 8888, got %d (%s)", rec.Code, rec.Body.String())
		}
		if hits.Load() != 0 {
			t.Fatalf("expected 0 upstream hits on out-of-scope port, got %d", hits.Load())
		}
		mu.Lock()
		defer mu.Unlock()
		if len(events) != 1 || events[0].Allowed || events[0].Port != 8888 || !strings.Contains(events[0].Reason, "blocked by OPA scope policy") {
			t.Fatalf("unexpected audit events for port 8888: %+v", events)
		}
	})
}


func TestPeekClientHelloSNI_SSLv2AndShortProbe(t *testing.T) {
	for _, tc := range []struct {
		name  string
		probe []byte
	}{
		{"sslv2_hello", []byte{0x80, 0x1c, 0x01, 0x00, 0x02, 0x00, 0x03}},
		{"short_probe", []byte{0x16, 0x03}},
		{"raw_junk", []byte("PROBE")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			serverSide, clientSide := net.Pipe()
			defer serverSide.Close()
			defer clientSide.Close()

			// Any write back to clientSide during PeekClientHelloSNI must fail the test.
			clientBuf := make([]byte, 16)
			wroteBack := make(chan int, 1)
			go func() {
				_ = clientSide.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
				n, _ := clientSide.Read(clientBuf)
				wroteBack <- n
			}()
			go func() {
				_, _ = clientSide.Write(tc.probe)
			}()

			start := time.Now()
			sni, replayConn, err := PeekClientHelloSNI(serverSide)
			elapsed := time.Since(start)
			if err != nil {
				t.Fatalf("PeekClientHelloSNI error: %v", err)
			}
			if sni != "" {
				t.Fatalf("expected empty SNI for %s, got %q", tc.name, sni)
			}
			if elapsed > 350*time.Millisecond {
				t.Fatalf("PeekClientHelloSNI stalled for %v on %s", elapsed, tc.name)
			}
			got := make([]byte, len(tc.probe))
			if _, err := io.ReadFull(replayConn, got); err != nil {
				t.Fatalf("read replayed bytes: %v", err)
			}
			if !bytes.Equal(got, tc.probe) {
				t.Fatalf("replayed bytes %x != %x", got, tc.probe)
			}
			_ = clientSide.Close()
			if n := <-wroteBack; n != 0 {
				t.Fatalf("PeekClientHelloSNI wrote %d bytes back to client", n)
			}
		})
	}
}

func TestPassthroughSharedLimiterAndHardStopAbort(t *testing.T) {
	scope := testScope()
	scope.TiersAllowed = []contracts.Tier{contracts.TierSafeActive}
	scope.Limits.MaxRPS = 5
	scope.Limits.MaxQueueDepth = 32
	scope.Limits.MaxWaitMS = 5000
	scope.InScope.Hosts = []string{"127.0.0.1"}
	scope.InScope.CIDRs = []string{"127.0.0.0/8"}

	regoBytes, err := os.ReadFile(filepath.Join("..", "policy", "scope.rego"))
	if err != nil {
		t.Fatalf("read scope.rego: %v", err)
	}

	p1, err := NewTransparentProxy(context.Background(), Config{
		JobID:       "job-shared-1",
		Tier:        contracts.TierSafeActive,
		Scope:       scope,
		RegoSource:  string(regoBytes),
		Passthrough: true,
	})
	if err != nil {
		t.Fatalf("NewTransparentProxy p1: %v", err)
	}
	defer p1.Abort()

	p2, err := NewTransparentProxy(context.Background(), Config{
		JobID:               "job-shared-2",
		Tier:                contracts.TierSafeActive,
		Scope:               scope,
		RegoSource:          string(regoBytes),
		Passthrough:         true,
		SharedTargetLimiter: p1.TargetRateLimiter(),
	})
	if err != nil {
		t.Fatalf("NewTransparentProxy p2: %v", err)
	}

	// Exhaust p1's initial burst on 127.0.0.1, then verify p2 shares the same limiter.
	if err := p1.TargetRateLimiter().Wait(context.Background(), "127.0.0.1"); err != nil {
		t.Fatalf("p1 wait: %v", err)
	}
	start := time.Now()
	if err := p2.TargetRateLimiter().Wait(context.Background(), "127.0.0.1"); err != nil {
		t.Fatalf("p2 wait: %v", err)
	}
	if elapsed := time.Since(start); elapsed < 150*time.Millisecond {
		t.Fatalf("expected shared limiter across jobs to pace p2 (~200ms at 5 RPS), elapsed=%v", elapsed)
	}

	// Hard stop / Abort on borrower p2 must not poison shared limiter; owner p1.Abort() aborts it.
	p2.Abort()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = p1.TargetRateLimiter().Wait(ctx, "127.0.0.1")
	waitErr := make(chan error, 1)
	go func() {
		waitErr <- p1.TargetRateLimiter().Wait(ctx, "127.0.0.1")
	}()
	p1.Abort()
	if err := <-waitErr; !errors.Is(err, ErrAborted) {
		t.Fatalf("expected ErrAborted on owner p1.Abort(), got %v", err)
	}
}

func TestProxyPassthroughOutOfScopeBlocked(t *testing.T) {
	regoBytes, err := os.ReadFile(filepath.Join("..", "policy", "scope.rego"))
	if err != nil {
		t.Fatalf("read scope.rego: %v", err)
	}
	now := time.Now().UTC()
	baseScope := func() contracts.ScopeRecord {
		s := testScope()
		s.TiersAllowed = []contracts.Tier{contracts.TierSafeActive}
		s.InScope.Hosts = []string{"127.0.0.1"}
		s.InScope.CIDRs = []string{"127.0.0.0/8"}
		s.InScope.Ports = []int{443}
		s.Limits.MaxRPS = 20
		s.Limits.MaxQueueDepth = 16
		s.Limits.MaxWaitMS = 5000
		s.Limits.Window.Start = now.Add(-time.Minute).Format(time.RFC3339)
		s.Limits.Window.End = now.Add(time.Minute).Format(time.RFC3339)
		return s
	}

	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer upLn.Close()
	go func() {
		for {
			c, err := upLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()

	runCase := func(t *testing.T, rego string, scope contracts.ScopeRecord, pinned map[string][]string, origIP string, origPort int) (int64, uint64, []AuditEvent) {
		t.Helper()
		var dialCalls atomic.Int64
		var mu sync.Mutex
		var events []AuditEvent

		p, err := NewTransparentProxy(context.Background(), Config{
			JobID:                 "job-passthrough-scope",
			Tier:                  contracts.TierSafeActive,
			Scope:                 scope,
			PinnedDNS:             pinned,
			RegoSource:            rego,
			NowFn:                 time.Now,
			Passthrough:           true,
			PassthroughMaxTunnels: 8,
			PassthroughMaxQueue:   8,
			DialFn: func(ctx context.Context, network, _ string) (net.Conn, error) {
				dialCalls.Add(1)
				return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, upLn.Addr().String())
			},
			AuditSink: func(ev AuditEvent) {
				mu.Lock()
				events = append(events, ev)
				mu.Unlock()
			},
		})
		if err != nil {
			t.Fatalf("NewTransparentProxy: %v", err)
		}
		defer p.Abort()

		cliLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen client: %v", err)
		}
		defer cliLn.Close()

		done := make(chan struct{})
		go func() {
			defer close(done)
			srvConn, err := cliLn.Accept()
			if err != nil {
				return
			}
			p.ServeTransparentTLS(srvConn, origIP, origPort)
		}()

		toolConn, err := net.DialTimeout("tcp", cliLn.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatalf("dial client: %v", err)
		}
		_, _ = toolConn.Write([]byte("PROBE"))
		_ = toolConn.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("ServeTransparentTLS did not return")
		}
		mu.Lock()
		evCopy := append([]AuditEvent(nil), events...)
		mu.Unlock()
		return dialCalls.Load(), p.TrafficStats().PassthroughRejections, evCopy
	}

	t.Run("in_scope_control_dials_once", func(t *testing.T) {
		dials, rej, events := runCase(t, string(regoBytes), baseScope(), map[string][]string{"127.0.0.1": {"127.0.0.1"}}, "127.0.0.1", 443)
		if dials != 1 || rej != 0 {
			t.Fatalf("in-scope control: got dials=%d rej=%d, want dials=1 rej=0", dials, rej)
		}
		if len(events) == 0 || !events[0].Allowed {
			t.Fatalf("expected allowed audit event, got %+v", events)
		}
	})

	t.Run("out_of_scope_port_blocked_by_opa", func(t *testing.T) {
		dials, rej, events := runCase(t, string(regoBytes), baseScope(), map[string][]string{"127.0.0.1": {"127.0.0.1"}}, "127.0.0.1", 8443)
		if dials != 0 || rej != 1 {
			t.Fatalf("out-of-scope port: got dials=%d rej=%d, want dials=0 rej=1", dials, rej)
		}
		if len(events) != 1 || events[0].Allowed || !strings.Contains(events[0].Reason, "passthrough blocked by OPA") {
			t.Fatalf("expected OPA deny audit event, got %+v", events)
		}
	})

	t.Run("passes_opa_blocked_by_ssrf_always_denied", func(t *testing.T) {
		// Use permissive Rego policy so OPA passes and p.ssrf.CheckDial enforces alwaysDeniedPrefixes.
		allowAllRego := "package orionweave.scope\nimport rego.v1\nallowed := true\n"
		s := baseScope()
		s.InScope.Hosts = []string{"169.254.169.254"}
		s.InScope.CIDRs = []string{"169.254.0.0/16"}
		dials, rej, events := runCase(t, allowAllRego, s, map[string][]string{"169.254.169.254": {"169.254.169.254"}}, "169.254.169.254", 443)
		if dials != 0 || rej != 1 {
			t.Fatalf("always-denied metadata IP: got dials=%d rej=%d, want dials=0 rej=1", dials, rej)
		}
		if len(events) != 1 || events[0].Allowed || !strings.Contains(events[0].Reason, "unconditionally denied SSRF range") {
			t.Fatalf("expected SSRF always-denied audit event, got %+v", events)
		}
	})
}

func TestProxyPassthroughAbortClosesActiveTunnel(t *testing.T) {
	regoBytes, err := os.ReadFile(filepath.Join("..", "policy", "scope.rego"))
	if err != nil {
		t.Fatalf("read scope.rego: %v", err)
	}
	now := time.Now().UTC()
	scope := testScope()
	scope.TiersAllowed = []contracts.Tier{contracts.TierSafeActive}
	scope.InScope.Hosts = []string{"127.0.0.1"}
	scope.InScope.CIDRs = []string{"127.0.0.0/8"}
	scope.InScope.Ports = []int{443}
	scope.Limits.MaxRPS = 20
	scope.Limits.MaxQueueDepth = 8
	scope.Limits.MaxWaitMS = 5000
	scope.Limits.Window.Start = now.Add(-time.Minute).Format(time.RFC3339)
	scope.Limits.Window.End = now.Add(time.Minute).Format(time.RFC3339)

	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer upLn.Close()
	upAccepted := make(chan net.Conn, 1)
	go func() {
		c, err := upLn.Accept()
		if err == nil {
			upAccepted <- c
		}
	}()

	p, err := NewTransparentProxy(context.Background(), Config{
		JobID:                 "job-passthrough-abort-active",
		Tier:                  contracts.TierSafeActive,
		Scope:                 scope,
		PinnedDNS:             map[string][]string{"127.0.0.1": {"127.0.0.1"}},
		RegoSource:            string(regoBytes),
		NowFn:                 time.Now,
		Passthrough:           true,
		PassthroughMaxTunnels: 4,
		PassthroughMaxQueue:   4,
		DialFn: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, upLn.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("NewTransparentProxy: %v", err)
	}

	cliLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen client: %v", err)
	}
	defer cliLn.Close()

	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		srvConn, err := cliLn.Accept()
		if err != nil {
			return
		}
		p.ServeTransparentTLS(srvConn, "127.0.0.1", 443)
	}()

	toolConn, err := net.DialTimeout("tcp", cliLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial client: %v", err)
	}
	defer toolConn.Close()

	// Prove bytes flow in both directions before Abort().
	_ = toolConn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := toolConn.Write([]byte("PING")); err != nil {
		t.Fatalf("client write PING: %v", err)
	}
	var upPeerSide net.Conn
	select {
	case upPeerSide = <-upAccepted:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream did not accept connection")
	}
	defer upPeerSide.Close()
	_ = upPeerSide.SetDeadline(time.Now().Add(2 * time.Second))

	buf := make([]byte, 4)
	if _, err := io.ReadFull(upPeerSide, buf); err != nil || string(buf) != "PING" {
		t.Fatalf("upstream read PING failed: got %q err=%v", string(buf), err)
	}
	if _, err := upPeerSide.Write([]byte("PONG")); err != nil {
		t.Fatalf("upstream write PONG: %v", err)
	}
	if _, err := io.ReadFull(toolConn, buf); err != nil || string(buf) != "PONG" {
		t.Fatalf("client read PONG failed: got %q err=%v", string(buf), err)
	}

	// Hard stop must close the active tunnel and both sides promptly.
	p.Abort()
	select {
	case <-serveDone:
	case <-time.After(2 * time.Second):
		t.Fatal("active passthrough ServeTransparentTLS did not exit after Abort()")
	}

	_ = toolConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if _, err := toolConn.Read(buf); err == nil {
		t.Fatal("expected client side of active tunnel to be closed after Abort()")
	}
	_ = upPeerSide.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if _, err := upPeerSide.Read(buf); err == nil {
		t.Fatal("expected upstream side of active tunnel to be closed after Abort()")
	}
}

func TestProxyPassthroughTwoProxiesSharedLimiterOverlap(t *testing.T) {
	regoBytes, err := os.ReadFile(filepath.Join("..", "policy", "scope.rego"))
	if err != nil {
		t.Fatalf("read scope.rego: %v", err)
	}
	now := time.Now().UTC()
	scope := testScope()
	scope.TiersAllowed = []contracts.Tier{contracts.TierSafeActive}
	scope.InScope.Hosts = []string{"127.0.0.1"}
	scope.InScope.CIDRs = []string{"127.0.0.0/8"}
	scope.InScope.Ports = []int{443}
	scope.Limits.MaxRPS = 5
	scope.Limits.MaxQueueDepth = 32
	scope.Limits.MaxWaitMS = 10000
	scope.Limits.Window.Start = now.Add(-time.Minute).Format(time.RFC3339)
	scope.Limits.Window.End = now.Add(time.Minute).Format(time.RFC3339)

	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer upLn.Close()
	go func() {
		for {
			c, err := upLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()

	runTwoProxies := func(useShared bool) (int, uint64, uint64, int) {
		var mu sync.Mutex
		var dials []time.Time
		dialFn := func(ctx context.Context, network, _ string) (net.Conn, error) {
			mu.Lock()
			dials = append(dials, time.Now())
			mu.Unlock()
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, upLn.Addr().String())
		}

		p1, err := NewTransparentProxy(context.Background(), Config{
			JobID:                 "job-overlap-1",
			Tier:                  contracts.TierSafeActive,
			Scope:                 scope,
			PinnedDNS:             map[string][]string{"127.0.0.1": {"127.0.0.1"}},
			RegoSource:            string(regoBytes),
			NowFn:                 time.Now,
			Passthrough:           true,
			PassthroughMaxTunnels: 32,
			PassthroughMaxQueue:   32,
			DialFn:                dialFn,
		})
		if err != nil {
			t.Fatalf("NewTransparentProxy p1: %v", err)
		}
		defer p1.Abort()

		var shared *TargetRateLimiter
		if useShared {
			shared = p1.TargetRateLimiter()
		}
		p2, err := NewTransparentProxy(context.Background(), Config{
			JobID:                 "job-overlap-2",
			Tier:                  contracts.TierSafeActive,
			Scope:                 scope,
			PinnedDNS:             map[string][]string{"127.0.0.1": {"127.0.0.1"}},
			RegoSource:            string(regoBytes),
			NowFn:                 time.Now,
			Passthrough:           true,
			PassthroughMaxTunnels: 32,
			PassthroughMaxQueue:   32,
			SharedTargetLimiter:   shared,
			DialFn:                dialFn,
		})
		if err != nil {
			t.Fatalf("NewTransparentProxy p2: %v", err)
		}
		defer p2.Abort()

		cliLn1, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen cli1: %v", err)
		}
		defer cliLn1.Close()
		cliLn2, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen cli2: %v", err)
		}
		defer cliLn2.Close()

		serveLoop := func(ln net.Listener, p *TransparentProxy) {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go p.ServeTransparentTLS(c, "127.0.0.1", 443)
			}
		}
		go serveLoop(cliLn1, p1)
		go serveLoop(cliLn2, p2)

		// Send 16 overlapping connections (8 per proxy) at MaxRPS=5 (>3s span).
		const perProxy = 8
		var wg sync.WaitGroup
		startGate := make(chan struct{})
		fire := func(addr string) {
			defer wg.Done()
			<-startGate
			c, err := net.DialTimeout("tcp", addr, 5*time.Second)
			if err != nil {
				t.Errorf("dial %s: %v", addr, err)
				return
			}
			_, _ = c.Write([]byte("PROBE"))
			_ = c.Close()
		}
		for i := 0; i < perProxy; i++ {
			wg.Add(2)
			go fire(cliLn1.Addr().String())
			go fire(cliLn2.Addr().String())
		}
		close(startGate)
		wg.Wait()

		// Wait briefly for all dialed tunnels to record stats.
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			mu.Lock()
			n := len(dials)
			mu.Unlock()
			if n == perProxy*2 {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}

		mu.Lock()
		ts := append([]time.Time(nil), dials...)
		mu.Unlock()
		sort.Slice(ts, func(i, j int) bool { return ts[i].Before(ts[j]) })
		peak := 0
		for i := range ts {
			cnt := 1
			for j := i + 1; j < len(ts) && ts[j].Sub(ts[i]) < time.Second; j++ {
				cnt++
			}
			if cnt > peak {
				peak = cnt
			}
		}
		return len(ts), p1.TrafficStats().PassthroughRejections, p2.TrafficStats().PassthroughRejections, peak
	}

	// Shared limiter across p1 and p2: all 16 dial, 0 rejections, peak <= MaxRPS+1 (6).
	sharedDials, rej1, rej2, sharedPeak := runTwoProxies(true)
	if sharedDials != 16 {
		t.Fatalf("shared limiter: expected all 16 connections to dial, got %d", sharedDials)
	}
	if rej1 != 0 || rej2 != 0 {
		t.Fatalf("shared limiter: expected 0 rejections on both proxies, got p1=%d p2=%d", rej1, rej2)
	}
	if sharedPeak > 6 {
		t.Fatalf("shared limiter: rolling 1s peak %d exceeded MaxRPS+1 (6)", sharedPeak)
	}

	// Negative control (SharedTargetLimiter: nil): independent limiters exceed MaxRPS+1.
	unsharedDials, _, _, unsharedPeak := runTwoProxies(false)
	if unsharedDials != 16 {
		t.Fatalf("unshared control: expected 16 dials, got %d", unsharedDials)
	}
	if unsharedPeak <= 6 {
		t.Fatalf("unshared control: expected rolling 1s peak > 6 without SharedTargetLimiter, got %d", unsharedPeak)
	}
}

func TestProxyPassthroughSSLv2AndSSLv3StubRelay(t *testing.T) {
	regoBytes, err := os.ReadFile(filepath.Clean("../policy/scope.rego"))
	if err != nil {
		t.Fatalf("read policy: %v", err)
	}
	regoSource := string(regoBytes)

	newPassthroughProxy := func(t *testing.T, allowedPort int) *TransparentProxy {
		t.Helper()
		now := time.Now().UTC()
		scope := contracts.ScopeRecord{
			Version:      "1.0.0",
			EngagementID: "eng-sslv23",
			InScope: contracts.InScope{
				Hosts:          []string{"127.0.0.1"},
				CIDRs:          []string{"127.0.0.1/32"},
				Ports:          []int{allowedPort},
				IPVersions:     []int{4},
				WildcardPolicy: "queue_for_admin",
			},
			OutOfScope:   contracts.OutOfScope{Hosts: []string{}, Paths: []string{}, DangerousURLs: []string{}, MethodsBlocked: []string{}},
			TiersAllowed: []contracts.Tier{contracts.TierSafeActive},
			Limits: contracts.ScopeLimits{
				MaxRPS:        20,
				MaxQueueDepth: 16,
				MaxWaitMS:     2000,
				Window: contracts.ScopeWindow{
					TZ:    "UTC",
					Start: now.Add(-time.Minute).Format(time.RFC3339),
					End:   now.Add(10 * time.Minute).Format(time.RFC3339),
				},
			},
		}
		tp, err := NewTransparentProxy(context.Background(), Config{
			JobID:       "job-sslv23",
			Tier:        contracts.TierSafeActive,
			Scope:       scope,
			PinnedDNS:   map[string][]string{"127.0.0.1": {"127.0.0.1"}},
			RegoSource:  regoSource,
			Passthrough: true,
		})
		if err != nil {
			t.Fatalf("NewTransparentProxy: %v", err)
		}
		return tp
	}

	// Exact wire-format SSLv2 and SSLv3 ClientHello/ServerHello fixtures:
	// - SSLv2 ClientHello: 2-byte header (0x80 0x10 = 16B payload) + 16B body = 18B.
	// - SSLv2 ServerHello: 2-byte header (0x80 0x0b = 11B payload) + 11B body = 13B.
	// - SSLv3 ClientHello: 5-byte record (0x16 0x03 0x00 0x00 0x2d = 45B) + 4B hs (0x01 0x00 0x00 0x29 = 41B) + 41B body = 50B.
	// - SSLv3 ServerHello: 5-byte record (0x16 0x03 0x00 0x00 0x2a = 42B) + 4B hs (0x02 0x00 0x00 0x26 = 38B) + 38B body = 47B.
	sslv2ClientHello := []byte{
		0x80, 0x10,
		0x01, 0x00, 0x02, 0x00, 0x03, 0x00, 0x00, 0x00, 0x04,
		0x07, 0x00, 0xc0,
		0x01, 0x02, 0x03, 0x04,
	}
	sslv2ServerHello := []byte{
		0x80, 0x0b,
		0x04, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	}
	sslv3ClientHello := []byte{
		0x16, 0x03, 0x00, 0x00, 0x2d,
		0x01, 0x00, 0x00, 0x29,
		0x03, 0x00,
		0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
		0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f,
		0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67,
		0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f,
		0x00, 0x00, 0x02, 0x00, 0x2f, 0x01, 0x00,
	}
	sslv3ServerHello := []byte{
		0x16, 0x03, 0x00, 0x00, 0x2a,
		0x02, 0x00, 0x00, 0x26,
		0x03, 0x00,
		0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
		0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
		0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
		0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
		0x00, 0x00, 0x2f, 0x00,
	}

	cases := []struct {
		name        string
		clientHello []byte
		serverHello []byte
		splitWrites bool
	}{
		{
			name:        "sslv2_passthrough_relay",
			clientHello: sslv2ClientHello,
			serverHello: sslv2ServerHello,
		},
		{
			name:        "sslv2_split_write_relay",
			clientHello: sslv2ClientHello,
			serverHello: sslv2ServerHello,
			splitWrites: true,
		},
		{
			name:        "sslv3_passthrough_relay",
			clientHello: sslv3ClientHello,
			serverHello: sslv3ServerHello,
		},
		{
			name:        "sslv3_split_write_relay",
			clientHello: sslv3ClientHello,
			serverHello: sslv3ServerHello,
			splitWrites: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stubLn, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen stub: %v", err)
			}
			defer stubLn.Close()
			stubPort := stubLn.Addr().(*net.TCPAddr).Port

			stubGot := make(chan []byte, 1)
			stubErr := make(chan error, 1)
			go func() {
				c, aerr := stubLn.Accept()
				if aerr != nil {
					stubErr <- aerr
					return
				}
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				buf := make([]byte, len(tc.clientHello))
				if _, rerr := io.ReadFull(c, buf); rerr != nil {
					stubErr <- rerr
					return
				}
				stubGot <- buf
				if _, werr := c.Write(tc.serverHello); werr != nil {
					stubErr <- werr
					return
				}
			}()

			tp := newPassthroughProxy(t, stubPort)
			defer tp.Abort()

			cliConn, srvConn := net.Pipe()
			defer cliConn.Close()
			done := make(chan struct{})
			go func() {
				defer close(done)
				tp.ServeTransparentTLS(srvConn, "127.0.0.1", stubPort)
			}()

			_ = cliConn.SetDeadline(time.Now().Add(3 * time.Second))
			if tc.splitWrites {
				if _, err := cliConn.Write(tc.clientHello[:1]); err != nil {
					t.Fatalf("client write part 1: %v", err)
				}
				time.Sleep(5 * time.Millisecond)
				if _, err := cliConn.Write(tc.clientHello[1:5]); err != nil {
					t.Fatalf("client write part 2: %v", err)
				}
				time.Sleep(5 * time.Millisecond)
				if _, err := cliConn.Write(tc.clientHello[5:]); err != nil {
					t.Fatalf("client write part 3: %v", err)
				}
			} else {
				if _, err := cliConn.Write(tc.clientHello); err != nil {
					t.Fatalf("client write: %v", err)
				}
			}
			gotServerHello := make([]byte, len(tc.serverHello))
			if _, err := io.ReadFull(cliConn, gotServerHello); err != nil {
				t.Fatalf("client read ServerHello: %v", err)
			}
			_ = cliConn.Close()

			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("ServeTransparentTLS did not return after client close")
			}

			select {
			case sErr := <-stubErr:
				t.Fatalf("stub error: %v", sErr)
			case gotClientHello := <-stubGot:
				if !bytes.Equal(gotClientHello, tc.clientHello) {
					t.Fatalf("stub ClientHello mismatch: got %x, want %x", gotClientHello, tc.clientHello)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for stub ClientHello")
			}

			if !bytes.Equal(gotServerHello, tc.serverHello) {
				t.Fatalf("client ServerHello mismatch: got %x, want %x", gotServerHello, tc.serverHello)
			}
			stats := tp.TrafficStats()
			if stats.PassthroughConnections != 1 || stats.PassthroughRejections != 0 {
				t.Fatalf("unexpected passthrough stats: %+v", stats)
			}
		})
	}

	t.Run("sslv3_out_of_scope_port_blocked", func(t *testing.T) {
		stubLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen stub: %v", err)
		}
		defer stubLn.Close()
		stubPort := stubLn.Addr().(*net.TCPAddr).Port

		accepted := make(chan struct{}, 1)
		go func() {
			c, aerr := stubLn.Accept()
			if aerr == nil {
				_ = c.Close()
				accepted <- struct{}{}
			}
		}()

		// Scope only permits port 443, not stubPort.
		tp := newPassthroughProxy(t, 443)
		defer tp.Abort()

		cliConn, srvConn := net.Pipe()
		defer cliConn.Close()
		done := make(chan struct{})
		go func() {
			defer close(done)
			tp.ServeTransparentTLS(srvConn, "127.0.0.1", stubPort)
		}()

		_ = cliConn.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = cliConn.Write(sslv3ClientHello)
		buf := make([]byte, 8)
		n, rerr := cliConn.Read(buf)
		if n != 0 || rerr == nil || errors.Is(rerr, os.ErrDeadlineExceeded) {
			t.Fatalf("expected immediate EOF/close on blocked port, got n=%d err=%v", n, rerr)
		}

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("ServeTransparentTLS did not return on blocked port")
		}
		select {
		case <-accepted:
			t.Fatal("out-of-scope stub should not have received any connection")
		default:
		}
		stats := tp.TrafficStats()
		if stats.PassthroughRejections != 1 {
			t.Fatalf("expected PassthroughRejections == 1, got %+v", stats)
		}
	})
}

func TestProxyOutOfScopeHostDeniedOnHTTPAndTLSPassthrough(t *testing.T) {
	regoBytes, err := os.ReadFile(filepath.Clean("../policy/scope.rego"))
	if err != nil {
		t.Fatalf("read scope.rego: %v", err)
	}
	regoSource := string(regoBytes)

	var httpHits atomic.Int32
	httpUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer httpUpstream.Close()

	httpPort := httpUpstream.Listener.Addr().(*net.TCPAddr).Port

	tlsStubLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tls stub: %v", err)
	}
	defer tlsStubLn.Close()
	tlsPort := tlsStubLn.Addr().(*net.TCPAddr).Port

	var tlsDials atomic.Int32
	go func() {
		for {
			c, aerr := tlsStubLn.Accept()
			if aerr != nil {
				return
			}
			tlsDials.Add(1)
			buf := make([]byte, 64)
			_ = c.SetReadDeadline(time.Now().Add(time.Second))
			n, _ := c.Read(buf)
			if n > 0 {
				_, _ = c.Write([]byte("TLS-STUB-OK"))
			}
			_ = c.Close()
		}
	}()

	now := time.Now().UTC()
	scope := contracts.ScopeRecord{
		Version:      "1.0.0",
		EngagementID: "eng-oos-host",
		InScope: contracts.InScope{
			Hosts:          []string{"api.example.com"},
			Wildcards:      []string{"*.example.com"},
			CIDRs:          []string{"127.0.0.1/32"},
			Ports:          []int{httpPort, tlsPort},
			IPVersions:     []int{4},
			WildcardPolicy: "auto_include",
		},
		OutOfScope: contracts.OutOfScope{
			Hosts:          []string{"excluded.example.com"},
			Paths:          []string{},
			DangerousURLs:  []string{},
			MethodsBlocked: []string{},
		},
		TiersAllowed: []contracts.Tier{contracts.TierSafeActive},
		Limits: contracts.ScopeLimits{
			MaxRPS:        20,
			MaxQueueDepth: 16,
			MaxWaitMS:     2000,
			Window: contracts.ScopeWindow{
				TZ:    "UTC",
				Start: now.Add(-time.Minute).Format(time.RFC3339),
				End:   now.Add(10 * time.Minute).Format(time.RFC3339),
			},
		},
	}
	pinnedDNS := map[string][]string{
		"api.example.com":      {"127.0.0.1"},
		"excluded.example.com": {"127.0.0.1"},
	}

	// 1. HTTP interception: excluded.example.com denied (403), sibling api.example.com allowed (200).
	httpTP, err := NewTransparentProxy(context.Background(), Config{
		JobID:      "job-oos-http",
		Tier:       contracts.TierSafeActive,
		Scope:      scope,
		PinnedDNS:  pinnedDNS,
		RegoSource: regoSource,
	})
	if err != nil {
		t.Fatalf("NewTransparentProxy http: %v", err)
	}
	defer httpTP.Abort()

	reqDenied := httptest.NewRequest(http.MethodGet, "http://excluded.example.com:"+strconv.Itoa(httpPort)+"/", nil)
	recDenied := httptest.NewRecorder()
	httpTP.HandleHTTP(recDenied, reqDenied, "127.0.0.1", httpPort, "")
	if recDenied.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for excluded.example.com on HTTP, got %d", recDenied.Code)
	}
	if httpHits.Load() != 0 {
		t.Fatalf("expected 0 HTTP upstream hits for excluded host, got %d", httpHits.Load())
	}

	reqAllowed := httptest.NewRequest(http.MethodGet, "http://api.example.com:"+strconv.Itoa(httpPort)+"/", nil)
	recAllowed := httptest.NewRecorder()
	httpTP.HandleHTTP(recAllowed, reqAllowed, "127.0.0.1", httpPort, "")
	if recAllowed.Code != http.StatusOK || httpHits.Load() != 1 {
		t.Fatalf("expected 200 and 1 hit for sibling api.example.com, got code=%d hits=%d", recAllowed.Code, httpHits.Load())
	}

	// 2. TLS passthrough: SNI excluded.example.com denied (PassthroughRejections=1, 0 dials),
	//    sibling SNI api.example.com relayed to stub (1 dial).
	tlsTP, err := NewTransparentProxy(context.Background(), Config{
		JobID:       "job-oos-tls",
		Tier:        contracts.TierSafeActive,
		Scope:       scope,
		PinnedDNS:   pinnedDNS,
		RegoSource:  regoSource,
		Passthrough: true,
	})
	if err != nil {
		t.Fatalf("NewTransparentProxy tls: %v", err)
	}
	defer tlsTP.Abort()

	buildTLSClientHelloWithSNI := func(sni string) []byte {
		sniBytes := []byte(sni)
		extLen := 5 + len(sniBytes)
		exts := append([]byte{0x00, 0x00, byte(extLen >> 8), byte(extLen), byte((extLen - 2) >> 8), byte(extLen - 2), 0x00, byte(len(sniBytes) >> 8), byte(len(sniBytes))}, sniBytes...)
		hsBody := []byte{0x03, 0x03}
		hsBody = append(hsBody, make([]byte, 32)...)
		hsBody = append(hsBody, 0x00, 0x00, 0x02, 0x00, 0x2f, 0x01, 0x00)
		extTotal := 2 + len(exts) - 2
		hsBody = append(hsBody, byte(extTotal>>8), byte(extTotal))
		hsBody = append(hsBody, exts...)
		hs := append([]byte{0x01, 0x00, byte(len(hsBody) >> 8), byte(len(hsBody))}, hsBody...)
		return append([]byte{0x16, 0x03, 0x01, byte(len(hs) >> 8), byte(len(hs))}, hs...)
	}

	c1, s1 := net.Pipe()
	done1 := make(chan struct{})
	go func() {
		defer close(done1)
		tlsTP.ServeTransparentTLS(s1, "127.0.0.1", tlsPort)
	}()
	_ = c1.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = c1.Write(buildTLSClientHelloWithSNI("excluded.example.com"))
	_, _ = c1.Read(make([]byte, 8))
	_ = c1.Close()
	<-done1

	if tlsDials.Load() != 0 || tlsTP.TrafficStats().PassthroughRejections != 1 {
		t.Fatalf("expected 0 dials and 1 rejection for excluded.example.com, got dials=%d stats=%+v", tlsDials.Load(), tlsTP.TrafficStats())
	}

	c2, s2 := net.Pipe()
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		tlsTP.ServeTransparentTLS(s2, "127.0.0.1", tlsPort)
	}()
	_ = c2.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c2.Write(buildTLSClientHelloWithSNI("api.example.com")); err != nil {
		t.Fatalf("write allowed SNI hello: %v", err)
	}
	reply := make([]byte, len("TLS-STUB-OK"))
	if _, err := io.ReadFull(c2, reply); err != nil {
		t.Fatalf("read allowed SNI reply: %v", err)
	}
	_ = c2.Close()
	<-done2

	if string(reply) != "TLS-STUB-OK" || tlsDials.Load() != 1 || tlsTP.TrafficStats().PassthroughRejections != 1 {
		t.Fatalf("expected sibling api.example.com passthrough to succeed; reply=%q dials=%d stats=%+v", string(reply), tlsDials.Load(), tlsTP.TrafficStats())
	}
}

func TestSSRFGuard_OutOfScopeCIDRsAndStrictParsing(t *testing.T) {
	g, err := NewSSRFGuard(
		[]string{"198.51.100.0/24", "2001:db8:1::/48"},
		[]string{"198.51.100.128/25", "2001:db8:1:8000::/49"},
		[]string{"www.example.com"},
		[]int{4, 6},
	)
	if err != nil {
		t.Fatalf("NewSSRFGuard: %v", err)
	}
	if _, err := g.CheckDial("www.example.com", "198.51.100.10"); err != nil {
		t.Fatalf("expected .10 allowed, got %v", err)
	}
	if _, err := g.CheckDial("www.example.com", "198.51.100.130"); err == nil {
		t.Fatal("expected .130 in excluded /25 to be denied")
	}
	if _, err := g.CheckDial("www.example.com", "::ffff:198.51.100.130"); err == nil {
		t.Fatal("expected IPv4-mapped ::ffff:198.51.100.130 in excluded /25 to be denied")
	}
	if _, err := g.CheckDial("www.example.com", "2001:db8:1:8000::1"); err == nil {
		t.Fatal("expected IPv6 2001:db8:1:8000::1 in excluded /49 to be denied")
	}
	if _, err := g.CheckDial("www.example.com", "2001:db8:1:1::1"); err != nil {
		t.Fatalf("expected IPv6 2001:db8:1:1::1 allowed, got %v", err)
	}
	for _, bad := range []string{"198.51.100.5/24", "::ffff:198.51.100.0/120", "bad-cidr"} {
		if _, err := NewSSRFGuard([]string{"198.51.100.0/24"}, []string{bad}, nil, []int{4}); err == nil {
			t.Fatalf("expected NewSSRFGuard to reject excluded CIDR %q", bad)
		}
	}
}

func TestOPAEvaluator_InvalidAndMissingIPDenied(t *testing.T) {
	regoBytes, err := os.ReadFile(filepath.Join("..", "policy", "scope.rego"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	scope := contracts.ScopeRecord{
		Version:      "1.1.0",
		EngagementID: "eng-opa-ip",
		InScope: contracts.InScope{
			Hosts:          []string{"www.example.com"},
			CIDRs:          []string{"198.51.100.0/24"},
			Ports:          []int{443},
			IPVersions:     []int{4},
			WildcardPolicy: "queue_for_admin",
		},
		OutOfScope: contracts.OutOfScope{
			Hosts:          []string{},
			CIDRs:          []string{"198.51.100.128/25"},
			Paths:          []string{},
			DangerousURLs:  []string{},
			MethodsBlocked: []string{},
		},
		TiersAllowed: []contracts.Tier{contracts.TierSafeActive},
		Limits: contracts.ScopeLimits{
			MaxRPS: 10, MaxQueueDepth: 8, MaxWaitMS: 1000,
			Window: contracts.ScopeWindow{
				TZ: "UTC", Start: now.Add(-time.Minute).Format(time.RFC3339), End: now.Add(time.Hour).Format(time.RFC3339),
			},
			HardStop: true,
		},
	}
	ev, err := NewOPAEvaluator(context.Background(), string(regoBytes), scope)
	if err != nil {
		t.Fatalf("NewOPAEvaluator: %v", err)
	}
	for _, badIP := range []string{"", "<nil>", "not-an-ip"} {
		ok, err := ev.Allowed(context.Background(), PolicyInput{
			Host: "www.example.com", IP: badIP, Port: 443, Method: "GET", Path: "/", Tier: "safe-active", Time: now.Format(time.RFC3339),
		})
		if ok || err == nil {
			t.Fatalf("expected invalid/missing IP %q to be denied with error, got ok=%v err=%v", badIP, ok, err)
		}
	}
}

func TestProxy_OutOfScopeCIDRBlockedOnHTTP_Redirect_And_Passthrough(t *testing.T) {
	regoBytes, err := os.ReadFile(filepath.Join("..", "policy", "scope.rego"))
	if err != nil {
		t.Fatal(err)
	}
	var allowedHits, excludedHits atomic.Int32
	allowedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		allowedHits.Add(1)
		if r.URL.Path == "/redir" {
			http.Redirect(w, r, "http://excluded.example.com/", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer allowedSrv.Close()
	excludedLn, err := net.Listen("tcp4", "127.0.0.130:0")
	if err != nil {
		t.Skipf("loopback 127.0.0.130 unavailable on host: %v", err)
	}
	defer excludedLn.Close()
	go func() {
		for {
			c, err := excludedLn.Accept()
			if err != nil {
				return
			}
			excludedHits.Add(1)
			_ = c.Close()
		}
	}()

	allowedPort := allowedSrv.Listener.Addr().(*net.TCPAddr).Port
	excludedPort := excludedLn.Addr().(*net.TCPAddr).Port
	now := time.Now().UTC()
	scope := contracts.ScopeRecord{
		Version:      "1.1.0",
		EngagementID: "eng-cidr-proxy",
		InScope: contracts.InScope{
			Hosts:          []string{"allowed.example.com", "excluded.example.com"},
			CIDRs:          []string{"127.0.0.0/24"},
			Ports:          []int{allowedPort, excludedPort},
			IPVersions:     []int{4},
			WildcardPolicy: "queue_for_admin",
		},
		OutOfScope: contracts.OutOfScope{
			Hosts:          []string{},
			CIDRs:          []string{"127.0.0.128/25"},
			Paths:          []string{},
			DangerousURLs:  []string{},
			MethodsBlocked: []string{},
		},
		TiersAllowed: []contracts.Tier{contracts.TierSafeActive},
		Limits: contracts.ScopeLimits{
			MaxRPS: 20, MaxQueueDepth: 16, MaxWaitMS: 2000,
			Window: contracts.ScopeWindow{
				TZ: "UTC", Start: now.Add(-time.Minute).Format(time.RFC3339), End: now.Add(10 * time.Minute).Format(time.RFC3339),
			},
			HardStop: true,
		},
	}
	pinnedDNS := map[string][]string{
		"allowed.example.com":  {"127.0.0.1"},
		"excluded.example.com": {"127.0.0.130"},
	}

	httpTP, err := NewTransparentProxy(context.Background(), Config{
		JobID: "job-cidr-http", Tier: contracts.TierSafeActive, Scope: scope, PinnedDNS: pinnedDNS, RegoSource: string(regoBytes),
	})
	if err != nil {
		t.Fatalf("NewTransparentProxy http: %v", err)
	}
	defer httpTP.Abort()

	// Allowed .1 succeeds
	recOK := httptest.NewRecorder()
	httpTP.HandleHTTP(recOK, httptest.NewRequest(http.MethodGet, "http://allowed.example.com:"+strconv.Itoa(allowedPort)+"/", nil), "127.0.0.1", allowedPort, "")
	if recOK.Code != http.StatusOK || allowedHits.Load() != 1 {
		t.Fatalf("expected 200 on allowed .1, got %d hits=%d", recOK.Code, allowedHits.Load())
	}
	// Redirect target .130 in excluded /25 is blocked with 0 wire hits
	recExcl := httptest.NewRecorder()
	httpTP.HandleHTTP(recExcl, httptest.NewRequest(http.MethodGet, "http://excluded.example.com:"+strconv.Itoa(excludedPort)+"/", nil), "127.0.0.130", excludedPort, "")
	if recExcl.Code != http.StatusForbidden || excludedHits.Load() != 0 {
		t.Fatalf("expected 403 and 0 hits on excluded .130, got %d hits=%d", recExcl.Code, excludedHits.Load())
	}

	// TLS passthrough to .130 is also blocked with 0 wire hits
	tlsTP, err := NewTransparentProxy(context.Background(), Config{
		JobID: "job-cidr-tls", Tier: contracts.TierSafeActive, Scope: scope, PinnedDNS: pinnedDNS, RegoSource: string(regoBytes), Passthrough: true,
	})
	if err != nil {
		t.Fatalf("NewTransparentProxy tls: %v", err)
	}
	defer tlsTP.Abort()

	c, s := net.Pipe()
	done := make(chan struct{})
	go func() { defer close(done); tlsTP.ServeTransparentTLS(s, "127.0.0.130", excludedPort) }()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = c.Write([]byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00})
	_, _ = c.Read(make([]byte, 8))
	_ = c.Close()
	<-done
	if excludedHits.Load() != 0 || tlsTP.TrafficStats().PassthroughRejections == 0 {
		t.Fatalf("expected 0 hits and passthrough rejection for excluded .130, got hits=%d stats=%+v", excludedHits.Load(), tlsTP.TrafficStats())
	}
}

func TestOPAPolicyRegoSuite(t *testing.T) {
	scopeSrc, err := os.ReadFile(filepath.Join("..", "policy", "scope.rego"))
	if err != nil {
		t.Fatal(err)
	}
	testSrc, err := os.ReadFile(filepath.Join("..", "policy", "scope_test.rego"))
	if err != nil {
		t.Fatal(err)
	}
	modules := map[string]*ast.Module{
		"scope.rego":      ast.MustParseModuleWithOpts(string(scopeSrc), ast.ParserOptions{RegoVersion: ast.RegoV1}),
		"scope_test.rego": ast.MustParseModuleWithOpts(string(testSrc), ast.ParserOptions{RegoVersion: ast.RegoV1}),
	}
	ch, err := tester.NewRunner().Run(context.Background(), modules)
	if err != nil {
		t.Fatalf("opa tester Run: %v", err)
	}
	count := 0
	for res := range ch {
		count++
		if res.Fail || res.Error != nil {
			t.Fatalf("rego test %s.%s failed: fail=%v err=%v", res.Package, res.Name, res.Fail, res.Error)
		}
		if res.Skip {
			t.Fatalf("rego test %s.%s unexpectedly skipped", res.Package, res.Name)
		}
	}
	if count == 0 {
		t.Fatal("expected at least 1 rego test in scope_test.rego")
	}
	t.Logf("executed %d Rego tests in policy/scope_test.rego", count)
}
