package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	contracts "github.com/quantumweave/orionweave/contracts/go"
	"github.com/quantumweave/orionweave/engine"
	"github.com/quantumweave/orionweave/proxy"
)

type spyReaper struct {
	called int
	swept  []string
	err    error
}

func (s *spyReaper) ReapWithRetry(_ context.Context) ([]string, error) {
	s.called++
	return s.swept, s.err
}

func TestStartupCallsReapWithRetry(t *testing.T) {
	spy := &spyReaper{swept: []string{"ow-orphan-1"}}
	if err := runStartup(context.Background(), spy); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if spy.called != 1 {
		t.Fatalf("ReapWithRetry called %d times, want 1", spy.called)
	}
}

func TestStartupReturnsReapWithRetryError(t *testing.T) {
	sentinel := errors.New("reap failed after 3 attempts")
	spy := &spyReaper{err: sentinel}
	err := runStartup(context.Background(), spy)
	if err == nil {
		t.Fatal("expected error from runStartup")
	}
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected error wrapping %v, got %v", sentinel, err)
	}
	if spy.called != 1 {
		t.Fatalf("ReapWithRetry called %d times, want 1", spy.called)
	}
}

type cliMockSandbox struct{}

func (m *cliMockSandbox) Reap(context.Context, bool) ([]string, error)                { return nil, nil }
func (m *cliMockSandbox) CreateNetns(context.Context, string) (string, error)         { return "pause-1", nil }
func (m *cliMockSandbox) SetupNftables(context.Context, string, contracts.ScopeRecord, map[string][]string) error {
	return nil
}
func (m *cliMockSandbox) AddToolRules(context.Context, string, contracts.ToolManifest, int, int) error {
	return nil
}
func (m *cliMockSandbox) RemoveToolRules(context.Context, string, string) error { return nil }
func (m *cliMockSandbox) Abort(context.Context, string) error                   { return nil }
func (m *cliMockSandbox) Teardown(context.Context, string) error                { return nil }
func (m *cliMockSandbox) VerifyClean(context.Context, string) error             { return nil }
func (m *cliMockSandbox) AcquireLock(context.Context, string) error             { return nil }
func (m *cliMockSandbox) ReleaseLock(string) error                              { return nil }

type cliMockRunner struct {
	mu      sync.Mutex
	onStart func(spec engine.ContainerSpec) error
	specs   []engine.ContainerSpec
}

func (r *cliMockRunner) Create(_ context.Context, spec engine.ContainerSpec) (string, error) {
	r.mu.Lock()
	r.specs = append(r.specs, spec)
	r.mu.Unlock()
	return "ctr-" + spec.Labels["orionweave.job"], nil
}

func (r *cliMockRunner) Start(_ context.Context, id string) error {
	r.mu.Lock()
	spec := r.specs[len(r.specs)-1]
	r.mu.Unlock()
	if r.onStart != nil {
		return r.onStart(spec)
	}
	return nil
}

func (r *cliMockRunner) Wait(context.Context, string) (engine.ContainerResult, error) {
	return engine.ContainerResult{ExitCode: 0}, nil
}

func (r *cliMockRunner) CaptureStdout(context.Context, string, int64) ([]byte, bool, error) {
	return nil, false, nil
}

func (r *cliMockRunner) Remove(context.Context, string) error { return nil }

func TestCLIScanRunnerSequentialGapAndProxyLifecycle(t *testing.T) {
	var hitMu sync.Mutex
	var hitTimes []time.Time
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitMu.Lock()
		hitTimes = append(hitTimes, time.Now())
		hitMu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()
	upAddr := strings.TrimPrefix(upstream.URL, "http://")
	_, upPortStr, _ := net.SplitHostPort(upAddr)
	var upPort int
	_, _ = fmt.Sscanf(upPortStr, "%d", &upPort)

	now := time.Now().UTC()
	scope := contracts.ScopeRecord{
		Version:      "1.0.0",
		EngagementID: "eng-cli-test",
		InScope: contracts.InScope{
			Hosts:          []string{"127.0.0.1"},
			CIDRs:          []string{"127.0.0.0/8"},
			Ports:          []int{upPort},
			IPVersions:     []int{4},
			WildcardPolicy: "queue_for_admin",
		},
		OutOfScope:   contracts.OutOfScope{Hosts: []string{}, Paths: []string{}, DangerousURLs: []string{}, MethodsBlocked: []string{}},
		TiersAllowed: []contracts.Tier{contracts.TierSafeActive},
		Limits: contracts.ScopeLimits{
			MaxRPS:        5, // 1/MaxRPS = 200ms
			MaxQueueDepth: 16,
			MaxWaitMS:     5000,
			HardStop:      true,
			Window: contracts.ScopeWindow{
				TZ:    "UTC",
				Start: now.Add(-time.Minute).Format(time.RFC3339),
				End:   now.Add(10 * time.Minute).Format(time.RFC3339),
			},
		},
	}

	// Write minimal local manifests (httpx needs proxy; dnsx does not).
	toolsDir := t.TempDir()
	writeTestManifest(t, toolsDir, "httpx", "urls", true)
	writeTestManifest(t, toolsDir, "dnsx", "domains", false)

	tmpDir := t.TempDir()
	scopePath := filepath.Join(tmpDir, "scope.json")
	jobsPath := filepath.Join(tmpDir, "jobs.json")
	writeJSONFile(t, scopePath, scope)
	jobs := []contracts.ScanJob{
		{Version: "1.0.0", JobID: "cli-job-1", EngagementID: "eng-cli-test", Tool: "httpx", Tier: contracts.TierSafeActive, ScopeSHA256: strings.Repeat("0", 64), PinnedDNS: map[string][]string{"127.0.0.1": {"127.0.0.1"}}, Targets: []string{upstream.URL}},
		{Version: "1.0.0", JobID: "cli-job-2", EngagementID: "eng-cli-test", Tool: "dnsx", Tier: contracts.TierSafeActive, ScopeSHA256: strings.Repeat("0", 64), PinnedDNS: map[string][]string{}, Targets: []string{"example.com"}},
		{Version: "1.0.0", JobID: "cli-job-3", EngagementID: "eng-cli-test", Tool: "httpx", Tier: contracts.TierSafeActive, ScopeSHA256: strings.Repeat("0", 64), PinnedDNS: map[string][]string{"127.0.0.1": {"127.0.0.1"}}, Targets: []string{upstream.URL}},
	}
	writeJSONFile(t, jobsPath, jobs)

	var proxyJobs []string
	var curLn net.Listener
	runner := &cliMockRunner{
		onStart: func(spec engine.ContainerSpec) error {
			if spec.Labels["orionweave.tool"] == "dnsx" {
				if len(spec.ProxyCACertPEM) != 0 {
					t.Fatalf("non-proxy tool dnsx received leftover ProxyCACertPEM")
				}
				return nil
			}
			// Send an HTTP request through the job's proxy listener to the upstream server.
			c, err := net.DialTimeout("tcp", curLn.Addr().String(), 2*time.Second)
			if err != nil {
				return err
			}
			defer c.Close()
			req, _ := http.NewRequest(http.MethodGet, upstream.URL+"/", nil)
			req.Host = upAddr
			if err := req.Write(c); err != nil {
				return err
			}
			_, err = io.ReadAll(io.LimitReader(c, 64))
			return nil
		},
	}

	deps := cliDeps{
		sandbox: &cliMockSandbox{},
		runner:  runner,
		listenFn: func(network, _ string) (net.Listener, error) {
			return net.Listen(network, "127.0.0.1:0")
		},
		serveFn: func(_ context.Context, rawLn net.Listener, _ netip.Addr, tp *proxy.TransparentProxy, passthrough bool) (func() error, error) {
			go func() {
				for {
					c, err := rawLn.Accept()
					if err != nil {
						return
					}
					go serveProxyConn(c, tp, "127.0.0.1", upPort, passthrough)
				}
			}()
			return rawLn.Close, nil
		},
		gatewayIP: "127.0.0.1",
		onProxy: func(jobID string, _ *proxy.TransparentProxy, ln net.Listener) {
			proxyJobs = append(proxyJobs, jobID)
			curLn = ln
		},
	}

	args := []string{
		"--scope", scopePath,
		"--jobs", jobsPath,
		"--policy", filepath.Clean("../../policy/scope.rego"),
		"--tools-dir", toolsDir,
	}
	if err := runCLI(context.Background(), args, deps); err != nil {
		t.Fatalf("runCLI: %v", err)
	}

	if len(proxyJobs) != 2 || proxyJobs[0] != "cli-job-1" || proxyJobs[1] != "cli-job-3" {
		t.Fatalf("expected proxies only for httpx jobs [cli-job-1, cli-job-3], got %v", proxyJobs)
	}
	hitMu.Lock()
	defer hitMu.Unlock()
	if len(hitTimes) != 2 {
		t.Fatalf("expected 2 upstream hits, got %d", len(hitTimes))
	}
	gap := hitTimes[1].Sub(hitTimes[0])
	if gap < 150*time.Millisecond {
		t.Fatalf("expected sequential gap >= 150ms across shared limiter at MaxRPS=5 (200ms), got %v", gap)
	}
}

func TestCLIScanRunnerValidationAndFailureHandling(t *testing.T) {
	tmpDir := t.TempDir()
	scopePath := filepath.Join(tmpDir, "bad_scope.json")
	jobsPath := filepath.Join(tmpDir, "jobs.json")

	now := time.Now().UTC()
	badScope := contracts.ScopeRecord{
		Version:      "1.0.0",
		EngagementID: "eng-bad",
		InScope:      contracts.InScope{Hosts: []string{"127.0.0.1"}, Ports: []int{80}, IPVersions: []int{4}, WildcardPolicy: "queue_for_admin"},
		OutOfScope:   contracts.OutOfScope{Hosts: []string{}, Paths: []string{}, DangerousURLs: []string{}, MethodsBlocked: []string{}},
		TiersAllowed: []contracts.Tier{contracts.TierSafeActive},
		Limits: contracts.ScopeLimits{
			MaxRPS: 0, MaxQueueDepth: 8, MaxWaitMS: 1000,
			Window: contracts.ScopeWindow{TZ: "UTC", Start: now.Add(-time.Minute).Format(time.RFC3339), End: now.Add(time.Minute).Format(time.RFC3339)},
		},
	}
	writeJSONFile(t, scopePath, badScope)
	writeJSONFile(t, jobsPath, []contracts.ScanJob{{Version: "1.0.0", JobID: "j1", EngagementID: "eng-bad", Tool: "dnsx", Tier: contracts.TierSafeActive, PinnedDNS: map[string][]string{}, Targets: []string{"127.0.0.1"}}})

	toolsDir := t.TempDir()
	writeTestManifest(t, toolsDir, "dnsx", "domains", false)

	deps := cliDeps{sandbox: &cliMockSandbox{}, runner: &cliMockRunner{}}
	if err := runCLI(context.Background(), []string{"--scope", scopePath, "--jobs", jobsPath, "--policy", filepath.Clean("../../policy/scope.rego"), "--tools-dir", toolsDir}, deps); err == nil || !strings.Contains(err.Error(), "max_rps") {
		t.Fatalf("expected non-positive MaxRPS error, got %v", err)
	}

	// Unknown field rejected by DisallowUnknownFields.
	_ = os.WriteFile(scopePath, []byte(`{"version":"1.0.0","unknown_field":1}`), 0o600)
	if err := runCLI(context.Background(), []string{"--scope", scopePath, "--jobs", jobsPath, "--policy", filepath.Clean("../../policy/scope.rego"), "--tools-dir", toolsDir}, deps); err == nil {
		t.Fatal("expected unknown field in scope JSON to fail")
	}
}

type localAddrConn struct {
	net.Conn
	localAddr net.Addr
}

func (c *localAddrConn) LocalAddr() net.Addr { return c.localAddr }

type fakeConnListener struct {
	conns  chan net.Conn
	closed chan struct{}
}

func (l *fakeConnListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *fakeConnListener) Close() error {
	select {
	case <-l.closed:
	default:
		close(l.closed)
	}
	return nil
}

func (l *fakeConnListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8080} }

func TestProxyListenerRejectsNonGatewayAndKeepsAccepting(t *testing.T) {
	var hitCount int
	var mu sync.Mutex
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hitCount++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	upURL := strings.TrimPrefix(upstream.URL, "http://")
	hostPort := strings.Split(upURL, ":")
	var upPort int
	_, _ = fmt.Sscanf(hostPort[1], "%d", &upPort)

	scope := contracts.ScopeRecord{
		Version:      "1.0.0",
		EngagementID: "eng-gw-test",
		InScope:      contracts.InScope{Hosts: []string{"127.0.0.1"}, Ports: []int{upPort}, IPVersions: []int{4}, WildcardPolicy: "queue_for_admin"},
		OutOfScope:   contracts.OutOfScope{Hosts: []string{}, Paths: []string{}, DangerousURLs: []string{}, MethodsBlocked: []string{}},
		TiersAllowed: []contracts.Tier{contracts.TierSafeActive},
		Limits: contracts.ScopeLimits{
			MaxRPS: 10, MaxQueueDepth: 8, MaxWaitMS: 1000,
			Window: contracts.ScopeWindow{TZ: "UTC", Start: time.Now().UTC().Add(-time.Minute).Format(time.RFC3339), End: time.Now().UTC().Add(time.Minute).Format(time.RFC3339)},
		},
	}

	regoBytes, err := os.ReadFile(filepath.Clean("../../policy/scope.rego"))
	if err != nil {
		t.Fatalf("read policy: %v", err)
	}
	tp, err := proxy.NewTransparentProxy(context.Background(), proxy.Config{
		JobID:      "gw-test",
		Tier:       contracts.TierSafeActive,
		Scope:      scope,
		PinnedDNS:  map[string][]string{"127.0.0.1": {"127.0.0.1"}},
		RegoSource: string(regoBytes),
	})
	if err != nil {
		t.Fatalf("NewTransparentProxy: %v", err)
	}
	defer tp.Abort()

	gatewayIP := netip.MustParseAddr("127.0.0.1")
	ln := &fakeConnListener{
		conns:  make(chan net.Conn, 2),
		closed: make(chan struct{}),
	}
	defer ln.Close()

	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go handleAcceptedConn(c, gatewayIP, tp, "127.0.0.1", upPort, false)
		}
	}()

	// 1. Rejected non-gateway connection: LocalAddr is 10.0.0.1, not 127.0.0.1.
	badClient, badServer := net.Pipe()
	ln.conns <- &localAddrConn{Conn: badServer, localAddr: &net.TCPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 8080}}
	_ = badClient.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 16)
	_, rerr := badClient.Read(buf)
	_ = badClient.Close()
	if rerr == nil || errors.Is(rerr, os.ErrDeadlineExceeded) {
		t.Fatalf("expected rejected non-gateway connection to be closed immediately (EOF), got err=%v", rerr)
	}

	// 2. Subsequent gateway connection must still be accepted and served.
	goodClient, goodServer := net.Pipe()
	ln.conns <- &localAddrConn{Conn: goodServer, localAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8080}}
	req, _ := http.NewRequest(http.MethodGet, upstream.URL+"/", nil)
	req.Host = upURL
	req.Close = true
	go func() {
		_ = req.Write(goodClient)
	}()
	_ = goodClient.SetReadDeadline(time.Now().Add(2 * time.Second))
	respBytes, gerr := io.ReadAll(goodClient)
	_ = goodClient.Close()
	if gerr != nil {
		t.Fatalf("expected clean read on second connection after rejection, err=%v body=%q", gerr, string(respBytes))
	}
	if !strings.Contains(string(respBytes), "200 OK") {
		t.Fatalf("expected 200 OK on second connection, got %q", string(respBytes))
	}
	mu.Lock()
	defer mu.Unlock()
	if hitCount != 1 {
		t.Fatalf("expected upstream hitCount == 1 (only second conn served), got %d", hitCount)
	}
}

func writeTestManifest(t *testing.T, dir, name, inputType string, speaksHTTP bool) {
	t.Helper()
	sub := filepath.Join(dir, name)
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	content := fmt.Sprintf(`name: %s
version: "1.0.0"
image: "orionweave/%s"
image_digest: "sha256:1111111111111111111111111111111111111111111111111111111111111111"
command_template:
  - "-silent"
allowed_flags:
  - "-silent"
input_type: %s
timeout_sec: 60
cpu_limit: "0.5"
mem_limit: "256m"
output_format: jsonl
tier: safe-active
engine_family: test-%s
speaks_http: %t
needs_tls_passthrough: false
`, name, name, inputType, name, speaksHTTP)
	if err := os.WriteFile(filepath.Join(sub, "manifest.yaml"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func writeJSONFile(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

var _ = netip.Addr{}
var _ = rsa.GenerateKey
var _ = tls.Certificate{}
var _ = x509.Certificate{}
var _ = pkix.Name{}
var _ = big.NewInt
var _ = pem.EncodeToMemory
var _ = rand.Reader
