package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quantumweave/orionweave/contracts/go"
)

// AuditEvent records an allowed or blocked proxy decision with redacted headers/URL.
type AuditEvent struct {
	Timestamp       time.Time   `json:"timestamp"`
	JobID           string      `json:"job_id"`
	Allowed         bool        `json:"allowed"`
	Reason          string      `json:"reason"`
	Method          string      `json:"method"`
	Host            string      `json:"host"`
	IP              string      `json:"ip"`
	Port            int         `json:"port"`
	URL             string      `json:"url"`
	BytesFromClient int64       `json:"bytes_from_client,omitempty"`
	BytesToClient   int64       `json:"bytes_to_client,omitempty"`
	Headers         http.Header `json:"headers,omitempty"`
}

// Config configures a per-job TransparentProxy instance.
type Config struct {
	JobID                 string
	Tier                  contracts.Tier
	Scope                 contracts.ScopeRecord
	PinnedDNS             map[string][]string
	RegoSource            string
	NowFn                 func() time.Time
	AuditSink             func(AuditEvent)
	Passthrough           bool
	DialFn                func(ctx context.Context, network, addr string) (net.Conn, error)
	PassthroughMaxBytes   int64
	PassthroughMaxTunnels int
	PassthroughMaxQueue   int
	SharedTargetLimiter   *TargetRateLimiter
}

// TransparentProxy enforces OrionWeave's Layer 2 HTTP(S) and SNI controls.
type TransparentProxy struct {
	cfg               Config
	ca                *EphemeralCA
	ssrf              *SSRFGuard
	opa               *OPAEvaluator
	limiter           *DelayRateLimiter
	targetRateLimiter *TargetRateLimiter
	pinnedDNS         map[string][]netip.Addr
	httpClient        *http.Client
	windowEnd         time.Time

	mu               sync.Mutex
	active           map[net.Conn]struct{}
	listeners        []net.Listener
	tunnelSlots      chan struct{}
	passthroughQueue chan struct{}
	abortCtx         context.Context
	abortCancel      context.CancelFunc
	aborted          atomic.Bool

	interceptedConnections atomic.Uint64
	passthroughConnections atomic.Uint64
	passthroughRejections  atomic.Uint64
	connectAttempts        atomic.Uint64
	tlsHandshakeFailures   atomic.Uint64
	routeHandlerMu         sync.RWMutex
	routeViolationHandler  func(string)
}

const (
	defaultPassthroughMaxBytes   int64 = 64 << 20
	defaultPassthroughMaxTunnels       = 64
	defaultPassthroughMaxQueue         = 128
)

// NewTransparentProxy initializes CA, SSRF guard, embedded OPA, and bounded rate limiter.
func NewTransparentProxy(ctx context.Context, cfg Config) (*TransparentProxy, error) {
	if cfg.PassthroughMaxBytes < 2 {
		cfg.PassthroughMaxBytes = defaultPassthroughMaxBytes
	}
	if cfg.PassthroughMaxTunnels <= 0 {
		cfg.PassthroughMaxTunnels = defaultPassthroughMaxTunnels
	}
	if cfg.PassthroughMaxQueue <= 0 {
		if cfg.Scope.Limits.MaxQueueDepth > 0 {
			cfg.PassthroughMaxQueue = cfg.Scope.Limits.MaxQueueDepth
		} else {
			cfg.PassthroughMaxQueue = defaultPassthroughMaxQueue
		}
	}
	if cfg.NowFn == nil {
		cfg.NowFn = func() time.Time { return time.Now().UTC() }
	}
	ca, err := NewEphemeralCA(cfg.Scope.InScope.Hosts, cfg.Scope.InScope.Wildcards, cfg.Scope.InScope.CIDRs, 24*time.Hour)
	if err != nil {
		return nil, err
	}
	ssrf, err := NewSSRFGuard(cfg.Scope.InScope.CIDRs, cfg.Scope.OutOfScope.CIDRs, cfg.Scope.InScope.Hosts, cfg.Scope.InScope.IPVersions)
	if err != nil {
		return nil, err
	}
	opaEval, err := NewOPAEvaluator(ctx, cfg.RegoSource, cfg.Scope)
	if err != nil {
		return nil, err
	}
	limiter := NewDelayRateLimiter(
		cfg.Scope.Limits.MaxRPS,
		cfg.Scope.Limits.MaxQueueDepth,
		time.Duration(cfg.Scope.Limits.MaxWaitMS)*time.Millisecond,
	)
	targetRateLimiter := cfg.SharedTargetLimiter
	if targetRateLimiter == nil {
		targetRateLimiter = NewTargetRateLimiter(
			cfg.Scope.Limits.MaxRPS,
			cfg.Scope.Limits.MaxQueueDepth,
			time.Duration(cfg.Scope.Limits.MaxWaitMS)*time.Millisecond,
		)
	}

	pinned := make(map[string][]netip.Addr, len(cfg.PinnedDNS))
	for h, ips := range cfg.PinnedDNS {
		lh := strings.ToLower(strings.TrimSpace(h))
		for _, raw := range ips {
			if addr, err := NormalizeIP(raw); err == nil {
				pinned[lh] = append(pinned[lh], addr)
			}
		}
	}

	windowEnd, err := time.Parse(time.RFC3339, cfg.Scope.Limits.Window.End)
	if err != nil {
		return nil, fmt.Errorf("parse window end: %w", err)
	}

	abortCtx, abortCancel := context.WithCancel(context.Background())
	p := &TransparentProxy{
		cfg:               cfg,
		ca:                ca,
		ssrf:              ssrf,
		opa:               opaEval,
		limiter:           limiter,
		targetRateLimiter: targetRateLimiter,
		pinnedDNS:         pinned,
		windowEnd:         windowEnd,
		active:            make(map[net.Conn]struct{}),
		tunnelSlots:       make(chan struct{}, cfg.PassthroughMaxTunnels),
		passthroughQueue:  make(chan struct{}, cfg.PassthroughMaxQueue),
		abortCtx:          abortCtx,
		abortCancel:       abortCancel,
	}

	dialFn := cfg.DialFn
	if dialFn == nil {
		dialer := &net.Dialer{Timeout: 10 * time.Second}
		dialFn = dialer.DialContext
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if p.aborted.Load() {
				return nil, ErrAborted
			}
			host, portStr, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			// Re-verify pinned IP at dial time to prevent DNS rebinding.
			checkedAddr, err := p.ssrf.CheckDial(host, host)
			if err != nil {
				return nil, err
			}
			c, err := dialFn(ctx, network, net.JoinHostPort(checkedAddr.String(), portStr))
			if err != nil {
				return nil, err
			}
			p.trackConn(c)
			return c, nil
		},
		DisableKeepAlives: false,
		ForceAttemptHTTP2: false,
	}
	p.httpClient = &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return p, nil
}

// CACertPEM returns the public CA certificate PEM for tool containers.
func (p *TransparentProxy) CACertPEM() []byte {
	return p.ca.CertPEM()
}

// TrafficStats returns an atomic snapshot of proxy route counters.
func (p *TransparentProxy) TrafficStats() contracts.ProxyTrafficStats {
	return contracts.ProxyTrafficStats{
		InterceptedConnections: p.interceptedConnections.Load(),
		PassthroughConnections: p.passthroughConnections.Load(),
		PassthroughRejections:  p.passthroughRejections.Load(),
		ConnectAttempts:        p.connectAttempts.Load(),
		TLSHandshakeFailures:   p.tlsHandshakeFailures.Load(),
	}
}

// TargetRateLimiter returns the per-target rate limiter for sharing across sequential jobs.
func (p *TransparentProxy) TargetRateLimiter() *TargetRateLimiter {
	return p.targetRateLimiter
}

// SetRouteViolationHandler registers a per-job callback for CONNECT,
// passthrough, or failed interception TLS handshakes.
func (p *TransparentProxy) SetRouteViolationHandler(handler func(string)) {
	p.routeHandlerMu.Lock()
	p.routeViolationHandler = handler
	p.routeHandlerMu.Unlock()
}

// TrackInterceptedConnection records and tracks a cleartext HTTP connection
// accepted by the transparent listener. The returned function must be deferred
// by the serving loop so Abort can close active connections. TLS interception
// tracks itself in ServeTransparentTLS.
func (p *TransparentProxy) TrackInterceptedConnection(conn net.Conn) func() {
	p.interceptedConnections.Add(1)
	p.trackConn(conn)
	return func() { p.untrackConn(conn) }
}

func (p *TransparentProxy) recordRouteViolation(reason string) {
	p.routeHandlerMu.RLock()
	handler := p.routeViolationHandler
	p.routeHandlerMu.RUnlock()
	if handler != nil {
		handler(reason)
	}
}

func (p *TransparentProxy) trackConn(c net.Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.aborted.Load() {
		_ = c.Close()
		return
	}
	p.active[c] = struct{}{}
}

func (p *TransparentProxy) untrackConn(c net.Conn) {
	p.mu.Lock()
	delete(p.active, c)
	p.mu.Unlock()
}

// Abort flushes the rate-limiter queue and immediately closes all active connections and listeners.
func (p *TransparentProxy) Abort() {
	p.aborted.Store(true)
	if p.abortCancel != nil {
		p.abortCancel()
	}
	p.limiter.Abort()
	if p.cfg.SharedTargetLimiter == nil {
		p.targetRateLimiter.Abort()
	}

	p.mu.Lock()
	for _, l := range p.listeners {
		_ = l.Close()
	}
	for c := range p.active {
		_ = c.Close()
	}
	p.active = make(map[net.Conn]struct{})
	p.mu.Unlock()

	p.httpClient.CloseIdleConnections()
}

// VerifySNIMatchesPinnedIP ensures SNI resolves in pinnedDNS to origIP,
// or allows empty SNI ONLY when origIP is inside an in-scope IP/CIDR.
func (p *TransparentProxy) VerifySNIMatchesPinnedIP(sni string, origIP netip.Addr) (string, error) {
	origIP = origIP.Unmap()
	sni = strings.TrimSpace(strings.ToLower(sni))
	if sni == "" {
		if p.ssrf.IPInScopeCIDRs(origIP) {
			return origIP.String(), nil
		}
		// Also allow explicit IP literal in in_scope.hosts.
		for _, h := range p.cfg.Scope.InScope.Hosts {
			if ip, err := NormalizeIP(h); err == nil && ip == origIP {
				return origIP.String(), nil
			}
		}
		return "", fmt.Errorf("missing SNI for non-IP-literal target %s", origIP)
	}

	pinnedIPs, ok := p.pinnedDNS[sni]
	if !ok {
		return "", fmt.Errorf("sni %q not present in pinned_dns", sni)
	}
	for _, pip := range pinnedIPs {
		if pip == origIP {
			return sni, nil
		}
	}
	return "", fmt.Errorf("sni %q does not match destination ip %s", sni, origIP)
}

// HandleHTTP serves HTTP proxy requests with explicit pinned-IP target resolution.
// targetIP and targetPort represent the original destination (from SO_ORIGINAL_DST or test harness).
func (p *TransparentProxy) HandleHTTP(w http.ResponseWriter, r *http.Request, targetIP string, targetPort int, tlsSNI string) {
	if p.aborted.Load() {
		http.Error(w, "job aborted", http.StatusServiceUnavailable)
		return
	}
	if err := ValidateRequestSmuggling(r); err != nil {
		p.audit(false, err.Error(), r.Method, r.Host, targetIP, targetPort, r.URL.String(), r.Header)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if strings.EqualFold(r.Method, http.MethodConnect) {
		p.connectAttempts.Add(1)
		p.recordRouteViolation("CONNECT requested; Nuclei requires transparent interception")
		p.audit(false, "CONNECT blocked", r.Method, r.Host, targetIP, targetPort, r.URL.String(), r.Header)
		http.Error(w, "CONNECT not allowed", http.StatusMethodNotAllowed)
		return
	}

	origIP, err := NormalizeIP(targetIP)
	if err != nil {
		http.Error(w, "invalid target ip", http.StatusBadRequest)
		return
	}

	host := strings.ToLower(stripPort(r.Host))
	if tlsSNI != "" && host != "" && !strings.EqualFold(host, tlsSNI) {
		reason := fmt.Sprintf("Host header %q mismatches TLS SNI %q", host, tlsSNI)
		p.audit(false, reason, r.Method, host, origIP.String(), targetPort, r.URL.String(), r.Header)
		http.Error(w, reason, http.StatusForbidden)
		return
	}
	if host == "" {
		host = tlsSNI
	}
	if host == "" {
		resolvedHost, err := p.VerifySNIMatchesPinnedIP("", origIP)
		if err != nil {
			p.audit(false, err.Error(), r.Method, "", origIP.String(), targetPort, r.URL.String(), r.Header)
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		host = resolvedHost
	} else if net.ParseIP(host) == nil {
		if _, err := p.VerifySNIMatchesPinnedIP(host, origIP); err != nil {
			p.audit(false, err.Error(), r.Method, host, origIP.String(), targetPort, r.URL.String(), r.Header)
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
	}

	normPath, err := NormalizePath(r.URL.EscapedPath())
	if err != nil {
		p.audit(false, err.Error(), r.Method, host, origIP.String(), targetPort, r.URL.String(), r.Header)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	const maxBodyBytes = 2 << 20
	var bodyBytes []byte
	if r.Body != nil {
		bodyBytes, err = io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
		if err != nil {
			http.Error(w, "read body failed", http.StatusBadRequest)
			return
		}
		if len(bodyBytes) > maxBodyBytes {
			w.Header().Set("Connection", "close")
			p.audit(false, "request body exceeds 2 MiB limit", r.Method, host, origIP.String(), targetPort, r.URL.String(), r.Header)
			http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
			return
		}
	}

	var gqlOps []string
	var gqlUnparsable bool
	if p.isGraphQLPath(normPath) {
		gqlOps, gqlUnparsable = InspectGraphQL(r.Method, r.URL.RawQuery, bodyBytes)
	}

	isWS := strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
	in := PolicyInput{
		Host:               host,
		IP:                 origIP.String(),
		Port:               targetPort,
		Method:             strings.ToUpper(r.Method),
		Path:               normPath,
		Tier:               string(p.cfg.Tier),
		Time:               p.cfg.NowFn().Format(time.RFC3339),
		IsWebSocketUpgrade: isWS,
		IsPassthrough:      p.cfg.Passthrough,
		GraphQLOps:         gqlOps,
		GraphQLUnparsable:  gqlUnparsable,
	}
	allowed, err := p.opa.Allowed(r.Context(), in)
	if err != nil || !allowed {
		reason := "blocked by OPA scope policy"
		if err != nil {
			reason = err.Error()
		}
		p.audit(false, reason, r.Method, host, origIP.String(), targetPort, r.URL.String(), r.Header)
		http.Error(w, reason, http.StatusForbidden)
		return
	}

	if _, err := p.ssrf.CheckDial(host, origIP.String()); err != nil {
		p.audit(false, err.Error(), r.Method, host, origIP.String(), targetPort, r.URL.String(), r.Header)
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}

	// Key by the pinned destination IP, not Host or port, so aliases and
	// cross-port redirects cannot obtain a fresh target rate budget.
	if err := p.targetRateLimiter.Wait(r.Context(), origIP.String()); err != nil {
		if errors.Is(err, ErrQueueFull) || errors.Is(err, ErrTargetLimit) || errors.Is(err, ErrMaxWaitExceeded) {
			p.audit(false, err.Error(), r.Method, host, origIP.String(), targetPort, r.URL.String(), r.Header)
			w.Header().Set("X-OrionWeave-RateLimit", "max_wait_exceeded")
			http.Error(w, err.Error(), http.StatusTooManyRequests)
			return
		}
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}

	scheme := "http"
	if tlsSNI != "" || targetPort == 443 || targetPort == 8443 {
		scheme = "https"
	}
	canonicalTarget := normPath
	if r.URL.RawQuery != "" {
		canonicalTarget = normPath + "?" + r.URL.RawQuery
	}
	upstreamURL := fmt.Sprintf("%s://%s%s", scheme, net.JoinHostPort(origIP.String(), strconv.Itoa(targetPort)), canonicalTarget)
	// Backstop: cap upstream request at window end so no response outlasts the scope window,
	// even if the job controller fails to call Abort().
	reqCtx := r.Context()
	if !p.windowEnd.IsZero() {
		remaining := p.windowEnd.Sub(p.cfg.NowFn())
		if remaining > 0 {
			var cancel context.CancelFunc
			reqCtx, cancel = context.WithTimeout(reqCtx, remaining)
			defer cancel()
		}
	}
	upReq, err := http.NewRequestWithContext(reqCtx, r.Method, upstreamURL, bytes.NewReader(bodyBytes)) // #nosec G704 -- target IP verified by SSRFGuard and OPA before dial
	if err != nil {
		http.Error(w, "build upstream request failed", http.StatusBadGateway)
		return
	}
	upReq.Host = r.Host
	requestHeaders := r.Header.Clone()
	stripHopByHopHeaders(requestHeaders)
	for k, vals := range requestHeaders {
		for _, v := range vals {
			upReq.Header.Add(k, v)
		}
	}

	p.audit(true, "allowed", r.Method, host, origIP.String(), targetPort, r.URL.String(), r.Header)
	resp, err := p.httpClient.Do(upReq) // #nosec G704 -- URL built from SSRF-guarded origIP after OPA allow
	if err != nil {
		p.audit(false, fmt.Sprintf("upstream error: %v", err), r.Method, host, origIP.String(), targetPort, r.URL.String(), r.Header)
		http.Error(w, "upstream error", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	responseHeaders := resp.Header.Clone()
	stripHopByHopHeaders(responseHeaders)
	for k, vals := range responseHeaders {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func stripHopByHopHeaders(headers http.Header) {
	for _, name := range strings.Split(headers.Get("Connection"), ",") {
		if name = strings.TrimSpace(name); name != "" {
			headers.Del(name)
		}
	}
	for _, name := range []string{
		"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
		"Proxy-Authorization", "TE", "Trailer", "Transfer-Encoding", "Upgrade",
	} {
		headers.Del(name)
	}
}

// ServeTransparentTLS handles a raw redirected TLS connection, checks SNI against origIP,
// and either terminates TLS (HTTP/1.1-only ALPN) or tunnels passthrough traffic.
func (p *TransparentProxy) ServeTransparentTLS(conn net.Conn, origIPStr string, origPort int) {
	p.trackConn(conn)
	defer func() {
		p.untrackConn(conn)
		_ = conn.Close()
	}()

	origIP, err := NormalizeIP(origIPStr)
	if err != nil {
		return
	}
	if p.cfg.Passthrough {
		p.passthroughConnections.Add(1)
		p.recordRouteViolation("TLS passthrough selected; Nuclei requires transparent interception")
	} else {
		p.interceptedConnections.Add(1)
	}
	sni, replayConn, err := PeekClientHelloSNI(conn)
	if err != nil {
		p.tlsHandshakeFailures.Add(1)
		p.recordRouteViolation("TLS client hello inspection failed; proxy CA trust or TLS negotiation failed")
		return
	}
	verifiedHost, err := p.VerifySNIMatchesPinnedIP(sni, origIP)
	if err != nil {
		p.audit(false, err.Error(), "", sni, origIP.String(), origPort, "", nil)
		return
	}

	if p.cfg.Passthrough {
		// 1. Bound waiting connections before rate limiting.
		select {
		case p.passthroughQueue <- struct{}{}:
			defer func() { <-p.passthroughQueue }()
		default:
			p.passthroughRejections.Add(1)
			p.audit(false, "passthrough queue limit reached", "", verifiedHost, origIP.String(), origPort, "", nil)
			return
		}
		tunnelCtx, cancel := context.WithDeadline(p.abortCtx, p.windowEnd)
		defer cancel()
		if err := tunnelCtx.Err(); err != nil {
			p.passthroughRejections.Add(1)
			p.audit(false, "passthrough scope window ended", "", verifiedHost, origIP.String(), origPort, "", nil)
			return
		}
		// 2. Pace new connections per target IP (MaxRPS + 1 rolling 1s bound).
		if err := p.targetRateLimiter.Wait(tunnelCtx, origIP.String()); err != nil {
			p.passthroughRejections.Add(1)
			p.audit(false, fmt.Sprintf("passthrough rate limit: %v", err), "", verifiedHost, origIP.String(), origPort, "", nil)
			return
		}
		// 3. Acquire active tunnel slot after pacing (bounded by tunnelCtx/Abort).
		select {
		case p.tunnelSlots <- struct{}{}:
			defer func() { <-p.tunnelSlots }()
		case <-tunnelCtx.Done():
			p.passthroughRejections.Add(1)
			p.audit(false, "passthrough concurrent tunnel wait canceled", "", verifiedHost, origIP.String(), origPort, "", nil)
			return
		}
		in := PolicyInput{
			Host:          verifiedHost,
			IP:            origIP.String(),
			Port:          origPort,
			Tier:          string(p.cfg.Tier),
			Time:          p.cfg.NowFn().Format(time.RFC3339),
			IsPassthrough: true,
		}
		allowed, err := p.opa.Allowed(tunnelCtx, in)
		if err != nil || !allowed {
			p.passthroughRejections.Add(1)
			p.audit(false, "passthrough blocked by OPA", "", verifiedHost, origIP.String(), origPort, "", nil)
			return
		}
		if _, err := p.ssrf.CheckDial(verifiedHost, origIP.String()); err != nil {
			p.passthroughRejections.Add(1)
			p.audit(false, err.Error(), "", verifiedHost, origIP.String(), origPort, "", nil)
			return
		}
		address := net.JoinHostPort(origIP.String(), strconv.Itoa(origPort))
		var up net.Conn
		if p.cfg.DialFn != nil {
			up, err = p.cfg.DialFn(tunnelCtx, "tcp", address)
		} else {
			dialer := net.Dialer{Timeout: 10 * time.Second}
			up, err = dialer.DialContext(tunnelCtx, "tcp", address)
		}
		if err != nil {
			p.audit(false, fmt.Sprintf("passthrough dial failed: %v", err), "", verifiedHost, origIP.String(), origPort, "", nil)
			return
		}
		p.trackConn(up)
		defer func() {
			p.untrackConn(up)
			_ = up.Close()
		}()
		if err := conn.SetDeadline(p.windowEnd); err != nil {
			p.audit(false, fmt.Sprintf("set passthrough client deadline: %v", err), "", verifiedHost, origIP.String(), origPort, "", nil)
			return
		}
		if err := up.SetDeadline(p.windowEnd); err != nil {
			p.audit(false, fmt.Sprintf("set passthrough upstream deadline: %v", err), "", verifiedHost, origIP.String(), origPort, "", nil)
			return
		}
		fromClient, toClient, reason := relayPassthrough(up, replayConn, p.cfg.PassthroughMaxBytes)
		p.auditPassthrough(verifiedHost, origIP.String(), origPort, fromClient, toClient, reason)
		return
	}

	leaf, err := p.ca.LeafForHost(verifiedHost)
	if err != nil {
		return
	}
	tlsConn := tls.Server(replayConn, &tls.Config{
		Certificates: []tls.Certificate{*leaf},
		NextProtos:   []string{"http/1.1"}, // HTTP/1.1 only; h2 disabled by design
	})
	if err := tlsConn.Handshake(); err != nil {
		p.tlsHandshakeFailures.Add(1)
		p.recordRouteViolation("TLS interception handshake failed; proxy CA trust or TLS negotiation failed")
		return
	}
	defer tlsConn.Close()

	br := bufio.NewReader(tlsConn)
	for !p.aborted.Load() {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		rw := newConnResponseWriter(tlsConn)
		p.HandleHTTP(rw, req, origIP.String(), origPort, verifiedHost)
		_ = rw.Flush()
		if req.Close || strings.EqualFold(rw.Header().Get("Connection"), "close") {
			return
		}
	}
}

type tunnelCopyResult struct {
	fromClient bool
	bytes      int64
	err        error
	limitHit   bool
	dst        net.Conn
}

type tunnelByteBudget struct {
	remaining atomic.Int64
}

func newTunnelByteBudget(limit int64) *tunnelByteBudget {
	b := &tunnelByteBudget{}
	b.remaining.Store(limit)
	return b
}

func (b *tunnelByteBudget) consume(want int64) int64 {
	for {
		remaining := b.remaining.Load()
		if remaining <= 0 {
			return 0
		}
		consumed := want
		if consumed > remaining {
			consumed = remaining
		}
		if b.remaining.CompareAndSwap(remaining, remaining-consumed) {
			return consumed
		}
	}
}

type budgetReader struct {
	reader   io.Reader
	budget   *tunnelByteBudget
	limitHit atomic.Bool
}

func (r *budgetReader) Read(p []byte) (int, error) {
	remaining := r.budget.remaining.Load()
	if remaining <= 0 {
		r.limitHit.Store(true)
		return 0, io.EOF
	}
	if int64(len(p)) > remaining {
		p = p[:remaining]
	}
	n, err := r.reader.Read(p)
	allowed := r.budget.consume(int64(n))
	if allowed < int64(n) {
		r.limitHit.Store(true)
		return int(allowed), nil
	}
	return n, err
}

func relayPassthrough(upstream, client net.Conn, maxBytes int64) (fromClient, toClient int64, reason string) {
	budget := newTunnelByteBudget(maxBytes)
	results := make(chan tunnelCopyResult, 2)
	copyDirection := func(dst, src net.Conn, fromClient bool) {
		reader := &budgetReader{reader: src, budget: budget}
		n, err := io.Copy(dst, reader)
		results <- tunnelCopyResult{
			fromClient: fromClient,
			bytes:      n,
			err:        err,
			limitHit:   reader.limitHit.Load(),
			dst:        dst,
		}
	}
	go copyDirection(upstream, client, true)
	go copyDirection(client, upstream, false)

	first := <-results
	if first.fromClient {
		fromClient += first.bytes
	} else {
		toClient += first.bytes
	}
	reason = "passthrough complete"
	if first.limitHit {
		reason = "passthrough byte cap reached"
		_ = client.Close()
		_ = upstream.Close()
	} else if first.err != nil {
		reason = fmt.Sprintf("passthrough I/O ended: %v", first.err)
		_ = client.Close()
		_ = upstream.Close()
	} else if err := closeWrite(first.dst); err != nil {
		reason = fmt.Sprintf("passthrough half-close failed: %v", err)
		_ = client.Close()
		_ = upstream.Close()
	}

	second := <-results
	if second.fromClient {
		fromClient += second.bytes
	} else {
		toClient += second.bytes
	}
	if second.limitHit {
		reason = "passthrough byte cap reached"
	} else if second.err != nil && reason == "passthrough complete" {
		reason = fmt.Sprintf("passthrough I/O ended: %v", second.err)
	}
	_ = client.Close()
	_ = upstream.Close()
	return fromClient, toClient, reason
}

func closeWrite(conn net.Conn) error {
	for {
		if wrapped, ok := conn.(*prefixConn); ok {
			conn = wrapped.Conn
			continue
		}
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			return cw.CloseWrite()
		}
		return nil
	}
}

func (p *TransparentProxy) isGraphQLPath(normPath string) bool {
	lp := strings.ToLower(normPath)
	for _, ep := range p.cfg.Scope.InScope.GraphQLEndpoints {
		lep := strings.ToLower(ep)
		if strings.HasSuffix(lep, "*") {
			if strings.HasPrefix(lp, strings.TrimSuffix(lep, "*")) {
				return true
			}
		} else if lp == lep {
			return true
		}
	}
	return false
}

func (p *TransparentProxy) audit(allowed bool, reason, method, host, ip string, port int, rawURL string, hdr http.Header) {
	if p.cfg.AuditSink == nil {
		return
	}
	rURL, rHdr := RedactForLog(rawURL, hdr)
	p.cfg.AuditSink(AuditEvent{
		Timestamp: p.cfg.NowFn(),
		JobID:     p.cfg.JobID,
		Allowed:   allowed,
		Reason:    reason,
		Method:    method,
		Host:      host,
		IP:        ip,
		Port:      port,
		URL:       rURL,
		Headers:   rHdr,
	})
}

func (p *TransparentProxy) auditPassthrough(host, ip string, port int, fromClient, toClient int64, reason string) {
	if p.cfg.AuditSink == nil {
		return
	}
	p.cfg.AuditSink(AuditEvent{
		Timestamp:       p.cfg.NowFn(),
		JobID:           p.cfg.JobID,
		Allowed:         true,
		Reason:          reason,
		Host:            host,
		IP:              ip,
		Port:            port,
		BytesFromClient: fromClient,
		BytesToClient:   toClient,
	})
}

func stripPort(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}

type connResponseWriter struct {
	w      io.Writer
	header http.Header
	code   int
	wrote  bool
}

func newConnResponseWriter(w io.Writer) *connResponseWriter {
	return &connResponseWriter{w: w, header: make(http.Header), code: http.StatusOK}
}

func (cw *connResponseWriter) Header() http.Header { return cw.header }

func (cw *connResponseWriter) WriteHeader(statusCode int) {
	if cw.wrote {
		return
	}
	cw.code = statusCode
	cw.wrote = true
	fmt.Fprintf(cw.w, "HTTP/1.1 %d %s\r\n", statusCode, http.StatusText(statusCode))
	_ = cw.header.Write(cw.w)
	fmt.Fprint(cw.w, "\r\n")
}

func (cw *connResponseWriter) Write(b []byte) (int, error) {
	if !cw.wrote {
		cw.WriteHeader(http.StatusOK)
	}
	return cw.w.Write(b)
}

func (cw *connResponseWriter) Flush() error { return nil }
