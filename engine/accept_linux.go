//go:build linux

package engine

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

// ErrGatewayIPDest is returned when the recovered original destination equals GatewayIP.
var ErrGatewayIPDest = errors.New("reject: original destination is gateway IP")

// ErrIPv6Dest is returned when SO_ORIGINAL_DST recovers an IPv6 address.
var ErrIPv6Dest = errors.New("reject: IPv6 original destination (fail closed)")

// ErrConnLimitReached is returned when the concurrent connection semaphore is full.
var ErrConnLimitReached = errors.New("reject: connection limit reached")

const (
	soOriginalDst          = 80 // Linux SO_ORIGINAL_DST for IPv4
	defaultConnLimit       = 256
	defaultConnIdleTimeout = 60 * time.Second
	defaultConnMaxLifetime = 10 * time.Minute
)

// AcceptLoopConfig configures the production SO_ORIGINAL_DST accept loop.
type AcceptLoopConfig struct {
	GatewayIP   netip.Addr
	ConnLimit   int
	IdleTimeout time.Duration // Rolling idle read/write timeout; defaults to 60s.
	MaxLifetime time.Duration // Hard upper bound per connection; defaults to 10m.
}

// OriginalDstListener wraps a net.Listener, extracts original destination from
// DNAT'd connections via SO_ORIGINAL_DST, and enforces hardening requirements.
type OriginalDstListener struct {
	inner       net.Listener
	gatewayIP   netip.Addr
	connLimit   int
	idleTimeout time.Duration
	maxLifetime time.Duration
	semaphore   chan struct{}
	closed      atomic.Bool
	origDstFn   func(net.Conn) (netip.Addr, int, error)

	mu     sync.Mutex
	active map[net.Conn]*OrigDstConn
}

// NewOriginalDstListener creates a production accept loop bound to gatewayIP.
// The listener binds to gatewayIP:port (never 0.0.0.0).
func NewOriginalDstListener(gatewayIP netip.Addr, port int, cfg AcceptLoopConfig) (*OriginalDstListener, error) {
	if !gatewayIP.Is4() {
		return nil, fmt.Errorf("gatewayIP must be IPv4, got %v", gatewayIP)
	}
	if cfg.ConnLimit <= 0 {
		cfg.ConnLimit = defaultConnLimit
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = defaultConnIdleTimeout
	}
	if cfg.MaxLifetime <= 0 {
		cfg.MaxLifetime = defaultConnMaxLifetime
	}

	addr := net.JoinHostPort(gatewayIP.String(), fmt.Sprintf("%d", port))
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		return nil, fmt.Errorf("listen on %s: %w", addr, err)
	}

	return &OriginalDstListener{
		inner:       ln,
		gatewayIP:   gatewayIP,
		connLimit:   cfg.ConnLimit,
		idleTimeout: cfg.IdleTimeout,
		maxLifetime: cfg.MaxLifetime,
		semaphore:   make(chan struct{}, cfg.ConnLimit),
		origDstFn:   extractOriginalDst,
		active:      make(map[net.Conn]*OrigDstConn),
	}, nil
}

// WrapListener wraps an existing net.Listener with SO_ORIGINAL_DST extraction
// and hardening. Used when the listener is created externally (e.g. port reservation).
func WrapListener(ln net.Listener, gatewayIP netip.Addr, cfg AcceptLoopConfig) (*OriginalDstListener, error) {
	if !gatewayIP.Is4() {
		return nil, fmt.Errorf("gatewayIP must be IPv4, got %v", gatewayIP)
	}
	if cfg.ConnLimit <= 0 {
		cfg.ConnLimit = defaultConnLimit
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = defaultConnIdleTimeout
	}
	if cfg.MaxLifetime <= 0 {
		cfg.MaxLifetime = defaultConnMaxLifetime
	}
	return &OriginalDstListener{
		inner:       ln,
		gatewayIP:   gatewayIP,
		connLimit:   cfg.ConnLimit,
		idleTimeout: cfg.IdleTimeout,
		maxLifetime: cfg.MaxLifetime,
		semaphore:   make(chan struct{}, cfg.ConnLimit),
		origDstFn:   extractOriginalDst,
		active:      make(map[net.Conn]*OrigDstConn),
	}, nil
}

// OrigDstConn wraps a net.Conn with the extracted original destination and a
// rolling idle deadline bounded by maxDeadline. Embedding the net.Conn
// interface promotes only net.Conn's 8 methods (not ReadFrom/WriteTo), so
// io.Copy always routes through Read/Write here.
type OrigDstConn struct {
	net.Conn
	OrigIP      netip.Addr
	OrigPort    int
	releaseOnce sync.Once
	releaseFn   func()

	deadlineMu          sync.Mutex
	idleTimeout         time.Duration
	maxDeadline         time.Time
	customReadDeadline  bool
	customWriteDeadline bool
}

func (oc *OrigDstConn) rollingDeadlineLocked(now time.Time) time.Time {
	d := now.Add(oc.idleTimeout)
	if !oc.maxDeadline.IsZero() && d.After(oc.maxDeadline) {
		return oc.maxDeadline
	}
	return d
}

func (oc *OrigDstConn) clampDeadlineLocked(t time.Time) time.Time {
	if !oc.maxDeadline.IsZero() && (t.IsZero() || t.After(oc.maxDeadline)) {
		return oc.maxDeadline
	}
	return t
}

func (oc *OrigDstConn) extendIdleDeadlines() {
	if oc.idleTimeout <= 0 {
		return
	}
	oc.deadlineMu.Lock()
	defer oc.deadlineMu.Unlock()
	next := oc.rollingDeadlineLocked(time.Now())
	if !oc.customReadDeadline {
		_ = oc.Conn.SetReadDeadline(next)
	}
	if !oc.customWriteDeadline {
		_ = oc.Conn.SetWriteDeadline(next)
	}
}

func (oc *OrigDstConn) Read(p []byte) (int, error) {
	n, err := oc.Conn.Read(p)
	if n > 0 {
		oc.extendIdleDeadlines()
	}
	return n, err
}

func (oc *OrigDstConn) Write(p []byte) (int, error) {
	n, err := oc.Conn.Write(p)
	if n > 0 {
		oc.extendIdleDeadlines()
	}
	return n, err
}

func (oc *OrigDstConn) SetReadDeadline(t time.Time) error {
	if oc.idleTimeout <= 0 && oc.maxDeadline.IsZero() {
		return oc.Conn.SetReadDeadline(t)
	}
	oc.deadlineMu.Lock()
	defer oc.deadlineMu.Unlock()
	if t.IsZero() {
		oc.customReadDeadline = false
		return oc.Conn.SetReadDeadline(oc.rollingDeadlineLocked(time.Now()))
	}
	oc.customReadDeadline = true
	return oc.Conn.SetReadDeadline(oc.clampDeadlineLocked(t))
}

func (oc *OrigDstConn) SetWriteDeadline(t time.Time) error {
	if oc.idleTimeout <= 0 && oc.maxDeadline.IsZero() {
		return oc.Conn.SetWriteDeadline(t)
	}
	oc.deadlineMu.Lock()
	defer oc.deadlineMu.Unlock()
	if t.IsZero() {
		oc.customWriteDeadline = false
		return oc.Conn.SetWriteDeadline(oc.rollingDeadlineLocked(time.Now()))
	}
	oc.customWriteDeadline = true
	return oc.Conn.SetWriteDeadline(oc.clampDeadlineLocked(t))
}

func (oc *OrigDstConn) SetDeadline(t time.Time) error {
	if oc.idleTimeout <= 0 && oc.maxDeadline.IsZero() {
		return oc.Conn.SetDeadline(t)
	}
	oc.deadlineMu.Lock()
	defer oc.deadlineMu.Unlock()
	if t.IsZero() {
		oc.customReadDeadline = false
		oc.customWriteDeadline = false
		return oc.Conn.SetDeadline(oc.rollingDeadlineLocked(time.Now()))
	}
	oc.customReadDeadline = true
	oc.customWriteDeadline = true
	return oc.Conn.SetDeadline(oc.clampDeadlineLocked(t))
}

func (oc *OrigDstConn) release() {
	oc.releaseOnce.Do(func() {
		if oc.releaseFn != nil {
			oc.releaseFn()
		}
	})
}

// Accept accepts a connection, extracts SO_ORIGINAL_DST, validates the destination,
// and applies per-connection deadlines and connection limits.
func (l *OriginalDstListener) Accept() (*OrigDstConn, error) {
	for {
		conn, err := l.inner.Accept()
		if err != nil {
			return nil, err
		}

		origConn, err := l.processConn(conn)
		if err != nil {
			_ = conn.Close()
			if l.closed.Load() {
				return nil, net.ErrClosed
			}
			continue
		}
		return origConn, nil
	}
}

func (l *OriginalDstListener) processConn(conn net.Conn) (*OrigDstConn, error) {
	select {
	case l.semaphore <- struct{}{}:
	default:
		return nil, ErrConnLimitReached
	}

	oc := &OrigDstConn{
		Conn:      conn,
		releaseFn: func() { <-l.semaphore },
	}
	transferred := false
	defer func() {
		if !transferred {
			oc.release()
		}
	}()

	fn := l.origDstFn
	if fn == nil {
		fn = extractOriginalDst
	}
	origIP, origPort, err := fn(conn)
	if err != nil {
		return nil, fmt.Errorf("SO_ORIGINAL_DST: %w", err)
	}

	if err := l.validateDest(origIP, origPort); err != nil {
		return nil, err
	}

	now := time.Now()
	oc.idleTimeout = l.idleTimeout
	if l.maxLifetime > 0 {
		oc.maxDeadline = now.Add(l.maxLifetime)
	}
	initialDeadline := oc.rollingDeadlineLocked(now)
	if err := conn.SetReadDeadline(initialDeadline); err != nil {
		return nil, fmt.Errorf("set read deadline: %w", err)
	}
	if err := conn.SetWriteDeadline(initialDeadline); err != nil {
		return nil, fmt.Errorf("set write deadline: %w", err)
	}

	oc.OrigIP = origIP
	oc.OrigPort = origPort

	l.mu.Lock()
	l.active[conn] = oc
	l.mu.Unlock()
	transferred = true

	return oc, nil
}

// Release frees the connection's semaphore slot (at most once) and removes it
// from the active tracking map. Slot release is independent of map membership.
func (l *OriginalDstListener) Release(conn net.Conn) {
	l.mu.Lock()
	oc, ok := l.active[conn]
	if ok {
		delete(l.active, conn)
	}
	l.mu.Unlock()
	if ok && oc != nil {
		oc.release()
	}
}

// Close closes the listener and all tracked connections without clearing
// semaphore accounting. In-flight handlers still release their own slot once.
func (l *OriginalDstListener) Close() error {
	l.closed.Store(true)
	err := l.inner.Close()
	l.mu.Lock()
	conns := make([]net.Conn, 0, len(l.active))
	for c := range l.active {
		conns = append(conns, c)
	}
	l.active = make(map[net.Conn]*OrigDstConn)
	l.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
	return err
}

// Addr returns the listener's network address.
func (l *OriginalDstListener) Addr() net.Addr {
	return l.inner.Addr()
}

// ActiveConns returns the number of currently tracked connections.
func (l *OriginalDstListener) ActiveConns() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.active)
}

// validateDest checks that the recovered original destination is safe.
// Host/IP exclusion lists are intentionally not enforced here: OriginalDstListener
// sees only raw origIP before PeekClientHelloSNI, whereas TransparentProxy
// (SSRFGuard + OPA OutOfScope.Hosts) and nftables enforce full host/IP exclusions
// across both HTTP interception and TLS passthrough.
func (l *OriginalDstListener) validateDest(origIP netip.Addr, origPort int) error {
	if !origIP.Is4() {
		return ErrIPv6Dest
	}

	if origIP == l.gatewayIP {
		return ErrGatewayIPDest
	}

	if origPort < 1 || origPort > 65535 {
		return fmt.Errorf("reject: invalid original port %d", origPort)
	}

	return nil
}

// extractOriginalDst reads SO_ORIGINAL_DST from a TCP connection and parses
// the returned sockaddr_in to extract the original destination IP and port.
// Fails closed: returns an error for IPv6 (sockaddr_in6), malformed data,
// or non-TCP connections.
func extractOriginalDst(conn net.Conn) (netip.Addr, int, error) {
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		return netip.Addr{}, 0, fmt.Errorf("not a TCP connection: %T", conn)
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		return netip.Addr{}, 0, fmt.Errorf("syscall conn: %w", err)
	}

	var addr [16]byte
	var addrLen uint32
	var sockErr error
	err = raw.Control(func(fd uintptr) {
		addrLen = uint32(len(addr))
		_, _, errno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fd,
			uintptr(syscall.SOL_IP),
			soOriginalDst,
			uintptr(unsafe.Pointer(&addr[0])),
			uintptr(unsafe.Pointer(&addrLen)),
			0,
		)
		if errno != 0 {
			sockErr = fmt.Errorf("getsockopt SO_ORIGINAL_DST: %w", errno)
		}
	})
	if err != nil {
		return netip.Addr{}, 0, fmt.Errorf("raw control: %w", err)
	}
	if sockErr != nil {
		return netip.Addr{}, 0, sockErr
	}

	return parseOriginalDst(addr, addrLen)
}

// parseOriginalDst parses a sockaddr_in returned by SO_ORIGINAL_DST.
// Fails closed if addrLen is truncated (< 8), exceeds buffer size, or is not AF_INET.
func parseOriginalDst(addr [16]byte, addrLen uint32) (netip.Addr, int, error) {
	if addrLen < 8 || int(addrLen) > len(addr) {
		return netip.Addr{}, 0, fmt.Errorf("invalid sockaddr length %d", addrLen)
	}

	// sockaddr_in layout: family (2 bytes), port (2 bytes big-endian), ip (4 bytes)
	family := binary.LittleEndian.Uint16(addr[0:2])
	if family != syscall.AF_INET {
		return netip.Addr{}, 0, ErrIPv6Dest
	}

	port := int(binary.BigEndian.Uint16(addr[2:4]))
	ip := netip.AddrFrom4([4]byte{addr[4], addr[5], addr[6], addr[7]})

	return ip, port, nil
}

// ServeAcceptLoop runs the production accept loop, dispatching each accepted
// connection to handler with the extracted original destination. Blocks until
// the listener is closed or ctx is cancelled. handler is called in a new goroutine.
func (l *OriginalDstListener) ServeAcceptLoop(ctx context.Context, handler func(conn *OrigDstConn)) {
	go func() {
		<-ctx.Done()
		l.Close()
	}()

	for {
		oc, err := l.Accept()
		if err != nil {
			if l.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		go func() {
			defer func() {
				if r := recover(); r != nil {
					_ = oc.Conn.Close()
					log.Printf("accept loop: handler panicked (connection closed)")
				}
				l.mu.Lock()
				delete(l.active, oc.Conn)
				l.mu.Unlock()
				oc.release()
			}()
			handler(oc)
		}()
	}
}
