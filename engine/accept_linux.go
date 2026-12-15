//go:build linux

package engine

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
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
	soOriginalDst     = 80 // Linux SO_ORIGINAL_DST for IPv4
	defaultConnLimit  = 256
	connReadDeadline  = 60 * time.Second
	connWriteDeadline = 60 * time.Second
)

// AcceptLoopConfig configures the production SO_ORIGINAL_DST accept loop.
type AcceptLoopConfig struct {
	GatewayIP netip.Addr
	ConnLimit int
}

// OriginalDstListener wraps a net.Listener, extracts original destination from
// DNAT'd connections via SO_ORIGINAL_DST, and enforces hardening requirements.
type OriginalDstListener struct {
	inner     net.Listener
	gatewayIP netip.Addr
	connLimit int
	semaphore chan struct{}
	closed    atomic.Bool

	mu      sync.Mutex
	active  map[net.Conn]struct{}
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

	addr := net.JoinHostPort(gatewayIP.String(), fmt.Sprintf("%d", port))
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		return nil, fmt.Errorf("listen on %s: %w", addr, err)
	}

	return &OriginalDstListener{
		inner:     ln,
		gatewayIP: gatewayIP,
		connLimit: cfg.ConnLimit,
		semaphore: make(chan struct{}, cfg.ConnLimit),
		active:    make(map[net.Conn]struct{}),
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
	return &OriginalDstListener{
		inner:     ln,
		gatewayIP: gatewayIP,
		connLimit: cfg.ConnLimit,
		semaphore: make(chan struct{}, cfg.ConnLimit),
		active:    make(map[net.Conn]struct{}),
	}, nil
}

// OrigDstConn wraps a net.Conn with the extracted original destination.
type OrigDstConn struct {
	net.Conn
	OrigIP   netip.Addr
	OrigPort int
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

	origIP, origPort, err := extractOriginalDst(conn)
	if err != nil {
		<-l.semaphore
		return nil, fmt.Errorf("SO_ORIGINAL_DST: %w", err)
	}

	if err := l.validateDest(origIP, origPort); err != nil {
		<-l.semaphore
		return nil, err
	}

	if err := conn.SetReadDeadline(time.Now().Add(connReadDeadline)); err != nil {
		<-l.semaphore
		return nil, fmt.Errorf("set read deadline: %w", err)
	}
	if err := conn.SetWriteDeadline(time.Now().Add(connWriteDeadline)); err != nil {
		<-l.semaphore
		return nil, fmt.Errorf("set write deadline: %w", err)
	}

	oc := &OrigDstConn{
		Conn:     conn,
		OrigIP:   origIP,
		OrigPort: origPort,
	}

	l.mu.Lock()
	l.active[conn] = struct{}{}
	l.mu.Unlock()

	return oc, nil
}

// Release must be called when the connection is done to free the semaphore slot.
func (l *OriginalDstListener) Release(conn net.Conn) {
	l.mu.Lock()
	if _, ok := l.active[conn]; ok {
		delete(l.active, conn)
		l.mu.Unlock()
		<-l.semaphore
	} else {
		l.mu.Unlock()
	}
}

// Close closes the listener and all tracked connections.
func (l *OriginalDstListener) Close() error {
	l.closed.Store(true)
	err := l.inner.Close()
	l.mu.Lock()
	for c := range l.active {
		_ = c.Close()
	}
	l.active = make(map[net.Conn]struct{})
	l.mu.Unlock()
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
	var sockErr error
	err = raw.Control(func(fd uintptr) {
		addrLen := uint32(16)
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
			defer l.Release(oc.Conn)
			handler(oc)
		}()
	}
}
