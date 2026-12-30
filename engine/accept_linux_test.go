//go:build linux

package engine

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestExtractOriginalDst_NonTCP(t *testing.T) {
	_, _, err := extractOriginalDst(&fakeConn{})
	if err == nil {
		t.Fatal("expected error for non-TCP connection")
	}
}

type fakeConn struct{ net.Conn }

func TestValidateDest_GatewayIPRejectedOnAnyPort(t *testing.T) {
	gw := netip.MustParseAddr("172.31.0.1")
	l := &OriginalDstListener{gatewayIP: gw}

	for _, port := range []int{80, 443, 8080, 18080, 1} {
		err := l.validateDest(gw, port)
		if err != ErrGatewayIPDest {
			t.Errorf("port %d: expected ErrGatewayIPDest, got %v", port, err)
		}
	}
}

func TestValidateDest_IPv6FailClosed(t *testing.T) {
	gw := netip.MustParseAddr("172.31.0.1")
	l := &OriginalDstListener{gatewayIP: gw}

	ipv6 := netip.MustParseAddr("::1")
	err := l.validateDest(ipv6, 80)
	if err != ErrIPv6Dest {
		t.Fatalf("expected ErrIPv6Dest for IPv6 address, got %v", err)
	}

	ipv6Global := netip.MustParseAddr("2001:db8::1")
	err = l.validateDest(ipv6Global, 443)
	if err != ErrIPv6Dest {
		t.Fatalf("expected ErrIPv6Dest for global IPv6 address, got %v", err)
	}
}

func TestValidateDest_InvalidPort(t *testing.T) {
	gw := netip.MustParseAddr("172.31.0.1")
	l := &OriginalDstListener{gatewayIP: gw}

	for _, port := range []int{0, -1, 65536} {
		err := l.validateDest(netip.MustParseAddr("10.0.0.1"), port)
		if err == nil {
			t.Errorf("port %d: expected error for invalid port", port)
		}
	}
}

func TestValidateDest_ValidDest(t *testing.T) {
	gw := netip.MustParseAddr("172.31.0.1")
	l := &OriginalDstListener{gatewayIP: gw}

	err := l.validateDest(netip.MustParseAddr("10.0.0.1"), 80)
	if err != nil {
		t.Fatalf("expected nil for valid dest, got %v", err)
	}
}

func TestNewOriginalDstListener_RejectsIPv6Gateway(t *testing.T) {
	_, err := NewOriginalDstListener(netip.MustParseAddr("::1"), 8080, AcceptLoopConfig{})
	if err == nil {
		t.Fatal("expected error for IPv6 gateway")
	}
}

func TestWrapListener_ConnectionLimit(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	gw := netip.MustParseAddr("172.31.0.1")
	odl, err := WrapListener(ln, gw, AcceptLoopConfig{ConnLimit: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer odl.Close()

	// Fill the semaphore manually to verify limit enforcement.
	odl.semaphore <- struct{}{}
	odl.semaphore <- struct{}{}

	// processConn should return ErrConnLimitReached now.
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	_, procErr := odl.processConn(c1)
	if procErr != ErrConnLimitReached {
		t.Fatalf("expected ErrConnLimitReached, got %v", procErr)
	}

	// Free a slot and verify it works (validateDest will fail because
	// net.Pipe isn't a TCP conn, but that's after the semaphore check).
	<-odl.semaphore
	_, procErr = odl.processConn(c1)
	if procErr == ErrConnLimitReached {
		t.Fatal("should not hit conn limit after freeing a slot")
	}
}

func TestOriginalDstListener_ReleaseFreesSlot(t *testing.T) {
	gw := netip.MustParseAddr("172.31.0.1")
	odl := &OriginalDstListener{
		gatewayIP: gw,
		connLimit: 2,
		semaphore: make(chan struct{}, 2),
		active:    make(map[net.Conn]*OrigDstConn),
	}

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	oc := &OrigDstConn{
		Conn:      c1,
		releaseFn: func() { <-odl.semaphore },
	}
	odl.semaphore <- struct{}{}
	odl.semaphore <- struct{}{} // represent a second active connection
	odl.mu.Lock()
	odl.active[c1] = oc
	odl.mu.Unlock()

	odl.Release(c1)

	if got := len(odl.semaphore); got != 1 {
		t.Fatalf("expected semaphore len=1 after Release, got %d", got)
	}

	// Second Release / direct release() must be a no-op and must not drain another conn's slot.
	odl.Release(c1)
	oc.release()
	if got := len(odl.semaphore); got != 1 {
		t.Fatalf("expected semaphore len=1 after duplicate release, got %d", got)
	}
}

func TestOriginalDstListener_CloseClosesActiveConns(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	gw := netip.MustParseAddr("172.31.0.1")
	odl, err := WrapListener(ln, gw, AcceptLoopConfig{ConnLimit: 10})
	if err != nil {
		t.Fatal(err)
	}

	server, client := net.Pipe()
	defer client.Close()

	odl.mu.Lock()
	odl.active[server] = &OrigDstConn{Conn: server}
	odl.mu.Unlock()

	_ = odl.Close()

	_, readErr := server.Read(make([]byte, 1))
	if readErr == nil {
		t.Fatal("expected read error on closed connection")
	}

	if odl.ActiveConns() != 0 {
		t.Fatalf("expected 0 active conns after Close, got %d", odl.ActiveConns())
	}
}

func TestOriginalDstListener_DefaultConnLimit(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	gw := netip.MustParseAddr("172.31.0.1")
	odl, err := WrapListener(ln, gw, AcceptLoopConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer odl.Close()

	if odl.connLimit != defaultConnLimit {
		t.Fatalf("expected default conn limit %d, got %d", defaultConnLimit, odl.connLimit)
	}
}

func TestServeAcceptLoop_ContextCancel(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	gw := netip.MustParseAddr("172.31.0.1")
	odl, err := WrapListener(ln, gw, AcceptLoopConfig{ConnLimit: 10})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var done atomic.Bool
	go func() {
		odl.ServeAcceptLoop(ctx, func(conn *OrigDstConn) {})
		done.Store(true)
	}()

	cancel()

	deadline := time.After(2 * time.Second)
	for {
		select {
		case <-deadline:
			t.Fatal("ServeAcceptLoop did not exit after context cancel")
		default:
			if done.Load() {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
}

// TestValidateDest_GatewayIPAndIPv6Rejected verifies that validateDest rejects
// gatewayIP on any port and fails closed on IPv6 destinations.
func TestValidateDest_GatewayIPAndIPv6Rejected(t *testing.T) {
	gw := netip.MustParseAddr("172.31.0.1")
	l := &OriginalDstListener{gatewayIP: gw}

	tests := []struct {
		name    string
		ip      netip.Addr
		port    int
		wantErr error
	}{
		{"gateway port 80", gw, 80, ErrGatewayIPDest},
		{"gateway port 443", gw, 443, ErrGatewayIPDest},
		{"gateway port 18080", gw, 18080, ErrGatewayIPDest},
		{"gateway port 1", gw, 1, ErrGatewayIPDest},
		{"gateway port 65535", gw, 65535, ErrGatewayIPDest},
		{"ipv6 loopback", netip.MustParseAddr("::1"), 80, ErrIPv6Dest},
		{"ipv6 global", netip.MustParseAddr("2001:db8::1"), 443, ErrIPv6Dest},
		{"valid target", netip.MustParseAddr("10.0.0.1"), 80, nil},
		{"valid target high port", netip.MustParseAddr("192.168.1.1"), 8443, nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := l.validateDest(tt.ip, tt.port)
			if err != tt.wantErr {
				t.Errorf("validateDest(%s, %d) = %v, want %v", tt.ip, tt.port, err, tt.wantErr)
			}
		})
	}
}

// TestParseOriginalDst_ShortOversizedAndNonIPv4 verifies that parseOriginalDst
// fails closed on truncated (< 8), oversized (> len(addr)), and non-AF_INET sockaddrs.
func TestParseOriginalDst_ShortOversizedAndNonIPv4(t *testing.T) {
	var valid [16]byte
	binary.LittleEndian.PutUint16(valid[0:2], syscall.AF_INET)
	binary.BigEndian.PutUint16(valid[2:4], 8443)
	valid[4], valid[5], valid[6], valid[7] = 10, 20, 30, 40

	for _, badLen := range []uint32{0, 4, 7, 17, 100} {
		if _, _, err := parseOriginalDst(valid, badLen); err == nil {
			t.Errorf("addrLen=%d: expected error, got nil", badLen)
		}
	}

	var ipv6 [16]byte
	binary.LittleEndian.PutUint16(ipv6[0:2], syscall.AF_INET6)
	if _, _, err := parseOriginalDst(ipv6, uint32(len(ipv6))); err != ErrIPv6Dest {
		t.Errorf("AF_INET6: expected ErrIPv6Dest, got %v", err)
	}

	ip, port, err := parseOriginalDst(valid, uint32(len(valid)))
	if err != nil {
		t.Fatalf("valid sockaddr_in: unexpected error: %v", err)
	}
	if ip != netip.MustParseAddr("10.20.30.40") || port != 8443 {
		t.Fatalf("valid sockaddr_in: got %s:%d, want 10.20.30.40:8443", ip, port)
	}
}

// waitSemaphoreEmpty polls until odl.semaphore has 0 items or times out.
func waitSemaphoreEmpty(t *testing.T, odl *OriginalDstListener) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(odl.semaphore) == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("semaphore not drained: len=%d", len(odl.semaphore))
}

// TestAcceptLoopDirectToProxyRejected drives a real TCP connection through
// ServeAcceptLoop whose recovered original destination is GatewayIP:18080 and
// asserts the connection is closed, never forwarded to handler, and releases its slot.
func TestAcceptLoopDirectToProxyRejected(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	gw := netip.MustParseAddr("172.31.0.1")
	odl, err := WrapListener(ln, gw, AcceptLoopConfig{ConnLimit: 1})
	if err != nil {
		t.Fatal(err)
	}
	odl.origDstFn = func(net.Conn) (netip.Addr, int, error) {
		return gw, 18080, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var handlerCalled atomic.Bool
	loopDone := make(chan struct{})
	go func() {
		defer close(loopDone)
		odl.ServeAcceptLoop(ctx, func(conn *OrigDstConn) {
			handlerCalled.Store(true)
			_ = conn.Close()
		})
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()

	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, readErr := c.Read(make([]byte, 1)); readErr == nil {
		t.Fatal("expected rejected direct-to-proxy connection to be closed")
	}

	waitSemaphoreEmpty(t, odl)
	if handlerCalled.Load() {
		t.Fatal("handler must not be called for GatewayIP original destination")
	}

	cancel()
	<-loopDone
}

// TestServeAcceptLoop_OrigDstFailureClosesAndNeverForwards verifies that
// getsockopt errors, IPv6 results, and truncated sockaddrs close the accepted
// connection, never invoke handler, and free the semaphore slot.
func TestServeAcceptLoop_OrigDstFailureClosesAndNeverForwards(t *testing.T) {
	cases := []struct {
		name string
		fn   func(net.Conn) (netip.Addr, int, error)
	}{
		{
			name: "getsockopt_error",
			fn: func(net.Conn) (netip.Addr, int, error) {
				return netip.Addr{}, 0, errors.New("simulated getsockopt EOPNOTSUPP")
			},
		},
		{
			name: "ipv6_dest",
			fn: func(net.Conn) (netip.Addr, int, error) {
				return netip.Addr{}, 0, ErrIPv6Dest
			},
		},
		{
			name: "truncated_sockaddr",
			fn: func(net.Conn) (netip.Addr, int, error) {
				var short [16]byte
				binary.LittleEndian.PutUint16(short[0:2], syscall.AF_INET)
				binary.BigEndian.PutUint16(short[2:4], 80)
				short[4], short[5], short[6], short[7] = 10, 20, 30, 40
				return parseOriginalDst(short, 4)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			gw := netip.MustParseAddr("172.31.0.1")
			odl, err := WrapListener(ln, gw, AcceptLoopConfig{ConnLimit: 1})
			if err != nil {
				t.Fatal(err)
			}
			odl.origDstFn = tc.fn

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			var handlerCalled atomic.Bool
			loopDone := make(chan struct{})
			go func() {
				defer close(loopDone)
				odl.ServeAcceptLoop(ctx, func(conn *OrigDstConn) {
					handlerCalled.Store(true)
					_ = conn.Close()
				})
			}()

			port := ln.Addr().(*net.TCPAddr).Port
			c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer c.Close()

			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			if _, readErr := c.Read(make([]byte, 1)); readErr == nil {
				t.Fatalf("%s: expected connection to be closed on origDst failure", tc.name)
			}

			waitSemaphoreEmpty(t, odl)
			if handlerCalled.Load() {
				t.Fatalf("%s: handler must not be called on origDst failure", tc.name)
			}

			cancel()
			<-loopDone
		})
	}
}

// TestServeAcceptLoop_ReleasesSemaphoreSlot drives real connections through
// ServeAcceptLoop and asserts semaphore slots are released on handler return,
// recovered handler panic, early client close, and context cancel (only after
// the in-flight handler returns).
func TestServeAcceptLoop_ReleasesSemaphoreSlot(t *testing.T) {
	newLoop := func(t *testing.T) (*OriginalDstListener, int) {
		t.Helper()
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		gw := netip.MustParseAddr("172.31.0.1")
		odl, err := WrapListener(ln, gw, AcceptLoopConfig{ConnLimit: 1})
		if err != nil {
			t.Fatal(err)
		}
		odl.origDstFn = func(net.Conn) (netip.Addr, int, error) {
			return netip.MustParseAddr("10.0.0.1"), 80, nil
		}
		return odl, ln.Addr().(*net.TCPAddr).Port
	}

	t.Run("handler_error_return", func(t *testing.T) {
		odl, port := newLoop(t)
		ctx, stop := context.WithCancel(context.Background())
		defer stop()

		doneCh := make(chan struct{}, 2)
		loopDone := make(chan struct{})
		go func() {
			defer close(loopDone)
			odl.ServeAcceptLoop(ctx, func(conn *OrigDstConn) {
				_ = conn.Close()
				doneCh <- struct{}{}
			})
		}()

		for i := 0; i < 2; i++ {
			c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
			if err != nil {
				t.Fatalf("dial %d: %v", i, err)
			}
			_ = c.Close()
			select {
			case <-doneCh:
			case <-time.After(2 * time.Second):
				t.Fatalf("timed out waiting for handler %d", i)
			}
			waitSemaphoreEmpty(t, odl)
		}
		stop()
		<-loopDone
	})

	t.Run("handler_panic_recovered", func(t *testing.T) {
		odl, port := newLoop(t)
		ctx, stop := context.WithCancel(context.Background())
		defer stop()

		var callNum atomic.Int32
		secondDone := make(chan struct{}, 1)
		loopDone := make(chan struct{})
		go func() {
			defer close(loopDone)
			odl.ServeAcceptLoop(ctx, func(conn *OrigDstConn) {
				if callNum.Add(1) == 1 {
					panic("simulated handler panic")
				}
				_ = conn.Close()
				secondDone <- struct{}{}
			})
		}()

		c1, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
		if err != nil {
			t.Fatalf("dial 1: %v", err)
		}
		defer c1.Close()
		_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, readErr := c1.Read(make([]byte, 1)); readErr == nil {
			t.Fatal("expected panicked connection to be closed")
		}
		waitSemaphoreEmpty(t, odl)

		c2, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
		if err != nil {
			t.Fatalf("dial 2 after panic: %v", err)
		}
		_ = c2.Close()
		select {
		case <-secondDone:
		case <-time.After(2 * time.Second):
			t.Fatal("accept loop did not serve second connection after handler panic")
		}
		waitSemaphoreEmpty(t, odl)

		stop()
		<-loopDone
	})

	t.Run("client_early_close", func(t *testing.T) {
		odl, port := newLoop(t)
		ctx, stop := context.WithCancel(context.Background())
		defer stop()

		doneCh := make(chan struct{}, 1)
		loopDone := make(chan struct{})
		go func() {
			defer close(loopDone)
			odl.ServeAcceptLoop(ctx, func(conn *OrigDstConn) {
				_, _ = conn.Read(make([]byte, 1))
				_ = conn.Close()
				doneCh <- struct{}{}
			})
		}()

		c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		_ = c.Close()

		select {
		case <-doneCh:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for handler after early close")
		}
		waitSemaphoreEmpty(t, odl)

		stop()
		<-loopDone
	})

	t.Run("context_cancel_waits_for_handler", func(t *testing.T) {
		odl, port := newLoop(t)
		ctx, stop := context.WithCancel(context.Background())

		enteredCh := make(chan struct{})
		unblockCh := make(chan struct{})
		exitedCh := make(chan struct{})
		loopDone := make(chan struct{})
		go func() {
			defer close(loopDone)
			odl.ServeAcceptLoop(ctx, func(conn *OrigDstConn) {
				close(enteredCh)
				<-unblockCh
				_ = conn.Close()
				close(exitedCh)
			})
		}()

		c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer c.Close()

		select {
		case <-enteredCh:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for handler entry")
		}

		stop()
		deadline := time.Now().Add(2 * time.Second)
		for !odl.closed.Load() && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if !odl.closed.Load() {
			t.Fatal("listener should be closed after context cancel")
		}

		// Slot MUST remain held while handler has not returned.
		if got := len(odl.semaphore); got != 1 {
			t.Fatalf("expected semaphore len=1 while handler still running after Close, got %d", got)
		}

		close(unblockCh)
		select {
		case <-exitedCh:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for handler exit")
		}
		waitSemaphoreEmpty(t, odl)
		<-loopDone
	})
}

// TestAcceptLoopConcurrentConnLimit tests that the connection semaphore enforces
// the limit under concurrent access.
func TestAcceptLoopConcurrentConnLimit(t *testing.T) {
	gw := netip.MustParseAddr("172.31.0.1")
	limit := 5
	odl := &OriginalDstListener{
		gatewayIP: gw,
		connLimit: limit,
		semaphore: make(chan struct{}, limit),
		active:    make(map[net.Conn]*OrigDstConn),
	}

	// Fill semaphore
	for i := 0; i < limit; i++ {
		odl.semaphore <- struct{}{}
	}

	var wg sync.WaitGroup
	var rejected atomic.Int32
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c1, c2 := net.Pipe()
			defer c1.Close()
			defer c2.Close()
			_, err := odl.processConn(c1)
			if err == ErrConnLimitReached {
				rejected.Add(1)
			}
		}()
	}
	wg.Wait()

	if rejected.Load() != 10 {
		t.Fatalf("expected all 10 connections rejected, got %d", rejected.Load())
	}
}

// TestServeAcceptLoop_NonDNATPassesThrough verifies that on real Linux,
// a non-DNAT'd connection to the listener succeeds — SO_ORIGINAL_DST returns
// the actual destination (127.0.0.1:port), which is valid IPv4 and not
// GatewayIP, so the connection is accepted. The handler receives the real
// destination as OrigIP. This is correct: the GatewayIP check is the
// security gate, not the presence of a DNAT rule.
func TestServeAcceptLoop_NonDNATPassesThrough(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	gw := netip.MustParseAddr("172.31.0.1")
	odl, err := WrapListener(ln, gw, AcceptLoopConfig{ConnLimit: 10})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	ipCh := make(chan netip.Addr, 1)

	go odl.ServeAcceptLoop(ctx, func(conn *OrigDstConn) {
		ipCh <- conn.OrigIP
		_ = conn.Close()
	})

	port := ln.Addr().(*net.TCPAddr).Port
	c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	_ = c.Close()

	select {
	case gotIP := <-ipCh:
		if gotIP != netip.MustParseAddr("127.0.0.1") {
			t.Fatalf("expected OrigIP=127.0.0.1, got %v", gotIP)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for accepted connection")
	}

	cancel()
	time.Sleep(200 * time.Millisecond)

	if !odl.closed.Load() {
		t.Fatal("listener should be closed after context cancel")
	}
}

func newTestRollingConn(t *testing.T, idleTimeout, maxLifetime time.Duration) (*OrigDstConn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	gw := netip.MustParseAddr("172.31.0.1")
	odl, err := WrapListener(ln, gw, AcceptLoopConfig{
		ConnLimit:   4,
		IdleTimeout: idleTimeout,
		MaxLifetime: maxLifetime,
	})
	if err != nil {
		t.Fatalf("WrapListener: %v", err)
	}
	odl.origDstFn = func(net.Conn) (netip.Addr, int, error) {
		return netip.MustParseAddr("93.184.216.34"), 443, nil
	}

	peerCh := make(chan net.Conn, 1)
	go func() {
		c, derr := net.DialTimeout("tcp4", ln.Addr().String(), 2*time.Second)
		if derr == nil {
			peerCh <- c
		}
	}()

	oc, err := odl.Accept()
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	peer := <-peerCh
	t.Cleanup(func() {
		_ = peer.Close()
		_ = oc.Close()
		odl.Release(oc.Conn)
		_ = odl.Close()
	})
	return oc, peer
}

func TestOrigDstConnRollingIdleDeadlineKeepsActiveFlowAlive(t *testing.T) {
	oc, peer := newTestRollingConn(t, 250*time.Millisecond, 1200*time.Millisecond)
	buf := make([]byte, 4)
	for i := 0; i < 6; i++ {
		time.Sleep(80 * time.Millisecond)
		if _, err := peer.Write([]byte("ping")); err != nil {
			t.Fatalf("peer write %d: %v", i, err)
		}
		if _, err := io.ReadFull(oc, buf); err != nil {
			t.Fatalf("oc read %d (total %dms > 250ms idle): %v", i, (i+1)*80, err)
		}
	}
}

func TestOrigDstConnWriteOnlyExtendsPendingRead(t *testing.T) {
	oc, peer := newTestRollingConn(t, 250*time.Millisecond, 1500*time.Millisecond)

	readDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 4)
		_, err := io.ReadFull(oc, buf)
		readDone <- err
	}()

	// Drain writes on peer so oc.Write never blocks, and keep writing every 80ms for 400ms (> 250ms idle).
	go func() {
		_, _ = io.Copy(io.Discard, peer)
	}()

	for i := 0; i < 5; i++ {
		time.Sleep(80 * time.Millisecond)
		if _, err := oc.Write([]byte("pong")); err != nil {
			t.Fatalf("oc write %d: %v", i, err)
		}
		select {
		case rerr := <-readDone:
			t.Fatalf("pending Read failed early at tick %d despite active Writes: %v", i, rerr)
		default:
		}
	}
	if _, err := peer.Write([]byte("done")); err != nil {
		t.Fatalf("peer final write: %v", err)
	}
	select {
	case rerr := <-readDone:
		if rerr != nil {
			t.Fatalf("expected pending Read to succeed after Write activity, got %v", rerr)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for pending Read")
	}
}

func TestOrigDstConnIdleTimeoutFires(t *testing.T) {
	oc, _ := newTestRollingConn(t, 120*time.Millisecond, 1200*time.Millisecond)
	start := time.Now()
	_, err := oc.Read(make([]byte, 4))
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected idle read timeout")
	}
	if elapsed > 600*time.Millisecond {
		t.Fatalf("idle timeout took too long: %v", elapsed)
	}
}

func TestOrigDstConnMaxLifetimeBoundsSlowLoris(t *testing.T) {
	oc, peer := newTestRollingConn(t, 250*time.Millisecond, 350*time.Millisecond)
	go func() {
		for {
			if _, err := peer.Write([]byte("x")); err != nil {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()
	buf := make([]byte, 1)
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		_, err := oc.Read(buf)
		if err != nil {
			return
		}
	}
	t.Fatal("expected MaxLifetime (350ms) to cut active trickle connection")
}

func TestOrigDstConnCustomDeadlineClampedAndRestored(t *testing.T) {
	oc, _ := newTestRollingConn(t, 150*time.Millisecond, 300*time.Millisecond)

	// 1. Caller deadline beyond MaxLifetime must be clamped to maxDeadline (300ms).
	if err := oc.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline far future: %v", err)
	}
	start := time.Now()
	_, err := oc.Read(make([]byte, 4))
	if err == nil {
		t.Fatal("expected clamped maxDeadline timeout")
	}
	if elapsed := time.Since(start); elapsed > 700*time.Millisecond {
		t.Fatalf("caller deadline beyond MaxLifetime was not clamped: elapsed=%v", elapsed)
	}

	// 2. Fresh conn: short custom deadline (40ms) is honored; clearing with time.Time{} restores rolling IdleTimeout (220ms).
	oc2, _ := newTestRollingConn(t, 220*time.Millisecond, 1200*time.Millisecond)
	if err := oc2.SetReadDeadline(time.Now().Add(40 * time.Millisecond)); err != nil {
		t.Fatalf("SetReadDeadline 40ms: %v", err)
	}
	start2 := time.Now()
	if _, err := oc2.Read(make([]byte, 4)); err == nil {
		t.Fatal("expected 40ms custom deadline to fire")
	}
	if elapsed := time.Since(start2); elapsed > 180*time.Millisecond {
		t.Fatalf("custom 40ms deadline took too long: %v", elapsed)
	}
	if err := oc2.SetReadDeadline(time.Time{}); err != nil {
		t.Fatalf("SetReadDeadline clear: %v", err)
	}
	start3 := time.Now()
	if _, err := oc2.Read(make([]byte, 4)); err == nil {
		t.Fatal("expected restored IdleTimeout (220ms) to fire after clearing deadline")
	}
	if elapsed := time.Since(start3); elapsed > 600*time.Millisecond {
		t.Fatalf("restored IdleTimeout took too long: %v", elapsed)
	}
}
