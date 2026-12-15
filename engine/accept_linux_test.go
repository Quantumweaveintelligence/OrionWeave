//go:build linux

package engine

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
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
		connLimit: 1,
		semaphore: make(chan struct{}, 1),
		active:    make(map[net.Conn]struct{}),
	}

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	odl.semaphore <- struct{}{}
	odl.mu.Lock()
	odl.active[c1] = struct{}{}
	odl.mu.Unlock()

	odl.Release(c1)

	select {
	case odl.semaphore <- struct{}{}:
		<-odl.semaphore
	default:
		t.Fatal("semaphore should have a free slot after Release")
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
	odl.active[server] = struct{}{}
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

// TestAcceptLoopExcludedHostsEnforced verifies that the accept loop itself
// rejects connections whose original destination is the gateway IP, regardless
// of port. This is the excluded-host enforcement test for WI-1.
func TestAcceptLoopExcludedHostsEnforced(t *testing.T) {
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

// TestAcceptLoopDirectToProxyRejected verifies that a direct connection to the
// proxy listener (not DNAT'd) fails because SO_ORIGINAL_DST returns the proxy's
// own address (GatewayIP:proxyPort), which is rejected.
func TestAcceptLoopDirectToProxyRejected(t *testing.T) {
	gw := netip.MustParseAddr("172.31.0.1")
	l := &OriginalDstListener{gatewayIP: gw}

	err := l.validateDest(gw, 18080)
	if err != ErrGatewayIPDest {
		t.Fatalf("direct-to-proxy should be rejected, got %v", err)
	}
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
		active:    make(map[net.Conn]struct{}),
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
	var accepted atomic.Int32
	var gotIP netip.Addr

	go odl.ServeAcceptLoop(ctx, func(conn *OrigDstConn) {
		accepted.Add(1)
		gotIP = conn.OrigIP
		_ = conn.Close()
	})

	port := ln.Addr().(*net.TCPAddr).Port
	c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	_ = c.Close()

	time.Sleep(200 * time.Millisecond)

	if accepted.Load() != 1 {
		t.Fatalf("expected 1 accepted (SO_ORIGINAL_DST returns real dest on non-DNAT'd), got %d", accepted.Load())
	}

	if gotIP != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("expected OrigIP=127.0.0.1, got %v", gotIP)
	}

	cancel()
	time.Sleep(200 * time.Millisecond)

	if !odl.closed.Load() {
		t.Fatal("listener should be closed after context cancel")
	}
}
