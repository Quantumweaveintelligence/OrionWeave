//go:build linux

package main

import (
	"context"
	"net"
	"net/netip"

	"github.com/quantumweave/orionweave/engine"
	"github.com/quantumweave/orionweave/proxy"
)

func startProxyListenerLoop(ctx context.Context, rawLn net.Listener, gatewayIP netip.Addr, tp *proxy.TransparentProxy, passthrough bool) (func() error, error) {
	odl, err := engine.WrapListener(rawLn, gatewayIP, engine.AcceptLoopConfig{ConnLimit: 256})
	if err != nil {
		return nil, err
	}
	go odl.ServeAcceptLoop(ctx, func(conn *engine.OrigDstConn) {
		if tcpAddr, ok := conn.Conn.LocalAddr().(*net.TCPAddr); ok {
			if addr, aok := netip.AddrFromSlice(tcpAddr.IP); !aok || addr.Unmap() != gatewayIP {
				_ = conn.Conn.Close()
				return
			}
		}
		serveProxyConn(conn.Conn, tp, conn.OrigIP.String(), conn.OrigPort, passthrough)
	})
	return odl.Close, nil
}
