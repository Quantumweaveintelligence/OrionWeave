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
		handleAcceptedConn(conn.Conn, gatewayIP, tp, conn.OrigIP.String(), conn.OrigPort, passthrough)
	})
	return odl.Close, nil
}
