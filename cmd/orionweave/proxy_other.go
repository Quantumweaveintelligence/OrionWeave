//go:build !linux

package main

import (
	"context"
	"net"
	"net/netip"

	"github.com/quantumweave/orionweave/proxy"
)

func startProxyListenerLoop(_ context.Context, rawLn net.Listener, _ netip.Addr, tp *proxy.TransparentProxy, passthrough bool) (func() error, error) {
	go func() {
		for {
			c, err := rawLn.Accept()
			if err != nil {
				return
			}
			go serveProxyConn(c, tp, "127.0.0.1", 80, passthrough)
		}
	}()
	return rawLn.Close, nil
}
