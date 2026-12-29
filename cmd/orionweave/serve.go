package main

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"

	"github.com/quantumweave/orionweave/proxy"
)

type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

func acceptGatewayConn(conn net.Conn, gatewayIP netip.Addr) bool {
	if tcpAddr, ok := conn.LocalAddr().(*net.TCPAddr); ok {
		if addr, aok := netip.AddrFromSlice(tcpAddr.IP); !aok || addr.Unmap() != gatewayIP {
			_ = conn.Close()
			return false
		}
	}
	return true
}

func handleAcceptedConn(c net.Conn, gatewayIP netip.Addr, tp *proxy.TransparentProxy, origIP string, origPort int, passthrough bool) {
	if !acceptGatewayConn(c, gatewayIP) {
		return
	}
	serveProxyConn(c, tp, origIP, origPort, passthrough)
}

func serveProxyConn(c net.Conn, tp *proxy.TransparentProxy, origIP string, origPort int, passthrough bool) {
	if passthrough {
		tp.ServeTransparentTLS(c, origIP, origPort)
		return
	}
	br := bufio.NewReader(c)
	if proxy.IsTLSClientHello(br) {
		tp.ServeTransparentTLS(&bufferedConn{Conn: c, r: br}, origIP, origPort)
		return
	}
	defer c.Close()
	untrack := tp.TrackInterceptedConnection(c)
	defer untrack()
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		rec := httptest.NewRecorder()
		tp.HandleHTTP(rec, req, origIP, origPort, "")
		resp := rec.Result()
		if resp.ContentLength < 0 && len(resp.TransferEncoding) == 0 && resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotModified {
			resp.ContentLength = int64(rec.Body.Len())
		}
		if err := resp.Write(c); err != nil {
			_ = resp.Body.Close()
			return
		}
		_ = resp.Body.Close()
		if req.Close {
			return
		}
	}
}
