package proxy

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"time"
)

const tlsPeekTimeout = 200 * time.Millisecond

// PeekClientHelloSNI reads the TLS ClientHello from conn without terminating TLS,
// returning the SNI server name (empty if omitted) and a net.Conn that replays the peeked bytes.
// Non-TLS probes (e.g. SSLv2 0x80 or raw bytes) and short probes never stall or receive bytes back.
func PeekClientHelloSNI(conn net.Conn) (string, net.Conn, error) {
	_ = conn.SetReadDeadline(time.Now().Add(tlsPeekTimeout))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	var buf bytes.Buffer
	var first [1]byte
	n, _ := conn.Read(first[:])
	if n > 0 {
		buf.Write(first[:n])
	}
	// Only run TLS ClientHello parser on TLS Handshake records (0x16).
	if n == 0 || first[0] != 0x16 {
		return "", &prefixConn{
			Conn: conn,
			r:    io.MultiReader(bytes.NewReader(buf.Bytes()), conn),
		}, nil
	}

	tee := io.TeeReader(io.MultiReader(bytes.NewReader(first[:n]), conn), &buf)
	// Skip the already-buffered first byte from tee writes by buffering only subsequent bytes.
	buf.Reset()
	var sni string
	// Use crypto/tls Server handshake only to parse ClientHelloInfo, then abort handshake.
	tlsConn := tls.Server(&readOnlyConn{r: tee}, &tls.Config{
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			sni = chi.ServerName
			return nil, io.EOF
		},
	})
	_ = tlsConn.Handshake()

	return sni, &prefixConn{
		Conn: conn,
		r:    io.MultiReader(bytes.NewReader(buf.Bytes()), conn),
	}, nil
}

type readOnlyConn struct {
	net.Conn
	r io.Reader
}

func (c *readOnlyConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c *readOnlyConn) Write(p []byte) (int, error) { return 0, io.ErrClosedPipe }
func (c *readOnlyConn) Close() error                { return nil }

type prefixConn struct {
	net.Conn
	r io.Reader
}

func (c *prefixConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

// IsTLSClientHello peeks the first byte to detect TLS record (0x16 = Handshake).
func IsTLSClientHello(br *bufio.Reader) bool {
	b, err := br.Peek(1)
	return err == nil && len(b) == 1 && b[0] == 0x16
}
