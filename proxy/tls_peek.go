package proxy

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"io"
	"net"
)

// PeekClientHelloSNI reads the TLS ClientHello from conn without terminating TLS,
// returning the SNI server name (empty if omitted) and a net.Conn that replays the peeked bytes.
func PeekClientHelloSNI(conn net.Conn) (string, net.Conn, error) {
	var buf bytes.Buffer
	tee := io.TeeReader(conn, &buf)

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
