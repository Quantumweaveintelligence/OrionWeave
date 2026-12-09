package proxy

import (
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"sync"
)

// PinnedDNSStub is a minimal UDP DNS server that answers A/AAAA queries
// strictly from the job's pinned_dns map and returns REFUSED for all other names.
type PinnedDNSStub struct {
	pinned map[string][]netip.Addr
	pc     net.PacketConn
	wg     sync.WaitGroup
	closed chan struct{}
}

// NewPinnedDNSStub creates a local DNS stub backed only by pinnedDNS.
func NewPinnedDNSStub(pinnedDNS map[string][]string) *PinnedDNSStub {
	m := make(map[string][]netip.Addr, len(pinnedDNS))
	for host, ips := range pinnedDNS {
		lh := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
		for _, raw := range ips {
			if addr, err := NormalizeIP(raw); err == nil {
				m[lh] = append(m[lh], addr)
			}
		}
	}
	return &PinnedDNSStub{
		pinned: m,
		closed: make(chan struct{}),
	}
}

// Start binds to listenAddr (e.g. "127.0.0.1:0") and serves DNS responses.
func (s *PinnedDNSStub) Start(listenAddr string) (string, error) {
	pc, err := net.ListenPacket("udp", listenAddr)
	if err != nil {
		return "", err
	}
	s.pc = pc
	s.wg.Add(1)
	go s.serve()
	return pc.LocalAddr().String(), nil
}

func (s *PinnedDNSStub) serve() {
	defer s.wg.Done()
	buf := make([]byte, 512)
	for {
		n, addr, err := s.pc.ReadFrom(buf)
		if err != nil {
			select {
			case <-s.closed:
				return
			default:
				continue
			}
		}
		if n < 12 {
			continue
		}
		resp := s.handleQuery(buf[:n])
		if len(resp) > 0 {
			_, _ = s.pc.WriteTo(resp, addr)
		}
	}
}

func (s *PinnedDNSStub) handleQuery(pkt []byte) []byte {
	qname, qtype, qend, ok := parseDNSQuestion(pkt)
	if !ok {
		return buildDNSError(pkt, 1) // FORMERR
	}
	addrs, found := s.pinned[strings.ToLower(qname)]
	if !found {
		return buildDNSError(pkt, 5) // REFUSED
	}

	var matched []netip.Addr
	for _, a := range addrs {
		if qtype == 1 && a.Is4() {
			matched = append(matched, a)
		} else if qtype == 28 && a.Is6() {
			matched = append(matched, a)
		}
	}
	return buildDNSAnswer(pkt[:qend], qtype, matched)
}

func parseDNSQuestion(pkt []byte) (string, uint16, int, bool) {
	idx := 12
	var parts []string
	for idx < len(pkt) {
		l := int(pkt[idx])
		idx++
		if l == 0 {
			break
		}
		if idx+l > len(pkt) {
			return "", 0, 0, false
		}
		parts = append(parts, string(pkt[idx:idx+l]))
		idx += l
	}
	if idx+4 > len(pkt) {
		return "", 0, 0, false
	}
	qtype := binary.BigEndian.Uint16(pkt[idx : idx+2])
	return strings.Join(parts, "."), qtype, idx + 4, true
}

func buildDNSError(req []byte, rcode byte) []byte {
	resp := make([]byte, len(req))
	copy(resp, req)
	resp[2] = 0x81
	resp[3] = 0x80 | (rcode & 0x0f)
	binary.BigEndian.PutUint16(resp[6:8], 0)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	return resp
}

func buildDNSAnswer(headerAndQ []byte, qtype uint16, addrs []netip.Addr) []byte {
	resp := make([]byte, len(headerAndQ))
	copy(resp, headerAndQ)
	resp[2] = 0x81
	resp[3] = 0x80
	binary.BigEndian.PutUint16(resp[6:8], uint16(len(addrs))) // #nosec G115 -- capped at 65535 above
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)

	if len(addrs) > 65535 {
		addrs = addrs[:65535]
	}
	for _, a := range addrs {
		// Pointer to QNAME at offset 12 (0xC00C)
		resp = append(resp, 0xc0, 0x0c)
		var rrType [2]byte
		binary.BigEndian.PutUint16(rrType[:], qtype)
		resp = append(resp, rrType[:]...)
		resp = append(resp, 0x00, 0x01)             // Class IN
		resp = append(resp, 0x00, 0x00, 0x00, 0x3c) // TTL 60s
		b := a.AsSlice()
		if len(b) > 65535 {
			continue
		}
		var rdlen [2]byte
		binary.BigEndian.PutUint16(rdlen[:], uint16(len(b))) // #nosec G115 -- len(b) is 4 (IPv4) or 16 (IPv6), bounded above
		resp = append(resp, rdlen[:]...)
		resp = append(resp, b...)
	}
	return resp
}

// Close stops the DNS stub.
func (s *PinnedDNSStub) Close() error {
	select {
	case <-s.closed:
		return nil
	default:
		close(s.closed)
	}
	var err error
	if s.pc != nil {
		err = s.pc.Close()
	}
	s.wg.Wait()
	return err
}
