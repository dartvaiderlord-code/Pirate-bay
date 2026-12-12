package mesh

import (
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"

	"golang.zx2c4.com/wireguard/conn"
)

// Both transports carry complete, independently authenticated WireGuard
// datagrams. Each has its own socket and matching STUN transactions.
type udpPath struct {
	socket  atomic.Pointer[net.UDPConn]
	replies chan stunReply
	outer   cipher.AEAD
}
type udpBind struct {
	mode          string
	plain, backup udpPath
}
type stunReply struct {
	from   netip.AddrPort
	packet []byte
}

func (b *udpBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	var fns []conn.ReceiveFunc
	var primary uint16
	if b.mode != "backup" {
		fn, err := b.plain.listen(port)
		if err != nil {
			return nil, 0, err
		}
		primary = b.plain.port()
		fns = append(fns, fn)
		port = 0 // a separate NAT mapping for the secondary path
	}
	if b.mode != "standard" {
		fn, err := b.backup.listen(port)
		if err != nil {
			b.plain.close()
			return nil, 0, err
		}
		if primary == 0 {
			primary = b.backup.port()
		}
		fns = append(fns, fn)
	}
	return fns, primary, nil
}
func (p *udpPath) port() uint16 {
	if c := p.socket.Load(); c != nil {
		return c.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	}
	return 0
}
func (p *udpPath) listen(port uint16) (conn.ReceiveFunc, error) {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{Port: int(port)})
	if err != nil {
		return nil, err
	}
	// Absorb short bursts when a file transfer shares the socket with probes.
	// Accept smaller buffers on systems with lower OS limits.
	_ = c.SetReadBuffer(2 << 20)
	_ = c.SetWriteBuffer(2 << 20)
	if !p.socket.CompareAndSwap(nil, c) {
		c.Close()
		return nil, conn.ErrBindAlreadyOpen
	}
	receive := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		for {
			n, from, err := c.ReadFromUDPAddrPort(packets[0])
			if err != nil {
				return 0, err
			}
			data := packets[0][:n]
			if n <= 1024 && isSTUN(data) && be.Uint16(data) == 0x101 {
				select {
				case p.replies <- stunReply{from, append([]byte(nil), data...)}:
				default:
				}
				continue
			}
			if p.outer != nil {
				if n > 2048 || n < p.outer.NonceSize()+p.outer.Overhead()+32 {
					continue
				}
				nonce, body := data[:p.outer.NonceSize()], data[p.outer.NonceSize():]
				inner, e := p.outer.Open(body[:0], nonce, body, nil)
				if e != nil {
					continue
				}
				n = copy(data, inner)
			}
			sizes[0] = n
			eps[0] = &pathEndpoint{StdNetEndpoint: &conn.StdNetEndpoint{AddrPort: from}, backup: p.outer != nil}
			return 1, nil
		}
	}
	return receive, nil
}

func (p *udpPath) close() error {
	if c := p.socket.Swap(nil); c != nil {
		return c.Close()
	}
	return nil
}
func (b *udpBind) Close() error         { return errors.Join(b.plain.close(), b.backup.close()) }
func (b *udpBind) SetMark(uint32) error { return nil }
func (b *udpBind) BatchSize() int       { return 1 }

// Keep the path on the endpoint itself. WireGuard replaces the candidate
// list with the authenticated packet source, including its transport.
type pathEndpoint struct {
	*conn.StdNetEndpoint
	all    []netip.AddrPort
	backup bool
}

const backupPrefix = "backup@"

func (ep *pathEndpoint) DstToString() string {
	if ep.backup {
		return backupPrefix + ep.AddrPort.String()
	}
	return ep.AddrPort.String()
}
func (b *udpBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	s, backup := strings.CutPrefix(s, backupPrefix)
	var addrs []netip.AddrPort
	for _, v := range strings.Split(s, ",") {
		ep, err := netip.ParseAddrPort(v)
		if err != nil || !ep.Addr().Is4() {
			return nil, errors.New("invalid IPv4 endpoint")
		}
		addrs = append(addrs, ep)
	}
	return &pathEndpoint{&conn.StdNetEndpoint{AddrPort: addrs[0]}, addrs, backup}, nil
}
func (b *udpBind) Send(bufs [][]byte, endpoint conn.Endpoint) error {
	ep, ok := endpoint.(*pathEndpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	p := &b.plain
	if ep.backup {
		p = &b.backup
	}
	c := p.socket.Load()
	if c == nil {
		return net.ErrClosed
	}
	dst := ep.all
	if len(dst) == 0 {
		dst = []netip.AddrPort{ep.AddrPort}
	}
	for _, buf := range bufs {
		if p.outer != nil {
			nonce := make([]byte, p.outer.NonceSize(), p.outer.NonceSize()+len(buf)+p.outer.Overhead())
			rand.Read(nonce)
			buf = p.outer.Seal(nonce, nonce, buf, nil)
		}
		var last error
		sent := false
		for _, addr := range dst {
			_, last = c.WriteToUDPAddrPort(buf, addr)
			if last == nil {
				sent = true
			}
		}
		if !sent {
			return last
		}
	}
	return nil
}
