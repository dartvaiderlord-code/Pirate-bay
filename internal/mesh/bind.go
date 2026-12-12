package mesh

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"

	"golang.zx2c4.com/wireguard/conn"
)

// The same UDP mapping must be used for STUN, punching and encrypted traffic.
type udpBind struct {
	socket  atomic.Pointer[net.UDPConn]
	replies chan stunReply
}
type stunReply struct {
	from   netip.AddrPort
	packet []byte
}

func (b *udpBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{Port: int(port)})
	if err != nil {
		return nil, 0, err
	}
	if !b.socket.CompareAndSwap(nil, c) {
		c.Close()
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	receive := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		for {
			n, from, err := c.ReadFromUDPAddrPort(packets[0])
			if err != nil {
				return 0, err
			}
			p := packets[0][:n]
			if n <= 1024 && isSTUN(p) {
				select {
				case b.replies <- stunReply{from, append([]byte(nil), p...)}:
				default:
				}
				continue
			}
			sizes[0] = n
			eps[0] = &conn.StdNetEndpoint{AddrPort: from}
			return 1, nil
		}
	}
	return []conn.ReceiveFunc{receive}, c.LocalAddr().(*net.UDPAddr).AddrPort().Port(), nil
}
func (b *udpBind) Close() error {
	if c := b.socket.Swap(nil); c != nil {
		return c.Close()
	}
	return nil
}
func (b *udpBind) SetMark(uint32) error { return nil }
func (b *udpBind) BatchSize() int       { return 1 }

// First send a WireGuard initiation to each candidate. WireGuard replaces
// this endpoint with the actual source of the first authenticated response.
type candidates struct {
	*conn.StdNetEndpoint
	all []netip.AddrPort
}

func (b *udpBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	var addrs []netip.AddrPort
	for _, v := range strings.Split(s, ",") {
		ep, err := netip.ParseAddrPort(v)
		if err != nil || !ep.Addr().Is4() {
			return nil, errors.New("invalid IPv4 endpoint")
		}
		addrs = append(addrs, ep)
	}
	return &candidates{&conn.StdNetEndpoint{AddrPort: addrs[0]}, addrs}, nil
}
func (b *udpBind) Send(bufs [][]byte, endpoint conn.Endpoint) error {
	c := b.socket.Load()
	if c == nil {
		return net.ErrClosed
	}
	var dst []netip.AddrPort
	switch ep := endpoint.(type) {
	case *candidates:
		dst = ep.all
	case *conn.StdNetEndpoint:
		dst = []netip.AddrPort{ep.AddrPort}
	default:
		return conn.ErrWrongEndpointType
	}
	for _, buf := range bufs {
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
