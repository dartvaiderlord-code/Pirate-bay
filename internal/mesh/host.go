package mesh

import (
	"bytes"
	"net/netip"
	"os"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

// Private probes are ordinary IPv4 packets routed by WireGuard using the
// same AllowedIPs and current key pair as user data. Protocol 253 is reserved
// for experiments. The OS still receives all the real ICMP Echo requests.
const probeProtocol = 253
const probeSize = 44
const probeMagic = "PBtest2"

type probe struct {
	peer  [4]byte
	token [16]byte
	reply bool
}
type receipt struct {
	probe
	at time.Time
}

func (p probe) marshal(buf []byte, local [4]byte) {
	clear(buf[:probeSize])
	buf[0], buf[3], buf[8], buf[9] = 0x45, probeSize, 1, probeProtocol
	copy(buf[12:16], local[:])
	copy(buf[16:20], p.peer[:])
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(be.Uint16(buf[i:]))
	}
	for sum > 65535 {
		sum = sum>>16 + sum&65535
	}
	be.PutUint16(buf[10:], ^uint16(sum))
	copy(buf[20:27], probeMagic)
	if p.reply {
		buf[27] = 1
	}
	copy(buf[28:44], p.token[:])
}

type frame struct {
	data [65535]byte
	n    int
	err  error
}
type hostTunnel struct {
	tun.Device
	ip          [4]byte
	inject      chan probe
	received    chan receipt
	ready, free chan *frame
	stop        chan struct{}
	once        sync.Once
}

func newHost(t tun.Device, ip netip.Addr) *hostTunnel {
	h := &hostTunnel{Device: t, ip: ip.As4(), inject: make(chan probe, 128), received: make(chan receipt, 128),
		ready: make(chan *frame, 4), free: make(chan *frame, 4), stop: make(chan struct{})}
	for range cap(h.free) {
		h.free <- new(frame)
	}
	go h.readOS()
	return h
}

// A bounded pool lets the OS reader sleep without delaying a diagnostic
// packet. Both Wintun and Android VpnService deliver individual IP packets.
func (h *hostTunnel) readOS() {
	var sizes [1]int
	var bufs [1][]byte
	for {
		var f *frame
		select {
		case <-h.stop:
			return
		case f = <-h.free:
		}
		bufs[0] = f.data[:]
		n, err := h.Device.Read(bufs[:], sizes[:], 0)
		f.err = err
		f.n = 0
		if n > 0 {
			f.n = sizes[0]
		}
		select {
		case <-h.stop:
			return
		case h.ready <- f:
		}
		if err != nil {
			return
		}
	}
}
func (h *hostTunnel) BatchSize() int { return 1 }
func (h *hostTunnel) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case <-h.stop:
		return 0, os.ErrClosed
	case p := <-h.inject:
		p.marshal(bufs[0][offset:], h.ip)
		sizes[0] = probeSize
		return 1, nil
	case f := <-h.ready:
		err := f.err
		sizes[0] = copy(bufs[0][offset:], f.data[:f.n])
		h.free <- f
		if sizes[0] == 0 {
			return 0, err
		}
		return 1, err
	}
}
func (h *hostTunnel) Close() error {
	var err error
	h.once.Do(func() { close(h.stop); err = h.Device.Close() })
	return err
}

func (h *hostTunnel) control(packet []byte) bool {
	if len(packet) != probeSize || packet[0] != 0x45 || packet[9] != probeProtocol ||
		be.Uint16(packet[2:]) != probeSize || be.Uint16(packet[6:]) != 0 || string(packet[20:27]) != probeMagic {
		return false
	}
	// Source addresses have already been checked per peer by WireGuard.
	p := probe{peer: [4]byte(packet[12:16]), token: [16]byte(packet[28:]), reply: true}
	switch packet[27] {
	case 0:
		select {
		case h.inject <- p:
		default:
		}
	case 1:
		select {
		case h.received <- receipt{p, time.Now()}:
		default:
		}
	}
	return true
}

// Reject traffic for a LAN behind the VPN host even if routing is enabled.
func (t *hostTunnel) Write(packets [][]byte, offset int) (int, error) {
	if offset < 0 {
		return t.Device.Write(packets, offset)
	}
	accepted := packets[:0]
	for _, packet := range packets {
		if len(packet) >= offset+20 && packet[offset]>>4 == 4 && bytes.Equal(packet[offset+16:offset+20], t.ip[:]) && !t.control(packet[offset:]) {
			accepted = append(accepted, packet)
		}
	}
	if len(accepted) > 0 {
		if _, err := t.Device.Write(accepted, offset); err != nil {
			return 0, err
		}
	}
	return len(packets), nil
}
