package mesh

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/tuntest"
)

func discoveryPacket(ip netip.Addr, dst [4]byte) []byte {
	data := []byte(`{"magic":"easy-lan-v1","who":{"id":"test","name":"Peer"},"reply":false}`)
	p := make([]byte, 28+len(data))
	p[0], p[8], p[9] = 0x45, 64, 17
	be.PutUint16(p[2:], uint16(len(p)))
	copy(p[12:], ip.AsSlice())
	copy(p[16:], dst[:])
	be.PutUint16(p[20:], 45871)
	be.PutUint16(p[22:], 45871)
	be.PutUint16(p[24:], uint16(len(p)-20))
	copy(p[28:], data)
	be.PutUint16(p[10:], checksum(0, p[:20]))
	return p
}

func TestBroadcastLimits(t *testing.T) {
	local := netip.MustParseAddr("10.135.44.51")
	all := [4]byte{255, 255, 255, 255}
	var b broadcast
	if b.start(discoveryPacket(local, all), local.As4()) {
		t.Fatal("no active peers")
	}
	targets := [][4]byte{{10, 135, 85, 12}}
	b.targets.Store(&targets)
	for _, mutate := range []func([]byte){
		func(p []byte) { p[12] = 192 },
		func(p []byte) { p[9] = 6 },
		func(p []byte) { p[6] = 0x20 },
		func(p []byte) { p[24] = 1 },
		func(p []byte) { p[16] = 10; p[17] = 138 },
		func(p []byte) { p[16] = 224 },
		func(p []byte) { p[0] = 0x46 },
	} {
		packet := discoveryPacket(local, all)
		mutate(packet)
		if b.start(packet, local.As4()) {
			t.Fatal("repeated a nonlocal, fragmented or malformed datagram")
		}
	}
	for n := 0; n < 28; n++ {
		if b.start(make([]byte, n), local.As4()) {
			t.Fatal("short packet")
		}
	}
	// RFC 1071 example and an odd-length payload.
	if checksum(0, []byte{0, 1, 0xf2, 3, 0xf4, 0xf5, 0xf6, 0xf7}) != 0x220d || checksum(0, []byte{1, 2, 3}) != 0xfbfd {
		t.Fatal("bad checksum")
	}
}

// Real WireGuard links, one standard and one backup. Only the TUNs are fake.
func TestMixedLAN(t *testing.T) {
	t.Parallel()
	code := NewCode()
	var nodes []*Session
	var links []*tuntest.ChannelTUN
	for _, mode := range []string{"auto", "auto", "backup"} {
		dev := tuntest.NewChannelTUN()
		<-dev.TUN().Events()
		s, err := start(room(t, code), Settings{Name: "Test", Transport: mode}, dev.TUN(), "windows", nil)
		must(t, err)
		t.Cleanup(s.Close)
		nodes = append(nodes, s)
		links = append(links, dev)
	}
	waitUntil(t, func() bool {
		for _, s := range nodes {
			if !s.Status().Resolved {
				return false
			}
		}
		return true
	}, nodes)
	for i, s := range nodes {
		str, err := s.Contact()
		must(t, err)
		for j, peer := range nodes {
			if i != j {
				must(t, peer.Import(str))
			}
		}
	}
	waitUntil(t, func() bool {
		for _, s := range nodes {
			for _, p := range s.Status().Peers {
				if !p.Online {
					return false
				}
			}
		}
		return true
	}, nodes)
	first := nodes[0]
	for _, peer := range first.Status().Peers {
		if (peer.Path == "standard") != (peer.IP == nodes[1].room.IP.String()) {
			t.Fatal("wrong path")
		}
	}

	// A noisy STUN refresh must not replace a working authenticated
	// endpoint with a new, unreachable candidate.
	first.mu.Lock()
	member := first.peers[nodes[1].room.pub]
	offer, attempt := member.latest, member.lastAttempt
	first.mu.Unlock()
	offer.Time++
	offer.Addrs = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:45678")}
	must(t, first.accept(first.room.seal(offer), false))
	first.mu.Lock()
	keep := member.pendingAddresses && attempt.Equal(member.lastAttempt)
	first.mu.Unlock()
	if !keep {
		t.Fatal("working endpoint replaced")
	}
	for i, s := range nodes {
		local := s.room.IP.As4()
		for _, dst := range [][4]byte{{255, 255, 255, 255}, {local[0], local[1], 255, 255}} {
			p := discoveryPacket(s.room.IP, dst)
			links[i].Outbound <- p
			for j, other := range nodes {
				if s == other {
					continue
				}
				select {
				case got := <-links[j].Inbound:
					if len(got) != len(p) || !bytes.Equal(got[12:16], local[:]) || !bytes.Equal(got[16:20], other.room.IP.AsSlice()) || !bytes.Equal(got[20:26], p[20:26]) || !bytes.Equal(got[28:], p[28:]) {
						t.Fatal("discovery address, ports or payload changed")
					}
					if checksum(0, got[:20]) != 0 || checksum(17+uint32(len(got)-20), got[12:]) != 0 {
						t.Fatal("bad unicast checksum")
					}
				case <-time.After(3 * time.Second):
					t.Fatal("missing LAN announcement")
				}
			}
		}
		if s.Status().Broadcasts != 4 {
			t.Fatal("incorrect fanout count")
		}
	}
}
