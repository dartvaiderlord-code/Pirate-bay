package mesh

import (
	"bytes"
	"crypto/rand"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/tuntest"
)

func TestAutomaticFallback(t *testing.T) {
	for _, startBlocked := range []bool{true, false} {
		name := "after-connect"
		if startBlocked {
			name = "before-handshake"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			code := NewCode()
			var endpoints [2]*Session
			var adapters [2]*tuntest.ChannelTUN
			for i := range endpoints {
				a := tuntest.NewChannelTUN()
				<-a.TUN().Events()
				s, e := start(room(t, code), Settings{Name: name}, a.TUN(), "windows", nil)
				must(t, e)
				t.Cleanup(s.Close)
				adapters[i], endpoints[i] = a, s
			}
			waitUntil(t, func() bool { return endpoints[0].Status().Resolved && endpoints[1].Status().Resolved }, endpoints[:])
			var contacts [2]announcement
			for i, s := range endpoints {
				s.mu.Lock()
				data := s.packet()
				s.mu.Unlock()
				a, e := s.room.open(data, time.Now())
				must(t, e)
				if a.Addrs[0].Port() == a.Backup[0].Port() {
					t.Fatal("same NAT socket")
				}
				contacts[i] = a
			}
			// Only the standard transport crosses this gate. In the second
			// case drop one direction only, keeping authenticated RX on one side.
			addr := contacts[0].Addrs[0].Addr()
			gate, e := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(addr, 0)))
			must(t, e)
			t.Cleanup(func() { gate.Close() })
			var blocked atomic.Bool
			blocked.Store(startBlocked)
			go func() {
				var b [2048]byte
				for {
					n, from, e := gate.ReadFromUDPAddrPort(b[:])
					if e != nil {
						return
					}
					for i, a := range contacts {
						if a.Addrs[0] == from && (!blocked.Load() || (!startBlocked && i == 1)) {
							gate.WriteToUDPAddrPort(b[:n], contacts[1-i].Addrs[0])
						}
					}
				}
			}()
			for i, s := range endpoints {
				a := contacts[1-i]
				a.Addrs = []netip.AddrPort{gate.LocalAddr().(*net.UDPAddr).AddrPort()}
				must(t, s.accept(s.room.seal(a), true))
			}
			bothOnline := func(path string) bool {
				for _, s := range endpoints {
					p := s.Status().Peers[0]
					if !p.Online || p.Path != path || p.RTT < 1 {
						return false
					}
				}
				return true
			}
			if !startBlocked {
				waitUntil(t, func() bool { return bothOnline("standard") }, endpoints[:])
				blocked.Store(true)
				// A manual timeout must not cancel the current route
				// before the independent health window has expired.
				a := endpoints[0]
				must(t, a.Check(endpoints[1].room.IP.String()))
				waitUntil(t, func() bool { return !a.Status().Peers[0].Checking }, endpoints[:])
				peer := a.Status().Peers[0]
				if !peer.CheckFailed || !peer.Online || peer.Path != "standard" {
					t.Fatalf("premature failover: %+v", peer)
				}
			}
			waitUntil(t, func() bool { return bothOnline("backup") }, endpoints[:])
			for i, s := range endpoints {
				// Data and control probes use the same encrypted path, including
				// for packets filling the entire VPN MTU.
				packet := make([]byte, MTU)
				rand.Read(packet)
				copy(packet, tuntest.Ping(endpoints[1-i].room.IP, s.room.IP))
				be.PutUint16(packet[2:], MTU)
				adapters[i].Outbound <- packet
				select {
				case got := <-adapters[1-i].Inbound:
					if !bytes.Equal(packet, got) {
						t.Fatal("corrupt packet")
					}
				case <-time.After(3 * time.Second):
					t.Fatal("no data via backup")
				}
			}
		})
	}
}

func TestBackupOnly(t *testing.T) {
	t.Parallel()
	code := NewCode()
	var ss []*Session
	for _, mode := range []string{"backup", "auto"} {
		adapter := tuntest.NewChannelTUN().TUN()
		<-adapter.Events()
		s, err := start(room(t, code), Settings{Name: "Mobile", Transport: mode, STUN: testSTUN(t)}, adapter, "android", nil)
		must(t, err)
		t.Cleanup(s.Close)
		ss = append(ss, s)
	}
	waitUntil(t, func() bool { return ss[0].Status().Resolved && ss[1].Status().Resolved }, ss)
	for i, s := range ss {
		st := s.Status()
		if st.BackupPort == 0 || len(st.BackupExternal) != 1 || st.BackupExternal[0].Port() != st.BackupPort {
			t.Fatal("wrong backup STUN mapping")
		}
		if i == 0 && (st.Port != 0 || len(st.External) > 0) {
			t.Fatal("leaked standard port in backup-only mode")
		}
		c, e := s.Contact()
		must(t, e)
		must(t, ss[1-i].Import(c))
	}
	waitUntil(t, func() bool {
		for _, s := range ss {
			p := s.Status().Peers[0]
			if !p.Online || p.Path != "backup" {
				return false
			}
		}
		return true
	}, ss)
	for _, s := range ss {
		must(t, s.Check(s.Status().Peers[0].IP))
	}
	waitUntil(t, func() bool { return !ss[0].Status().Peers[0].Checking && !ss[1].Status().Peers[0].Checking }, ss)
}

func TestReachabilityRequiresRoundTrip(t *testing.T) {
	now := time.Now()
	p := &member{sent: now, addr: [4]byte{10, 201, 1, 2}, token: [16]byte{14}}
	s := &Session{peers: map[string]*member{"a": p}}
	reply := receipt{probe{p.addr, p.token, true}, now.Add(45 * time.Millisecond)}
	late := reply
	late.at = now.Add(time.Minute)
	wrong := reply
	wrong.token[0]++
	other := reply
	other.peer[3]++
	for _, m := range []receipt{late, wrong, other} {
		s.confirm(m)
		if p.Online {
			t.Fatal("false-positive RTT")
		}
	}
	s.confirm(reply)
	if !p.Online || p.RTT != 45 {
		t.Fatal("no RTT")
	}
	p.Online = false
	s.confirm(reply)
	if p.Online {
		t.Fatal("replayed reply")
	}
}
