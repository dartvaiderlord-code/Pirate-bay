package mesh

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	mqtt "github.com/mochi-mqtt/server/v2"
	"github.com/mochi-mqtt/server/v2/hooks/auth"
	"github.com/mochi-mqtt/server/v2/listeners"
	"github.com/pion/stun/v3"
	"golang.zx2c4.com/wireguard/tun/tuntest"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func room(t *testing.T, code string) *Room {
	seed := make([]byte, 32)
	rand.Read(seed)
	r, err := NewRoom(code, seed)
	must(t, err)
	return r
}
func TestCodeAndContact(t *testing.T) {
	code := NewCode()
	norm, err := Canonical(strings.ToLower(strings.ReplaceAll(code, "-", " ")))
	must(t, err)
	if norm != code {
		t.Fatal(norm)
	}
	if _, err := Canonical(code[:len(code)-1] + "!"); err == nil {
		t.Fatal("bad code")
	}
	r, other, outsider := room(t, code), room(t, code), room(t, NewCode())
	now := time.Now()
	a := announcement{r.pub, "Телефон", "android", []netip.AddrPort{netip.MustParseAddrPort("203.0.113.1:6000")}, now.Unix(), 0, nil}
	packet := r.seal(a)
	if bytes.Contains(packet, []byte(a.Name)) {
		t.Fatal("name leaked")
	}
	if _, err = other.open(packet, now); err != nil {
		t.Fatal(err)
	}
	if _, err = outsider.open(packet, now); err == nil {
		t.Fatal("cross-room contact")
	}
	if _, err = other.open(packet, now.Add(6*time.Minute)); err == nil {
		t.Fatal("expired")
	}
	packet[20] ^= 1
	if _, err = other.open(packet, now); err == nil {
		t.Fatal("tampered")
	}
	if r.valid(netip.AddrPortFrom(r.IP, 1234)) {
		t.Fatal("recursive route")
	}
}
func TestValidation(t *testing.T) {
	for _, s := range []Settings{{Name: " "}, {Name: "x", Broker: "user@bad:443"}, {Name: "x", STUN: "bad"}, {Name: "x", Port: 65536}, {Name: "x", Manual: "0.0.0.0:0"}} {
		if s.Validate() == nil {
			t.Fatalf("accepted %+v", s)
		}
	}
	must(t, (Settings{Name: "ПК", Broker: DefaultBroker, STUN: DefaultSTUN}).Validate())
}

func testBroker(t *testing.T) (string, *tls.Config, *mqtt.Server) {
	sample := httptest.NewTLSServer(nil)
	pool := x509.NewCertPool()
	pool.AddCert(sample.Certificate())
	sample.Close()
	srv := mqtt.New(nil)
	must(t, srv.AddHook(new(auth.AllowHook), nil))
	listener := listeners.NewTCP(listeners.Config{ID: "test", Address: "127.0.0.1:0", TLSConfig: sample.TLS})
	must(t, srv.AddListener(listener))
	must(t, srv.Serve())
	t.Cleanup(func() { srv.Close() })
	return listener.Address(), &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, srv
}
func testSTUN(t *testing.T) string {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	must(t, err)
	t.Cleanup(func() { conn.Close() })
	go func() {
		var buf [1024]byte
		for {
			n, addr, e := conn.ReadFromUDP(buf[:])
			if e != nil {
				return
			}
			req := stun.New()
			if stun.Decode(buf[:n], req) != nil {
				continue
			}
			// A response with a mismatched transaction ID must be ignored.
			wrong := stun.MustBuild(stun.TransactionID, stun.BindingSuccess, &stun.XORMappedAddress{IP: addr.IP, Port: 1})
			conn.WriteToUDP(wrong.Raw, addr)
			resp := stun.MustBuild(req, stun.BindingSuccess, &stun.XORMappedAddress{IP: addr.IP, Port: addr.Port})
			conn.WriteToUDP(resp.Raw, addr)
		}
	}()
	return conn.LocalAddr().String()
}

func waitUntil(t *testing.T, check func() bool, ss []*Session) {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); {
		if check() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	for _, s := range ss {
		t.Logf("%+v", s.Status())
	}
	t.Fatal("timeout")
}

// Real UDP, TLS MQTT, STUN and WireGuard. Only the operating system TUN
// endpoints are replaced with in-memory packet queues.
func TestThreePeers(t *testing.T) {
	addr, config, _ := testBroker(t)
	server := testSTUN(t)
	code := NewCode()
	var ss []*Session
	var tt []*tuntest.ChannelTUN
	for i, platform := range []string{"android", "windows", "android"} {
		adapter := tuntest.NewChannelTUN()
		<-adapter.TUN().Events()
		s, err := start(room(t, code), Settings{Name: []string{"Телефон", "Ноутбук", "Планшет"}[i], Broker: addr, STUN: server}, adapter.TUN(), platform, config)
		must(t, err)
		t.Cleanup(s.Close)
		ss = append(ss, s)
		tt = append(tt, adapter)
	}
	waitUntil(t, func() bool {
		for _, s := range ss {
			st := s.Status()
			if st.Signal != "ready" || len(st.Peers) != 2 || !st.Peers[0].Online || !st.Peers[1].Online || len(st.External) != 1 || st.External[0].Port() != st.Port {
				return false
			}
		}
		return true
	}, ss)
	for i, src := range ss {
		for j, dst := range ss {
			if i == j {
				continue
			}
			pkt := tuntest.Ping(dst.room.IP, src.room.IP)
			select {
			case tt[i].Outbound <- pkt:
			case <-time.After(time.Second):
				t.Fatal("TUN blocked")
			}
			select {
			case got := <-tt[j].Inbound:
				if !bytes.Equal(got, pkt) {
					t.Fatal("corrupt packet")
				}
			case <-time.After(2 * time.Second):
				t.Fatalf("no packet %d → %d", i, j)
			}
		}
	}
	// A peer cannot inject a packet with the source IP of another member.
	tt[0].Outbound <- tuntest.Ping(ss[2].room.IP, ss[1].room.IP)
	select {
	case <-tt[2].Inbound:
		t.Fatal("accepted spoofed address")
	case <-time.After(250 * time.Millisecond):
	}
}
func TestManual(t *testing.T) {
	code := NewCode()
	var ss []*Session
	for range 2 {
		adapter := tuntest.NewChannelTUN().TUN()
		<-adapter.Events()
		s, err := start(room(t, code), Settings{Name: "PC"}, adapter, "windows", nil)
		must(t, err)
		t.Cleanup(s.Close)
		ss = append(ss, s)
	}
	waitUntil(t, func() bool { return ss[0].Status().Resolved && ss[1].Status().Resolved }, ss)
	for i, s := range ss {
		str, err := s.Contact()
		must(t, err)
		must(t, ss[1-i].Import(str))
		if s.Import(str) == nil {
			t.Fatal("accepted own contact")
		}
	}
	waitUntil(t, func() bool { return ss[0].Status().Peers[0].Online && ss[1].Status().Peers[0].Online }, ss)
}

// A pair of port-restricted NATs. Device i sends to the other gateway's
// public address. The datagram arrives there with i's translated source
// only if that gateway has already seen traffic in the reverse direction.
func TestPortRestrictedNAT(t *testing.T) {
	code := NewCode()
	var ss [2]*Session
	var adapters [2]*tuntest.ChannelTUN
	var gateway [2]*net.UDPConn
	var external, internal [2]netip.AddrPort
	var opened [2]atomic.Bool
	var drops atomic.Int32
	for i := range ss {
		adapter := tuntest.NewChannelTUN()
		<-adapter.TUN().Events()
		s, err := start(room(t, code), Settings{Name: "test"}, adapter.TUN(), "android", nil)
		must(t, err)
		t.Cleanup(s.Close)
		ss[i], adapters[i] = s, adapter
		waitUntil(t, func() bool { return s.Status().Resolved }, ss[:i+1])
		s.mu.Lock()
		if len(s.candidates) == 0 {
			s.mu.Unlock()
			t.Fatal("test needs a non-loopback source address")
		}
		internal[i] = s.candidates[0]
		s.mu.Unlock()
		gate, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(internal[i].Addr(), 0)))
		must(t, err)
		t.Cleanup(func() { gate.Close() })
		gateway[i] = gate
		external[i] = gate.LocalAddr().(*net.UDPAddr).AddrPort()
	}
	for i := range ss {
		go func() {
			var packet [2048]byte
			other := 1 - i
			for {
				n, from, err := gateway[i].ReadFromUDPAddrPort(packet[:])
				if err != nil {
					return
				}
				if from != internal[other] {
					continue
				}
				opened[other].Store(true)
				if !opened[i].Load() {
					drops.Add(1)
					continue
				}
				gateway[other].WriteToUDPAddrPort(packet[:n], internal[i])
			}
		}()
	}
	for i, s := range ss {
		other := 1 - i
		offer := ss[other].room.seal(announcement{ss[other].room.pub, "NAT", "android", []netip.AddrPort{external[other]}, time.Now().Unix(), 2, nil})
		must(t, s.Import(contactString(offer)))
		if i == 0 {
			waitUntil(t, func() bool { return drops.Load() > 0 }, ss[:])
		}
	}
	waitUntil(t, func() bool { return ss[0].Status().Peers[0].Online && ss[1].Status().Peers[0].Online }, ss[:])
	for i, s := range ss {
		pkt := tuntest.Ping(ss[1-i].room.IP, s.room.IP)
		adapters[i].Outbound <- pkt
		select {
		case got := <-adapters[1-i].Inbound:
			if !bytes.Equal(got, pkt) {
				t.Fatal("packet mismatch")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("NAT dropped packet")
		}
	}
}

func TestNoForwarding(t *testing.T) {
	channel := tuntest.NewChannelTUN()
	defer channel.TUN().Close()
	local := netip.MustParseAddr("10.181.1.5")
	peer := netip.MustParseAddr("10.181.1.4")
	adapter := hostTunnel{Device: channel.TUN(), ip: local.As4()}
	// A datagram for a host behind this device must never reach the OS.
	packet := tuntest.Ping(netip.MustParseAddr("192.168.1.20"), peer)
	done := make(chan struct{})
	go func() { defer close(done); adapter.Write([][]byte{packet}, 0) }()
	select {
	case <-done:
	case <-channel.Inbound:
		t.Fatal("forwarded a packet to a LAN host")
	case <-time.After(time.Second):
		t.Fatal("write blocked")
	}
}
