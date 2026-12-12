package mesh

import (
	"bytes"
	"net/netip"
	"os"
	"testing"
	"time"

	mqtt "github.com/mochi-mqtt/server/v2"
	"golang.zx2c4.com/wireguard/tun/tuntest"
)

func TestPublicationIntervals(t *testing.T) {
	if (Settings{Name: "A", Mode: "invalid"}).Validate() == nil {
		t.Fatal("bad mode")
	}
	now := time.Now()
	for _, tc := range []struct {
		mode      string
		connected bool
		delay     time.Duration
	}{
		{"", true, 30 * time.Second}, {Regular, true, 30 * time.Second},
		{Economy, false, 30 * time.Second}, {Economy, true, 5 * time.Minute},
		{Autonomous, false, 30 * time.Second},
	} {
		bus := newSignal()
		bus.cancel = func() {}
		r := room(t, NewCode())
		s := &Session{ctx: t.Context(), room: r, bus: bus, settings: Settings{Broker: "test"}, policy: brokerPolicy{mode: tc.mode},
			status: Status{Signal: "ready"}, candidates: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.8:15231")},
			peers: map[string]*member{"x": {Peer: Peer{Path: "standard", Online: tc.connected}}}}
		s.syncBroker(now)
		if len(bus.outgoing) != 1 {
			t.Fatal("first publish missing")
		}
		<-bus.outgoing
		s.syncBroker(now.Add(tc.delay - time.Millisecond))
		if len(bus.outgoing) != 0 {
			t.Fatalf("%s: early publication", tc.mode)
		}
		s.syncBroker(now.Add(tc.delay))
		if len(bus.outgoing) != 1 {
			t.Fatalf("%s: no periodic publication", tc.mode)
		}
		<-bus.outgoing
		s.needPublish = true
		s.syncBroker(now.Add(tc.delay + time.Second))
		if len(bus.outgoing) != 1 {
			t.Fatal("urgent update suppressed")
		}
	}
}

func TestSearchWindow(t *testing.T) {
	now := time.Now()
	p := brokerPolicy{mode: Autonomous}
	const regular = 30 * time.Second
	if p.interval(now, false, true) != regular || p.interval(now, true, true) != regular {
		t.Fatal("premature disconnect")
	}
	now = now.Add(settleTime)
	if p.interval(now, true, true) != 0 {
		t.Fatal("stable peers did not pause")
	}
	p.requested = true
	if p.interval(now, true, false) != regular || !p.requested {
		t.Fatal("search during outage lost")
	}
	now = now.Add(time.Hour)
	if p.interval(now, true, true) != regular || p.interval(now.Add(59*time.Second), true, true) != regular || p.interval(now.Add(time.Minute), true, true) != 0 {
		t.Fatal("incorrect manual search window")
	}
	if p.interval(now.Add(2*time.Minute), false, false) != regular {
		t.Fatal("outage did not wake search")
	}
}

type brokerPair struct {
	server *mqtt.Server
	nodes  []*Session
	links  []*tuntest.ChannelTUN
}

func makePair(t *testing.T, mode string) brokerPair {
	addr, tls, srv := testBroker(t)
	pair := brokerPair{server: srv}
	code := NewCode()
	for range 2 {
		adapter := tuntest.NewChannelTUN()
		<-adapter.TUN().Events()
		s, e := start(room(t, code), Settings{Broker: addr, Name: "Test", Mode: mode}, adapter.TUN(), "windows", tls)
		must(t, e)
		t.Cleanup(s.Close)
		pair.nodes = append(pair.nodes, s)
		pair.links = append(pair.links, adapter)
	}
	return pair
}

func (pair brokerPair) ready(state string) bool {
	for _, s := range pair.nodes {
		st := s.Status()
		if st.Signal != state || len(st.Peers) != 1 || !st.Peers[0].Online {
			return false
		}
	}
	return true
}

// Opt-in wall-clock verification in addition to the fast boundary tests.
func TestEconomyFiveMinutes(t *testing.T) {
	if os.Getenv("BAY_TEST_LONG") != "1" {
		t.Skip("set BAY_TEST_LONG=1 for a full five-minute interval")
	}
	pair := makePair(t, Economy)
	waitUntil(t, func() bool { return pair.ready("ready") }, pair.nodes)
	time.Sleep(4 * time.Second)
	start := pair.server.Info.Clone().MessagesReceived
	t.Log("Initial publishes", start)
	for i := 1; i <= 10; i++ {
		time.Sleep(30 * time.Second)
		stats := pair.server.Info.Clone()
		n := stats.MessagesReceived - start
		t.Logf("After %ds: %d connected, %d extra publishes", i*30, stats.ClientsConnected, n)
		if !pair.ready("ready") || stats.ClientsConnected != 2 || (i < 10 && n != 0) || (i == 10 && n != 2) {
			t.Fatal("unexpected traffic")
		}
	}
}

func TestAutonomousBrokerLifecycle(t *testing.T) {
	t.Parallel()
	pair := makePair(t, Autonomous)
	a, b := pair.nodes[0], pair.nodes[1]
	waitUntil(t, func() bool { return pair.ready("paused") && pair.server.Info.Clone().ClientsConnected == 0 }, pair.nodes)
	pkt := tuntest.Ping(b.room.IP, a.room.IP)
	pair.links[0].Outbound <- pkt
	select {
	case got := <-pair.links[1].Inbound:
		if !bytes.Equal(pkt, got) {
			t.Fatal("damaged packet")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("P2P stopped while paused")
	}
	must(t, a.Search())
	waitUntil(t, func() bool {
		return a.Status().Signal == "ready" && a.Status().SearchSeconds > 0 && pair.server.Info.Clone().ClientsConnected == 1
	}, pair.nodes)
	if b.Status().Signal != "paused" {
		t.Fatal("unrequested broker connection")
	}
	a.SetMode(Economy)
	waitUntil(t, func() bool { return a.Status().PublishSeconds == 300 }, pair.nodes)
	a.SetMode(Regular)
	waitUntil(t, func() bool { return a.Status().PublishSeconds == 30 }, pair.nodes)
	// Losing the actual remote device must wake the paused participant.
	a.Close()
	waitUntil(t, func() bool {
		return b.Status().Signal == "ready" && !b.Status().Peers[0].Online && pair.server.Info.Clone().ClientsConnected == 1
	}, pair.nodes)
}
