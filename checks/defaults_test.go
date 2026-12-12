package mesh

import (
	"context"
	"crypto/tls"
	"net"
	"strings"
	"testing"
	"time"
)

// Run only on a disposable CI runner. Never log IPs or invite codes.
// Subscribe to a new, random, empty topic without publishing anything.
func TestDefaultServices(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	replies := make(chan stunReply, 8)
	go func() {
		for {
			buf := make([]byte, 1024)
			n, from, e := c.ReadFromUDPAddrPort(buf)
			if e != nil {
				return
			}
			select {
			case replies <- stunReply{from, buf[:n]}:
			case <-ctx.Done():
				return
			}
		}
	}()
	for _, server := range strings.Fields(DefaultSTUN) {
		if len(querySTUN(ctx, c, replies, []string{server})) > 0 {
			t.Logf("%s Binding Success", server)
		} else {
			t.Errorf("%s no mapping received", server)
		}
	}
	sig := newSignal()
	go sig.run(ctx, DefaultBroker, room(t, NewCode()).topic, &tls.Config{MinVersion: tls.VersionTLS12})
	select {
	case state := <-sig.state:
		if state != "ready" {
			t.Error("MQTT over TLS unavailable")
		} else {
			t.Log("MQTT over TLS subscription OK")
		}
	case <-ctx.Done():
		t.Error("MQTT timed out")
	}
}
