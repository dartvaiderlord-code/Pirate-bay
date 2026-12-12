package mesh

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"
)

type signal struct {
	cancel   context.CancelFunc
	done     chan struct{}
	incoming chan []byte
	outgoing chan []byte
	state    chan string
}

func newSignal() *signal {
	return &signal{done: make(chan struct{}), incoming: make(chan []byte, 64), outgoing: make(chan []byte, 1), state: make(chan string, 1)}
}

// The broker sees only a random topic and AEAD ciphertext. No retained
// messages, stable client identifiers or VPN traffic go to it.
func (s *signal) run(ctx context.Context, server, topic string, config *tls.Config) {
	defer close(s.done)
	if server == "" {
		return
	}
	report := func(state string) {
		select {
		case s.state <- state:
		case <-ctx.Done():
		}
	}
	for ctx.Err() == nil {
		var id [9]byte
		rand.Read(id[:])
		opts := mqtt.NewClientOptions().AddBroker("ssl://" + server).SetClientID("pb-" + hex.EncodeToString(id[:])).
			SetTLSConfig(config.Clone()).SetAutoReconnect(false).SetConnectTimeout(9 * time.Second).
			SetWriteTimeout(5 * time.Second).SetKeepAlive(25 * time.Second).SetPingTimeout(8 * time.Second)
		opts.SetDefaultPublishHandler(func(_ mqtt.Client, m mqtt.Message) {
			if m.Topic() != topic || len(m.Payload()) > 2048 || m.Retained() {
				return
			}
			select {
			case s.incoming <- m.Payload():
			default:
			}
		})
		client := mqtt.NewClient(opts)
		await := func(token mqtt.Token) bool {
			select {
			case <-ctx.Done():
				return false
			case <-token.Done():
				return token.Error() == nil
			case <-time.After(12 * time.Second):
				return false
			}
		}
		if await(client.Connect()) && await(client.Subscribe(topic, 0, nil)) {
			report("ready")
			heartbeat := time.NewTicker(time.Second)
		connected:
			for client.IsConnectionOpen() {
				select {
				case <-ctx.Done():
					break connected
				case <-heartbeat.C:
				case msg := <-s.outgoing:
					if !await(client.Publish(topic, 0, false, msg)) {
						break connected
					}
				}
			}
			heartbeat.Stop()
		}
		client.Disconnect(100)
		report("failed")
		select {
		case <-ctx.Done():
			return
		case <-time.After(10 * time.Second):
		}
	}
}
