package mesh

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

type Peer struct {
	Name   string `json:"name"`
	OS     string `json:"os"`
	IP     string `json:"ip"`
	Online bool   `json:"online"`
	Age    int64  `json:"age"`
	RX     uint64 `json:"rx"`
	TX     uint64 `json:"tx"`
}
type Status struct {
	IP       string           `json:"ip"`
	Port     uint16           `json:"port"`
	External []netip.AddrPort `json:"external"`
	Resolved bool             `json:"resolved"`
	Signal   string           `json:"signal"`
	Warning  string           `json:"warning"`
	Peers    []Peer           `json:"peers"`
}
type member struct {
	Peer
	latest                                announcement
	joined, lastSeen, lastRX, lastAttempt time.Time
	handshake                             bool
}
type Session struct {
	mu          sync.Mutex
	room        *Room
	settings    Settings
	platform    string
	wg          *device.Device
	bind        *udpBind
	bus         *signal
	ctx         context.Context
	cancel      context.CancelFunc
	status      Status
	peers       map[string]*member
	candidates  []netip.AddrPort
	lastPublish time.Time
	needPublish bool
}

// Start takes ownership of the virtual interface even when startup fails.
func Start(r *Room, s Settings, t tun.Device) (*Session, error) {
	return start(r, s, t, runtime.GOOS, &tls.Config{MinVersion: tls.VersionTLS12})
}
func start(r *Room, s Settings, t tun.Device, platform string, tlsConfig *tls.Config) (*Session, error) {
	if err := s.Validate(); err != nil {
		t.Close()
		return nil, err
	}
	b := &udpBind{replies: make(chan stunReply, 32)}
	wg := device.NewDevice(&hostTunnel{t, r.IP.As4()}, b, device.NewLogger(device.LogLevelSilent, ""))
	conf := fmt.Sprintf("private_key=%x\nlisten_port=%d\n", r.priv, s.Port)
	if wg.IpcSet(conf) != nil || wg.Up() != nil || b.socket.Load() == nil {
		wg.Close()
		return nil, errors.New("Не удалось открыть UDP-порт. Выберите другой порт в настройках.")
	}
	ctx, cancel := context.WithCancel(context.Background())
	session := &Session{room: r, settings: s, platform: platform, wg: wg, bind: b, bus: newSignal(), ctx: ctx, cancel: cancel, peers: map[string]*member{}}
	session.status = Status{IP: r.IP.String(), Port: uint16(b.socket.Load().LocalAddr().(*net.UDPAddr).Port), Signal: "connecting"}
	if s.Broker == "" {
		session.status.Signal = "manual"
	}
	go session.bus.run(ctx, s.Broker, r.topic, tlsConfig)
	go session.loop()
	return session, nil
}

func (s *Session) Close() {
	s.cancel()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.wg.Close()
}
func (s *Session) Done() <-chan struct{} { return s.wg.Wait() }

func (s *Session) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.status
	out.Peers = make([]Peer, 0, len(s.peers))
	for _, p := range s.peers {
		out.Peers = append(out.Peers, p.Peer)
	}
	slices.SortFunc(out.Peers, func(a, b Peer) int {
		if a.Online != b.Online {
			if a.Online {
				return -1
			}
			return 1
		}
		return strings.Compare(a.IP, b.IP)
	})
	return out
}

func (s *Session) loop() {
	defer s.cancel()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	updates := make(chan discovery, 1)
	go func() {
		for {
			result := s.room.discover(s.ctx, s.bind, s.settings)
			select {
			case updates <- result:
			case <-s.ctx.Done():
				return
			}
			select {
			case <-s.ctx.Done():
				return
			case <-time.After(18 * time.Second):
			}
		}
	}()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-s.wg.Wait():
			return
		case result := <-updates:
			s.mu.Lock()
			s.status.Resolved = true
			s.status.External = result.mapped
			if !slices.Equal(s.candidates, result.candidates) {
				s.candidates = result.candidates
				s.needPublish = true
			}
			s.publish()
			s.mu.Unlock()
		case state := <-s.bus.state:
			s.mu.Lock()
			s.status.Signal = state
			s.needPublish = true
			s.publish()
			s.mu.Unlock()
		case msg := <-s.bus.incoming:
			s.accept(msg, false)
		case <-tick.C:
			s.mu.Lock()
			s.refresh()
			s.publish()
			s.mu.Unlock()
		}
	}
}
func (s *Session) packet() []byte {
	return s.room.seal(announcement{s.room.pub, s.settings.Name, s.platform, s.candidates, time.Now().Unix()})
}
func (s *Session) Contact() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.candidates) == 0 {
		return "", errors.New("Адреса пока неизвестны. Проверьте подключение к сети.")
	}
	return contactString(s.packet()), nil
}
func (s *Session) Import(str string) error {
	data, err := readContact(str)
	if err != nil {
		return errContact
	}
	return s.accept(data, true)
}
func (s *Session) publish() {
	elapsed := time.Since(s.lastPublish)
	if s.status.Signal != "ready" || len(s.candidates) == 0 || elapsed < time.Second || (!s.needPublish && elapsed < 30*time.Second) {
		return
	}
	select {
	case s.bus.outgoing <- s.packet():
		s.lastPublish = time.Now()
		s.needPublish = false
	default:
	}
}

func (s *Session) accept(msg []byte, manual bool) error {
	now := time.Now()
	a, err := s.room.open(msg, now)
	if err != nil {
		return err
	}
	if a.Key == s.room.pub {
		return errors.New("Это адрес вашего устройства")
	}
	ip := s.room.address(a.Key)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx.Err() != nil {
		return context.Canceled
	}
	p := s.peers[a.Key]
	fresh := p == nil
	if fresh {
		if len(s.peers) >= MaxPeers {
			s.status.Warning = "В сети уже 32 устройства"
			return errors.New(s.status.Warning)
		}
		collision := ip == s.room.IP
		for _, peer := range s.peers {
			collision = collision || peer.IP == ip.String()
		}
		if collision {
			s.status.Warning = "Совпали виртуальные адреса. Создайте сеть с новым кодом."
			return errors.New(s.status.Warning)
		}
		p = &member{joined: now, Peer: Peer{IP: ip.String()}}
	} else if a.Time < p.latest.Time || (!manual && a.Time == p.latest.Time) {
		return nil
	}
	changed := !slices.Equal(p.latest.Addrs, a.Addrs)
	p.latest = a
	p.Name = a.Name
	p.OS = a.OS
	p.lastSeen = now
	if fresh || manual || changed && !p.Online {
		if err := s.connect(p); err != nil {
			return err
		}
	}
	s.peers[a.Key] = p
	if fresh {
		s.needPublish = true
	}
	return nil
}
func (s *Session) connect(p *member) error {
	var addresses []string
	for _, ep := range p.latest.Addrs {
		addresses = append(addresses, ep.String())
	}
	conf := fmt.Sprintf("public_key=%s\nreplace_allowed_ips=true\nallowed_ip=%s/32\nendpoint=%s\npersistent_keepalive_interval=12\n", p.latest.Key, p.IP, strings.Join(addresses, ","))
	if err := s.wg.IpcSet(conf); err != nil {
		return errors.New("Не удалось настроить прямое соединение")
	}
	p.lastAttempt = time.Now()
	return nil
}

// Count a peer as online only after a handshake AND recent authenticated
// inbound traffic. Broker presence alone says nothing about UDP reachability.
func (s *Session) refresh() {
	raw, err := s.wg.IpcGet()
	if err != nil {
		return
	}
	var current *member
	now := time.Now()
	for line := range strings.SplitSeq(raw, "\n") {
		field, value, _ := strings.Cut(line, "=")
		if field == "public_key" {
			current = s.peers[value]
		}
		if current == nil {
			continue
		}
		switch field {
		case "last_handshake_time_sec":
			current.handshake = value != "0"
		case "rx_bytes":
			n, _ := strconv.ParseUint(value, 10, 64)
			if n > current.RX {
				current.lastRX = now
			}
			current.RX = n
		case "tx_bytes":
			current.TX, _ = strconv.ParseUint(value, 10, 64)
		}
	}
	for key, p := range s.peers {
		p.Age = int64(now.Sub(p.joined).Seconds())
		p.Online = p.handshake && now.Sub(p.lastRX) < 40*time.Second
		if !p.Online && now.Sub(p.lastSeen) > 3*time.Minute && now.Sub(p.lastRX) > 3*time.Minute {
			s.wg.IpcSet("public_key=" + key + "\nremove=true\n")
			delete(s.peers, key)
			continue
		}
		// PersistentKeepalive resets on incoming traffic too. Send an explicit
		// heartbeat in both directions to keep idle peer status accurate.
		if p.Age%12 == 0 {
			var public device.NoisePublicKey
			hex.Decode(public[:], []byte(key))
			if remote := s.wg.LookupPeer(public); remote != nil {
				remote.SendKeepalive()
			}
		}
		if !p.Online && now.Sub(p.lastAttempt) > 20*time.Second {
			s.connect(p)
		}
	}
}
