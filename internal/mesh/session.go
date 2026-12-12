package mesh

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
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
	Name        string `json:"name"`
	OS          string `json:"os"`
	IP          string `json:"ip"`
	Online      bool   `json:"online"`
	Age         int64  `json:"age"`
	RX          uint64 `json:"rx"`
	TX          uint64 `json:"tx"`
	Path        string `json:"path"`
	RTT         int64  `json:"rtt"`
	LastReply   int64  `json:"lastReply"`
	Legacy      bool   `json:"legacy"`
	CheckFailed bool   `json:"checkFailed"`
	Checking    bool   `json:"checking"`
}
type Status struct {
	Broadcasts     uint64           `json:"broadcasts"`
	EchoRequests   uint64           `json:"echoRequests"`
	EchoReplies    uint64           `json:"echoReplies"`
	IP             string           `json:"ip"`
	Port           uint16           `json:"port"`
	External       []netip.AddrPort `json:"external"`
	BackupPort     uint16           `json:"backupPort"`
	BackupExternal []netip.AddrPort `json:"backupExternal"`
	Resolved       bool             `json:"resolved"`
	Signal         string           `json:"signal"`
	Warning        string           `json:"warning"`
	Access         string           `json:"access"`
	AccessError    string           `json:"accessError"`
	Peers          []Peer           `json:"peers"`
}
type challenge struct {
	sent  time.Time
	token [16]byte
}
type member struct {
	Peer
	addr                                  [4]byte
	latest                                announcement
	joined, lastSeen, lastRX, lastAttempt time.Time
	sent, confirmed                       time.Time
	checkingSince                         time.Time
	previous                              [2]challenge
	pendingAddresses                      bool
	token                                 [16]byte
}
type Session struct {
	mu                 sync.Mutex
	room               *Room
	settings           Settings
	platform           string
	wg                 *device.Device
	host               *hostTunnel
	bind               *udpBind
	bus                *signal
	ctx                context.Context
	cancel             context.CancelFunc
	status             Status
	peers              map[string]*member
	candidates, backup []netip.AddrPort
	lastPublish        time.Time
	needPublish        bool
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
	b := &udpBind{mode: s.Transport}
	b.plain.replies = make(chan stunReply, 32)
	b.backup.replies = make(chan stunReply, 32)
	b.backup.outer = r.outer
	host := newHost(t, r.IP)
	wg := device.NewDevice(host, b, device.NewLogger(device.LogLevelSilent, ""))
	conf := fmt.Sprintf("private_key=%x\nlisten_port=%d\n", r.priv, s.Port)
	if wg.IpcSet(conf) != nil || wg.Up() != nil || (b.plain.port() == 0 && b.backup.port() == 0) {
		wg.Close()
		return nil, errors.New("Не удалось открыть UDP-порт. Выберите другой порт в настройках.")
	}
	ctx, cancel := context.WithCancel(context.Background())
	session := &Session{room: r, settings: s, platform: platform, wg: wg, host: host, bind: b, bus: newSignal(), ctx: ctx, cancel: cancel, peers: map[string]*member{}}
	session.status = Status{IP: r.IP.String(), Port: b.plain.port(), BackupPort: b.backup.port(), Signal: "connecting"}
	if s.Broker == "" {
		session.status.Signal = "manual"
	}
	if _, ok := t.(accessController); ok {
		mode := s.Access
		if mode == "" {
			mode = "full"
		}
		session.SetAccess(mode)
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

type accessController interface{ SetAccess(string) error }

func (s *Session) SetAccess(mode string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.host.Device.(accessController)
	if !ok || s.status.Access == "busy" {
		return errors.New("Изменение правил сейчас недоступно")
	}
	if mode != "system" && mode != "ping" && mode != "full" {
		return errors.New("Неизвестный режим доступа")
	}
	s.status.Access = "busy"
	s.status.AccessError = ""
	go func() {
		err := t.SetAccess(mode)
		s.mu.Lock()
		defer s.mu.Unlock()
		if err != nil {
			s.status.Access = "error"
			s.status.AccessError = "Windows не разрешила изменить правило доступа. Проверьте права администратора и политику брандмауэра."
		} else {
			s.status.Access = mode
		}
	}()
	return nil
}
func (s *Session) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.status
	out.Broadcasts = s.host.lan.sent.Load()
	out.EchoRequests = s.host.requests.Load()
	out.EchoReplies = s.host.replies.Load()
	out.Peers = make([]Peer, 0, len(s.peers))
	for _, p := range s.peers {
		peer := p.Peer
		peer.LastReply = -1
		if !p.confirmed.IsZero() {
			peer.LastReply = int64(time.Since(p.confirmed).Seconds())
		}
		out.Peers = append(out.Peers, peer)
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

type paths struct{ plain, backup discovery }

func (s *Session) discover(updates chan<- paths) {
	settings := s.settings
	// The manual address corresponds to the user-selected port only.
	if settings.Transport != "backup" {
		settings.Manual = ""
	}
	for {
		other := make(chan discovery, 1)
		go func() { other <- s.room.discover(s.ctx, &s.bind.backup, settings) }()
		result := paths{s.room.discover(s.ctx, &s.bind.plain, s.settings), <-other}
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
}

func (s *Session) loop() {
	defer s.cancel()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	updates := make(chan paths, 1)
	go s.discover(updates)
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-s.wg.Wait():
			return
		case result := <-updates:
			s.mu.Lock()
			s.status.Resolved = true
			s.status.External = result.plain.mapped
			s.status.BackupExternal = result.backup.mapped
			if !slices.Equal(s.candidates, result.plain.candidates) || !slices.Equal(s.backup, result.backup.candidates) {
				s.candidates = result.plain.candidates
				s.backup = result.backup.candidates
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
		case reply := <-s.host.received:
			s.mu.Lock()
			s.confirm(reply)
			s.mu.Unlock()
		case <-tick.C:
			s.mu.Lock()
			s.refresh()
			s.publish()
			s.mu.Unlock()
		}
	}
}

func (s *Session) packet() []byte {
	return s.room.seal(announcement{Key: s.room.pub, Name: s.settings.Name, OS: s.platform, Addrs: s.candidates, Backup: s.backup, Time: time.Now().Unix(), Version: 2})
}
func (s *Session) Contact() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.candidates)+len(s.backup) == 0 {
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
	if s.status.Signal != "ready" || len(s.candidates)+len(s.backup) == 0 || elapsed < time.Second || (!s.needPublish && elapsed < 30*time.Second) {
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
		p = &member{joined: now, addr: ip.As4(), Peer: Peer{IP: ip.String()}}
	} else if a.Time < p.latest.Time || (!manual && a.Time == p.latest.Time) {
		return nil
	}
	changed := !slices.Equal(p.latest.Addrs, a.Addrs) || !slices.Equal(p.latest.Backup, a.Backup) || p.latest.Version != a.Version
	p.latest = a
	p.Name = a.Name
	p.OS = a.OS
	p.lastSeen = now
	p.Legacy = a.Version < 2
	// STUN candidates can disappear for a cycle or change order. Keep
	// WireGuard's authenticated endpoint while it still answers. Retain
	// the new list for fast recovery if the active mapping actually moved.
	usable := (p.Path == "standard" && len(a.Addrs) > 0) || (p.Path == "backup" && len(a.Backup) > 0)
	if changed && p.Online && !p.Legacy && usable && !manual {
		p.pendingAddresses = true
	} else if fresh || manual || changed {
		if err := s.connect(p, p.Path == "backup"); err != nil {
			return err
		}
	}
	s.peers[a.Key] = p
	if fresh {
		s.needPublish = true
	}
	return nil
}

func (s *Session) connect(p *member, preferBackup bool) error {
	p.pendingAddresses = false
	plainOK := s.bind.plain.port() != 0 && len(p.latest.Addrs) > 0
	backupOK := s.bind.backup.port() != 0 && len(p.latest.Backup) > 0
	if !plainOK && !backupOK {
		if p.Path != "" {
			s.wg.IpcSet("public_key=" + p.latest.Key + "\nremove=true\n")
		}
		p.Path = ""
		p.Online = false
		p.Checking = false
		p.confirmed = time.Time{}
		p.sent = time.Time{}
		p.token = [16]byte{}
		p.previous = [2]challenge{}
		s.updateTargets()
		return nil
	}
	path, prefix, endpoints := "standard", "", p.latest.Addrs
	if backupOK && (!plainOK || preferBackup) {
		path, prefix, endpoints = "backup", backupPrefix, p.latest.Backup
	}
	var addresses []string
	for _, ep := range endpoints {
		addresses = append(addresses, ep.String())
	}
	conf := fmt.Sprintf("public_key=%s\nreplace_allowed_ips=true\nallowed_ip=%s/32\nendpoint=%s%s\npersistent_keepalive_interval=12\n", p.latest.Key, p.IP, prefix, strings.Join(addresses, ","))
	if err := s.wg.IpcSet(conf); err != nil {
		return errors.New("Не удалось настроить прямое соединение")
	}
	if path != p.Path {
		p.previous = [2]challenge{}
		p.token = [16]byte{}
	}
	p.Path = path
	p.lastAttempt = time.Now()
	s.probe(p)
	return nil
}

// Confirm reachability only on a matching fresh response from this peer.
// Neither a handshake nor a one-way keepalive proves bidirectional delivery.
func (s *Session) probe(p *member) {
	if p.Path == "" || p.Legacy {
		return
	}
	req := probe{peer: p.addr}
	rand.Read(req.token[:])
	sent := time.Now()
	select {
	case s.host.inject <- req:
		// Do not discard a delayed valid reply when a retry is sent.
		p.previous[1] = p.previous[0]
		p.previous[0] = challenge{p.sent, p.token}
		p.token = req.token
		p.sent = sent
	default:
	}
}

func (s *Session) Check(ip string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.peers {
		if p.IP != ip {
			continue
		}
		if p.Legacy || p.Path == "" {
			return errors.New("Установите новую версию на обоих устройствах и выберите режим «Авто»")
		}
		if p.Checking {
			return nil
		}
		p.Checking = true
		p.CheckFailed = false
		p.checkingSince = time.Now()
		p.token = [16]byte{}
		p.previous = [2]challenge{}
		s.probe(p)
		return nil
	}
	return errors.New("Устройство уже отключено")
}
func (s *Session) confirm(msg receipt) {
	for _, p := range s.peers {
		if p.addr != msg.peer || msg.token == [16]byte{} {
			continue
		}
		sent := time.Time{}
		for _, c := range [3]challenge{{p.sent, p.token}, p.previous[0], p.previous[1]} {
			if msg.token == c.token {
				sent = c.sent
				break
			}
		}
		if sent.IsZero() || msg.at.Before(sent) || msg.at.Sub(sent) > 5*time.Second {
			continue
		}
		p.token = [16]byte{}
		p.previous = [2]challenge{}
		p.RTT = max(1, msg.at.Sub(sent).Milliseconds())
		p.confirmed = msg.at
		if !p.Online {
			p.Online = true
			if s.host != nil {
				s.updateTargets()
			}
		}
		p.Checking = false
		return
	}
}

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
		case "endpoint":
			path := "standard"
			if strings.HasPrefix(value, backupPrefix) {
				path = "backup"
			}
			if path != current.Path {
				// The other side has already moved to the new path. Give it a
				// full evaluation window instead of immediately switching back
				// because the old path timed out on our side too.
				current.token = [16]byte{}
				current.previous = [2]challenge{}
				current.Path = path
				current.lastAttempt = now
				s.probe(current)
			}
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
		p.Online = !p.Legacy && now.Sub(p.confirmed) < 11*time.Second
		if !p.Online && now.Sub(p.lastSeen) > 3*time.Minute && now.Sub(p.lastRX) > 3*time.Minute {
			s.wg.IpcSet("public_key=" + key + "\nremove=true\n")
			delete(s.peers, key)
			continue
		}
		if p.Path == "" {
			continue
		}
		if p.Checking && now.Sub(p.checkingSince) >= 5*time.Second {
			p.Checking = false
			p.CheckFailed = true
			// Keep the independent reachability timeout. A missed manual
			// request alone must not disrupt an active session.
		}
		if p.pendingAddresses && now.Sub(p.confirmed) >= 6*time.Second {
			s.connect(p, p.Path == "backup")
			continue
		}
		// On a new backup path an existing handshake can be in flight
		// for up to five seconds. Leave enough time for multiple retries.
		window := 8 * time.Second
		if p.Path == "backup" {
			window = 18 * time.Second
		}
		if !p.Online && now.Sub(p.lastAttempt) >= window && (!p.Legacy || now.Sub(p.lastRX) > 30*time.Second) {
			s.connect(p, p.Path != "backup")
		} else {
			// A healthy link idles for four seconds. A missing response
			// earns extra attempts before we change ports or report loss.
			interval := 4 * time.Second
			if p.token != [16]byte{} && (p.Online || p.Checking || now.Sub(p.lastAttempt) < 8*time.Second) {
				interval = 1500 * time.Millisecond
			}
			if now.Sub(p.sent) >= interval {
				s.probe(p)
			}
		}
	}
	s.updateTargets()
}
