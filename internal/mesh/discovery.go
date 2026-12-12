package mesh

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"crypto/rand"
	"encoding/binary"
)

type Settings struct {
	Mode      string `json:"mode"`
	Access    string `json:"access"`
	Transport string `json:"transport"`
	Name      string `json:"name"`
	Broker    string `json:"broker"`
	STUN      string `json:"stun"`
	Manual    string `json:"manual"`
	Port      int    `json:"port"`
}

func validServer(s string) bool {
	host, port, err := net.SplitHostPort(s)
	n, parseErr := strconv.ParseUint(port, 10, 16)
	if err != nil || parseErr != nil || n == 0 || host == "" || len(host) > 253 {
		return false
	}
	for _, r := range host {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-') {
			return false
		}
	}
	return true
}
func (s Settings) Validate() error {
	if !validMode(s.Mode) {
		return errors.New("Неизвестный режим сервера знакомства")
	}
	switch s.Access {
	case "", "full", "ping", "system":
	default:
		return errors.New("Неизвестный режим доступа")
	}
	switch s.Transport {
	case "", "auto", "standard", "backup":
	default:
		return errors.New("Неизвестный режим UDP")
	}
	if CleanName(s.Name) == "" {
		return errors.New("Введите имя устройства до 32 символов")
	}
	if s.Broker != "" && !validServer(s.Broker) {
		return errors.New("Укажите сервер знакомства в формате сервер:порт")
	}
	servers := strings.Fields(s.STUN)
	if len(servers) > 4 {
		return errors.New("Можно указать до четырёх STUN-серверов")
	}
	for _, v := range servers {
		if !validServer(v) {
			return errors.New("Каждый STUN-сервер должен иметь вид сервер:порт")
		}
	}
	if s.Port < 0 || s.Port > 65535 {
		return errors.New("Порт должен быть от 1 до 65535 или 0 для автовыбора")
	}
	if s.Manual != "" {
		ep, err := netip.ParseAddrPort(s.Manual)
		if err != nil || !ep.Addr().Is4() || !ep.Addr().IsGlobalUnicast() || ep.Port() == 0 {
			return errors.New("Укажите внешний IPv4 и порт, например 203.0.113.5:52100")
		}
	}
	return nil
}

type discovery struct {
	candidates []netip.AddrPort
	mapped     []netip.AddrPort
}

func (r *Room) discover(ctx context.Context, b *udpPath, s Settings) discovery {
	var result discovery
	c := b.socket.Load()
	if c == nil {
		return result
	}
	port := c.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	add := func(ep netip.AddrPort) {
		if r.valid(ep) && len(result.candidates) < 8 && !slices.Contains(result.candidates, ep) {
			result.candidates = append(result.candidates, ep)
		}
	}
	if s.Manual != "" {
		add(netip.MustParseAddrPort(s.Manual))
	}
	result.mapped = querySTUN(ctx, c, b.replies, strings.Fields(s.STUN))
	slices.SortFunc(result.mapped, netip.AddrPort.Compare)
	for _, addr := range result.mapped {
		add(addr)
	}
	// Ask the OS which source address it would choose, without sending data.
	// Android may hide interface enumeration from unprivileged applications.
	if route, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53}); err == nil {
		add(netip.AddrPortFrom(route.LocalAddr().(*net.UDPAddr).AddrPort().Addr(), port))
		route.Close()
	}
	addrs, _ := net.InterfaceAddrs()
	for _, addr := range addrs {
		if ip, ok := addr.(*net.IPNet); ok {
			v, _ := netip.AddrFromSlice(ip.IP)
			add(netip.AddrPortFrom(v.Unmap(), port))
		}
	}
	return result
}

type request struct {
	dst netip.AddrPort
	msg []byte
}

func querySTUN(parent context.Context, c *net.UDPConn, replies <-chan stunReply, servers []string) []netip.AddrPort {
	if len(servers) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(parent, 3200*time.Millisecond)
	defer cancel()
	resolved := make(chan request, len(servers))
	for _, server := range servers {
		go func() {
			host, p, _ := net.SplitHostPort(server)
			port, _ := strconv.Atoi(p)
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
			if err != nil || len(ips) == 0 {
				resolved <- request{}
				return
			}
			msg := bindingRequest()
			resolved <- request{netip.AddrPortFrom(ips[0].Unmap(), uint16(port)), msg}
		}()
	}
	pending := make(map[[12]byte]request)
	var mapped []netip.AddrPort
	retry := time.NewTicker(800 * time.Millisecond)
	defer retry.Stop()
	for left := len(servers); left > 0; {
		select {
		case <-ctx.Done():
			return mapped
		case req := <-resolved:
			if req.msg == nil {
				left--
				continue
			}
			pending[[12]byte(req.msg[8:])] = req
			c.WriteToUDPAddrPort(req.msg, req.dst)
		case <-retry.C:
			for _, req := range pending {
				c.WriteToUDPAddrPort(req.msg, req.dst)
			}
		case reply := <-replies:
			ep, id := mappedAddress(reply.packet)
			req, ok := pending[id]
			if !ok || req.dst != reply.from || !ep.IsValid() {
				continue
			}
			if !slices.Contains(mapped, ep) {
				mapped = append(mapped, ep)
			}
			delete(pending, id)
			left--
		}
	}
	return mapped
}

// IPv4 STUN Binding only (RFC 8489 §§5,14). Match the source and the
// unpredictable transaction ID before accepting a mapping.
const cookie uint32 = 0x2112a442

var be = binary.BigEndian

func isSTUN(p []byte) bool { return len(p) >= 20 && p[0]&0xc0 == 0 && be.Uint32(p[4:8]) == cookie }
func bindingRequest() []byte {
	msg := make([]byte, 20)
	be.PutUint16(msg, 1)
	be.PutUint32(msg[4:], cookie)
	rand.Read(msg[8:])
	return msg
}
func mappedAddress(p []byte) (mapped netip.AddrPort, id [12]byte) {
	if !isSTUN(p) || be.Uint16(p) != 0x101 || int(be.Uint16(p[2:])) != len(p)-20 {
		return
	}
	id = [12]byte(p[8:20])
	for attrs := p[20:]; len(attrs) > 0; {
		if len(attrs) < 4 {
			return netip.AddrPort{}, id
		}
		kind, size := be.Uint16(attrs), int(be.Uint16(attrs[2:]))
		n := 4 + ((size + 3) &^ 3)
		if n > len(attrs) {
			return netip.AddrPort{}, id
		}
		if (kind == 1 || kind == 0x20) && size == 8 && attrs[5] == 1 {
			port, ip := be.Uint16(attrs[6:]), be.Uint32(attrs[8:])
			if kind == 0x20 {
				port ^= uint16(cookie >> 16)
				ip ^= cookie
			}
			var buf [4]byte
			be.PutUint32(buf[:], ip)
			if port != 0 {
				mapped = netip.AddrPortFrom(netip.AddrFrom4(buf), port)
			}
			if kind == 0x20 {
				return
			}
		}
		attrs = attrs[n:]
	}
	return
}
