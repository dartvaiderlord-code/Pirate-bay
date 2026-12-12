// Package mesh discovers peers and connects their layer-3 interfaces through WireGuard.
package mesh

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"golang.org/x/crypto/chacha20poly1305"
	"net/netip"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	MTU           = 1280
	MaxPeers      = 31
	DefaultBroker = "broker.emqx.io:8883"
	DefaultSTUN   = "stun.cloudflare.com:3478\nstun.l.google.com:19302"
)

var (
	encoding   = base32.StdEncoding.WithPadding(base32.NoPadding)
	errCode    = errors.New("Проверьте код приглашения. Он начинается с PB1 и содержит 32 знака после префикса.")
	errContact = errors.New("Адрес не подходит для этой сети или устарел. Запросите новый у участника.")
)

func NewCode() string {
	var secret [18]byte
	rand.Read(secret[:])
	hash := sha256.Sum256(secret[:])
	return formatCode(encoding.EncodeToString(append(secret[:], hash[:2]...)))
}
func formatCode(raw string) string {
	code := "PB1"
	for i := 0; i < len(raw); i += 4 {
		code += "-" + raw[i:i+4]
	}
	return code
}

func Canonical(code string) (string, error) {
	code = strings.Map(func(r rune) rune {
		if r == '-' || unicode.IsSpace(r) {
			return -1
		}
		return unicode.ToUpper(r)
	}, code)
	if len(code) != 35 || !strings.HasPrefix(code, "PB1") {
		return "", errCode
	}
	data, err := encoding.DecodeString(code[3:])
	if err != nil || len(data) != 20 {
		return "", errCode
	}
	checksum := sha256.Sum256(data[:18])
	if !hmac.Equal(data[18:], checksum[:2]) {
		return "", errCode
	}
	return formatCode(code[3:]), nil
}

func CleanName(s string) string {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > 32 || strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) {
		return ""
	}
	return s
}

type Room struct {
	priv    []byte
	pub     string
	topic   string
	hashKey []byte
	cipher  cipher.AEAD
	outer   cipher.AEAD
	IP      netip.Addr
	Prefix  netip.Prefix
}

func derive(key []byte, label string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("pirate-bay/v1/" + label))
	return mac.Sum(nil)
}

// Each installation uses a separate WireGuard identity in each room.
func NewRoom(code string, seed []byte) (*Room, error) {
	canonical, err := Canonical(code)
	if err != nil {
		return nil, err
	}
	if len(seed) != 32 {
		return nil, errors.New("Повреждён ключ устройства")
	}
	secret := []byte(canonical)
	key, err := ecdh.X25519().NewPrivateKey(derive(seed, canonical))
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(derive(secret, "announcements"))
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	outer, err := chacha20poly1305.NewX(derive(secret, "backup-udp-v1"))
	if err != nil {
		return nil, err
	}
	subnet := derive(secret, "subnet")
	room := &Room{outer: outer, priv: key.Bytes(), pub: hex.EncodeToString(key.PublicKey().Bytes()),
		topic: "pb/v1/" + hex.EncodeToString(derive(secret, "topic")[:20]), cipher: aead, hashKey: derive(secret, "address"),
		Prefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 128 + subnet[0]%112, 0, 0}), 16)}
	room.IP = room.address(room.pub)
	return room, nil
}
func (r *Room) address(pub string) netip.Addr {
	b := r.Prefix.Addr().As4()
	h := derive(r.hashKey, pub)
	b[2], b[3] = h[0], 1+h[1]%254
	return netip.AddrFrom4(b)
}

type announcement struct {
	Key     string           `json:"k"`
	Name    string           `json:"n"`
	OS      string           `json:"o"`
	Addrs   []netip.AddrPort `json:"a"`
	Time    int64            `json:"t"`
	Version int              `json:"v,omitempty"`
	Backup  []netip.AddrPort `json:"b,omitempty"`
}

func (r *Room) seal(a announcement) []byte {
	body, _ := json.Marshal(a)
	return r.cipher.Seal(nil, nil, body, []byte(r.topic))
}
func (r *Room) open(msg []byte, now time.Time) (announcement, error) {
	var a announcement
	if len(msg) > 2048 {
		return a, errContact
	}
	data, err := r.cipher.Open(nil, nil, msg, []byte(r.topic))
	if err != nil || json.Unmarshal(data, &a) != nil || a.Time < now.Unix()-300 || a.Time > now.Unix()+90 {
		return a, errContact
	}
	key, err := hex.DecodeString(a.Key)
	if err != nil || len(key) != 32 || hex.EncodeToString(key) != a.Key || key[31]&128 != 0 {
		return a, errContact
	}
	pub, err := ecdh.X25519().NewPublicKey(key)
	if err != nil {
		return a, errContact
	}
	priv, _ := ecdh.X25519().NewPrivateKey(r.priv)
	if _, err = priv.ECDH(pub); err != nil {
		return a, errContact
	}
	if len(a.Addrs)+len(a.Backup) == 0 || len(a.Addrs) > 8 || len(a.Backup) > 8 || CleanName(a.Name) == "" || (a.OS != "android" && a.OS != "windows") {
		return a, errContact
	}
	for _, ep := range append(a.Addrs[:len(a.Addrs):len(a.Addrs)], a.Backup...) {
		if !r.valid(ep) {
			return a, errContact
		}
	}
	return a, nil
}
func (r *Room) valid(ep netip.AddrPort) bool {
	ip := ep.Addr()
	return ip.Is4() && ip.IsGlobalUnicast() && !r.Prefix.Contains(ip) && ip.As4()[0] != 0 && ep.Port() != 0
}

func contactString(packet []byte) string {
	return "PB-A." + base64.RawURLEncoding.EncodeToString(packet)
}
func readContact(s string) ([]byte, error) {
	raw, ok := strings.CutPrefix(strings.TrimSpace(s), "PB-A.")
	if !ok || len(raw) > 3000 {
		return nil, errContact
	}
	data, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return nil, errContact
	}
	return data, nil
}
