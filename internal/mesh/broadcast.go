package mesh

import "sync/atomic"
import "fmt"

// WireGuard chooses a single peer per destination. Send a local UDP
// announcement as a separate unicast to each confirmed room member. The
// destination stays the recipient's own /32, so reception requires no
// forwarding, spoofed address, shared key or special case in AllowedIPs.
type broadcast struct {
	targets atomic.Pointer[[][4]byte]
	sent    atomic.Uint64
	// Only the single WireGuard TUN reader touches the pending datagram.
	pending [][4]byte
	packet  [MTU]byte
	size    int
}

func (s *Session) updateTargets() {
	peers := make([][4]byte, 0, len(s.peers))
	for _, p := range s.peers {
		if p.Online && p.Path != "" && !p.Legacy {
			peers = append(peers, p.addr)
		}
	}
	s.host.lan.targets.Store(&peers)
}

func (b *broadcast) start(pkt []byte, local [4]byte) bool {
	if len(pkt) >= 28 && pkt[9] == 17 && be.Uint16(pkt[22:]) == 45871 {
		fmt.Println("Inbound on tun", len(pkt), "has local source", [4]byte(pkt[12:16]) == local, "dst", [4]byte(pkt[16:20]), "len", be.Uint16(pkt[24:]), "header", pkt[0])
	}
	if len(pkt) < 28 || len(pkt) > MTU || pkt[0] != 0x45 || pkt[9] != 17 ||
		be.Uint16(pkt[6:])&0xbfff != 0 || int(be.Uint16(pkt[2:])) != len(pkt) ||
		int(be.Uint16(pkt[24:])) != len(pkt)-20 || [4]byte(pkt[12:16]) != local {
		return false
	}
	dst := [4]byte(pkt[16:20])
	if dst != [4]byte{255, 255, 255, 255} && dst != [4]byte{local[0], local[1], 255, 255} {
		return false
	}
	peers := b.targets.Load()
	if peers == nil || len(*peers) == 0 {
		return false
	}
	b.size = copy(b.packet[:], pkt)
	b.pending = *peers
	return true
}

// Internet checksum including the final odd byte (RFC 1071).
func checksum(sum uint32, data []byte) uint16 {
	for len(data) >= 2 {
		sum += uint32(be.Uint16(data))
		data = data[2:]
	}
	if len(data) > 0 {
		sum += uint32(data[0]) << 8
	}
	for sum > 65535 {
		sum = (sum >> 16) + (sum & 65535)
	}
	return ^uint16(sum)
}

func (b *broadcast) next(out []byte) int {
	dst := b.pending[0]
	b.pending = b.pending[1:]
	p := out[:b.size]
	copy(p, b.packet[:])
	copy(p[16:20], dst[:])
	clear(p[10:12])
	be.PutUint16(p[10:], checksum(0, p[:20]))
	clear(p[26:28])
	sum := checksum(17+uint32(len(p)-20), p[12:])
	if sum == 0 {
		sum = 0xffff
	}
	be.PutUint16(p[26:], sum)
	b.sent.Add(1)
	return len(p)
}
