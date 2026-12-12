package mesh

import (
	"bytes"
	"golang.zx2c4.com/wireguard/tun"
)

// WireGuard checks source addresses against the peer's AllowedIPs. Also
// restrict destinations before handing packets to the OS, even on a host
// that has IP forwarding enabled for other interfaces.
type hostTunnel struct {
	tun.Device
	ip [4]byte
}

func (t *hostTunnel) Write(packets [][]byte, offset int) (int, error) {
	if offset < 0 {
		return t.Device.Write(packets, offset)
	}
	accepted := packets[:0]
	for _, packet := range packets {
		if len(packet) >= offset+20 && packet[offset]>>4 == 4 && bytes.Equal(packet[offset+16:offset+20], t.ip[:]) {
			accepted = append(accepted, packet)
		}
	}
	if len(accepted) > 0 {
		if _, err := t.Device.Write(accepted, offset); err != nil {
			return 0, err
		}
	}
	return len(packets), nil
}
