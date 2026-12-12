package main

import (
	"encoding/binary"
	"net/netip"
	"os"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// Only run explicitly on a dedicated administrator test machine.
func TestWindowsAdapter(t *testing.T) {
	if os.Getenv("BAY_TEST_WINTUN") != "1" {
		t.Skip("requires administrator and wintun.dll beside test executable")
	}
	ip := netip.MustParseAddr("10.213.87.42")
	adapter, err := openTunnel(ip)
	if err != nil {
		t.Fatal(err)
	}
	defer adapter.Close()
	id := winipcfg.LUID(adapter.(*echoTunnel).Device.(*tun.NativeTun).LUID())
	row, err := id.IPAddress(ip)
	if err != nil {
		t.Fatal(err)
	}
	if row.OnLinkPrefixLength != 16 {
		t.Fatalf("unexpected prefix %d", row.OnLinkPrefixLength)
	}
}

// Inject a real ICMP Echo request on Wintun. Only the Windows IP stack
// may produce the reply. No application-level ICMP emulation is used.
func TestWindowsEcho(t *testing.T) {
	if os.Getenv("BAY_TEST_WINTUN") != "1" {
		t.Skip("dedicated test host only")
	}
	ip := netip.MustParseAddr("10.213.87.42")
	src := netip.MustParseAddr("10.213.141.5")
	adapter, err := openTunnel(ip)
	if err != nil {
		t.Fatal(err)
	}
	defer adapter.Close()
	rule := adapter.(*echoTunnel)
	replies := make(chan bool, 4)
	go func() {
		data := make([]byte, 65536)
		size := make([]int, 1)
		for {
			n, e := adapter.Read([][]byte{data}, size, 0)
			if e != nil {
				return
			}
			if n == 1 && size[0] >= 28 && data[9] == 1 && data[20] == 0 && netip.AddrFrom4([4]byte(data[12:16])) == ip && netip.AddrFrom4([4]byte(data[16:20])) == src {
				replies <- true
			}
		}
	}()
	ping := func() bool {
		if _, e := adapter.Write([][]byte{echoRequest(ip, src)}, 0); e != nil {
			t.Fatal(e)
		}
		select {
		case <-replies:
			return true
		case <-time.After(time.Second):
			return false
		}
	}
	before := ping()
	t.Logf("Windows replied before opting in: %t", before)
	if err = rule.SetEcho(true); err != nil {
		t.Fatal(err)
	}
	if !ping() && !ping() {
		t.Fatal("no Windows ICMP reply after enabling scoped rule")
	}
	if err = rule.SetEcho(false); err != nil {
		t.Fatal(err)
	}
	t.Logf("Windows replied after opt out: %t", ping())
}

// The in-memory TUN fixture exercises byte transport only. For the OS
// construct an IPv4/ICMP packet with RFC 1071 checksums on both headers.
func echoRequest(dst, src netip.Addr) []byte {
	checksum := func(packet []byte) uint16 {
		var sum uint32
		for len(packet) > 1 {
			sum += uint32(binary.BigEndian.Uint16(packet))
			packet = packet[2:]
		}
		for sum > 65535 {
			sum = (sum & 65535) + (sum >> 16)
		}
		return ^uint16(sum)
	}
	ip := make([]byte, 60)
	ip[0], ip[3], ip[8], ip[9] = 0x45, 60, 64, 1
	copy(ip[12:], src.AsSlice())
	copy(ip[16:], dst.AsSlice())
	binary.BigEndian.PutUint16(ip[10:], checksum(ip[:20]))
	icmp := ip[20:]
	icmp[0] = 8
	icmp[5] = 42
	icmp[7] = 1
	copy(icmp[8:], []byte("PirateBay tunnel test"))
	binary.BigEndian.PutUint16(icmp[2:], checksum(icmp))
	return ip
}
