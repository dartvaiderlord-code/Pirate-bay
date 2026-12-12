package main

import (
	"net/netip"
	"os"
	"testing"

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
	id := winipcfg.LUID(adapter.(*tun.NativeTun).LUID())
	row, err := id.IPAddress(ip)
	if err != nil {
		t.Fatal(err)
	}
	if row.OnLinkPrefixLength != 16 {
		t.Fatalf("unexpected prefix %d", row.OnLinkPrefixLength)
	}
}
