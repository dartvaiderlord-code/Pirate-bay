package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"
)

// Only explicit user action can install this rule. The ephemeral policy
// store, interface and IP scopes keep it off other networks.
type echoTunnel struct {
	tun.Device
	ip              netip.Addr
	mu              sync.Mutex
	enabled, closed bool
}

func (t *echoTunnel) SetEcho(allow bool) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return errors.New("Туннель остановлен")
	}
	if t.enabled == allow {
		return nil
	}
	if err := echoRule(t.ip, allow); err != nil {
		return err
	}
	t.enabled = allow
	return nil
}

func (t *echoTunnel) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil
	}
	t.closed = true
	var err error
	if t.enabled {
		err = echoRule(t.ip, false)
	}
	return errors.Join(err, t.Device.Close())
}

func echoRule(ip netip.Addr, allow bool) error {
	if !ip.Is4() || ip.As4()[0] != 10 {
		return errors.New("Некорректный IP интерфейса")
	}
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	// All parameters are fixed literals or canonical netip IPv4 values.
	// No strings from the UI, peer names or server addresses enter PowerShell.
	script := fmt.Sprintf(`
$ErrorActionPreference='Stop'
$env:PSModulePath="$PSHOME\\Modules"
Import-Module NetSecurity
$name='PirateBayNetwork-Echo-%s'
Get-NetFirewallRule -Name $name -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Remove-NetFirewallRule
`, ip)
	if allow {
		script += fmt.Sprintf(`New-NetFirewallRule -PolicyStore ActiveStore -Name $name -DisplayName 'PirateBay VPN ICMPv4 Echo' -Direction Inbound -Action Allow -InterfaceAlias 'PirateBay' -LocalAddress '%s' -RemoteAddress '%s' -Protocol ICMPv4 -IcmpType 8 -Profile Any -EdgeTraversalPolicy Block | Out-Null`, ip, netip.PrefixFrom(ip, 16).Masked())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 18*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(dir, "WindowsPowerShell", "v1.0", "powershell.exe"), "-NoLogo", "-NonInteractive", "-NoProfile", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("Windows Firewall: %w %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
