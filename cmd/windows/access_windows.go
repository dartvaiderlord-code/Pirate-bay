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

// Wintun only receives decrypted packets for this host. Scope the rule to
// this adapter, its exact address and the remote virtual subnet as well.
type accessTunnel struct {
	tun.Device
	ip     netip.Addr
	mu     sync.Mutex
	policy string
	closed bool
}

func (t *accessTunnel) SetAccess(mode string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return errors.New("Туннель остановлен")
	}
	if t.policy == mode {
		return nil
	}
	if err := accessRule(t.ip, mode); err != nil {
		t.policy = "unknown"
		return err
	}
	t.policy = mode
	return nil
}

func (t *accessTunnel) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil
	}
	t.closed = true
	var err error
	if t.policy != "system" && t.policy != "" {
		err = accessRule(t.ip, "system")
	}
	return errors.Join(err, t.Device.Close())
}

func accessRule(ip netip.Addr, mode string) error {
	if !ip.Is4() || ip.As4()[0] != 10 || ip.As4()[1] < 128 || ip.As4()[1] >= 240 {
		return errors.New("Некорректный IP интерфейса")
	}
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	protocol := "-Protocol Any"
	switch mode {
	case "system", "full":
	case "ping":
		protocol = "-Protocol ICMPv4 -IcmpType 8"
	default:
		return errors.New("Неизвестное правило доступа")
	}
	// No user-supplied text is interpolated. Also clean up a previous
	// beta's transient ICMP rule if a process exited abnormally.
	script := fmt.Sprintf(`
$ErrorActionPreference='Stop'
$env:PSModulePath="$PSHOME\Modules"
Import-Module NetSecurity
$name='PirateBayNetwork-Access-%[1]s'
foreach ($id in @($name,'PirateBayNetwork-Echo-%[1]s')) {
    $old = Get-NetFirewallRule -Name $id -PolicyStore ActiveStore -ErrorAction SilentlyContinue
    if ($old) {
        $old | Remove-NetFirewallRule -ErrorAction Stop
        if (Get-NetFirewallRule -Name $id -PolicyStore ActiveStore -ErrorAction SilentlyContinue) {
            throw 'Existing adapter rule still present'
        }
    }
}
`, ip)
	if mode != "system" {
		script += fmt.Sprintf(`New-NetFirewallRule -PolicyStore ActiveStore -Name $name -DisplayName 'PirateBay VPN peers' -Direction Inbound -Action Allow -InterfaceAlias 'PirateBay' -LocalAddress '%s' -RemoteAddress '%s' %s -Profile Any -EdgeTraversalPolicy Block | Out-Null`, ip, netip.PrefixFrom(ip, 16).Masked(), protocol)
	}
	// A final Get-NetFirewallRule for a missing legacy rule otherwise sets
	// PowerShell's exit code to 1, even after successful removal.
	script += "\nexit 0"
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
