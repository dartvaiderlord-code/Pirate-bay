package main

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"

	"github.com/dartvaiderlord-code/Pirate-bay/internal/app"
	"github.com/dartvaiderlord-code/Pirate-bay/internal/mesh"
	"github.com/dartvaiderlord-code/Pirate-bay/ui"
	webview "github.com/jchv/go-webview2"
	"github.com/jchv/go-webview2/webviewloader"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

const title = "Пиратская бухта"

func openTunnel(ip netip.Addr) (tun.Device, error) {
	if wintun.Version() == "unknown" {
		return nil, errors.New("Не найден wintun.dll. Распакуйте весь ZIP в одну папку.")
	}
	tun.WintunTunnelType = "PirateBay"
	t, err := tun.CreateTUN("PirateBay", mesh.MTU)
	if err != nil {
		return nil, fmt.Errorf("Не удалось запустить Wintun. Проверьте права администратора. %w", err)
	}
	luid := winipcfg.LUID(t.(*tun.NativeTun).LUID())
	row, err := luid.IPInterface(windows.AF_INET)
	if err == nil {
		row.NLMTU = mesh.MTU
		row.DadTransmits = 0
		row.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
		err = row.Set()
	}
	if err == nil {
		err = luid.SetIPAddressesForFamily(windows.AF_INET, []netip.Prefix{netip.PrefixFrom(ip, 16)})
	}
	if err != nil {
		t.Close()
		return nil, fmt.Errorf("Не удалось назначить IP-адрес. %w", err)
	}
	return &accessTunnel{Device: t, ip: ip}, nil
}
func notify(s string) {
	windows.MessageBox(0, windows.StringToUTF16Ptr(s), windows.StringToUTF16Ptr(title), windows.MB_OK|windows.MB_ICONERROR)
}
func main() {
	runtime.LockOSThread()
	windows.SetDefaultDllDirectories(windows.LOAD_LIBRARY_SEARCH_SYSTEM32 | windows.LOAD_LIBRARY_SEARCH_APPLICATION_DIR)
	lock, err := windows.CreateMutex(nil, false, windows.StringToUTF16Ptr("Local\\PirateBayNetwork"))
	if err != nil {
		notify("Проверьте, не открыта ли уже Пиратская бухта.")
		return
	}
	defer windows.CloseHandle(lock)
	if v, err := webviewloader.GetInstalledVersion(); v == "" || err != nil {
		notify("Установите Microsoft Edge WebView2 Runtime и снова запустите приложение.")
		return
	}
	dir := filepath.Join(os.Getenv("LOCALAPPDATA"), "PirateBayNetwork")
	hostname, _ := os.Hostname()
	a, err := app.Open(dir, hostname)
	if err != nil {
		notify(err.Error())
		return
	}
	defer a.Stop()
	w := webview.NewWithOptions(webview.WebViewOptions{AutoFocus: true, DataPath: filepath.Join(dir, "WebView"), WindowOptions: webview.WindowOptions{Title: title, Width: 980, Height: 720, Center: true, IconId: 1}})
	if w == nil {
		notify("Не удалось открыть WebView2")
		return
	}
	defer w.Destroy()
	w.SetSize(390, 510, webview.HintMin)
	token := rand.Text()
	err = w.Bind("bayCall", func(secret, raw string) string {
		if secret != token {
			return app.Error("Нет доступа")
		}
		result := a.Call(raw)
		var req struct{ Op string }
		var res struct{ Pending bool }
		if json.Unmarshal([]byte(raw), &req) == nil && req.Op == "connect" && json.Unmarshal([]byte(result), &res) == nil && res.Pending {
			// Keep the message pump responsive while Wintun installs its driver.
			go a.Activate(openTunnel)
		}
		return result
	})
	if err != nil {
		notify(err.Error())
		return
	}
	w.SetHtml(ui.HTML(token))
	w.Run()
}
