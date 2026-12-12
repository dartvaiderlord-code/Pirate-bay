package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"encoding/json"
	"errors"
	"net/netip"
	"sync"

	"github.com/dartvaiderlord-code/Pirate-bay/internal/app"
	"github.com/dartvaiderlord-code/Pirate-bay/ui"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
)

var initMu sync.Mutex
var engine *app.App

//export bayNative
func bayNative(mode C.int, data *C.char, fd C.int) *C.char {
	input := C.GoString(data)
	return C.CString(invoke(int(mode), input, int(fd)))
}
func invoke(mode int, input string, fd int) string {
	if mode == 1 {
		initMu.Lock()
		defer initMu.Unlock()
		if engine == nil {
			var args struct{ Dir, Name string }
			if json.Unmarshal([]byte(input), &args) != nil || args.Dir == "" {
				return "Не найдена папка приложения"
			}
			a, err := app.Open(args.Dir, args.Name)
			if err != nil {
				return err.Error()
			}
			engine = a
		}
		return ""
	}
	if engine == nil {
		return app.Error("Откройте приложение заново")
	}
	switch mode {
	case 2:
		return ui.HTML("")
	case 3:
		consumed := false
		err := engine.Activate(func(netip.Addr) (tun.Device, error) {
			t, _, e := tun.CreateUnmonitoredTUNFromFD(fd)
			if e != nil {
				return nil, errors.New("Ошибка VPN-интерфейса Android")
			}
			consumed = true
			return t, nil
		})
		if !consumed {
			unix.Close(fd)
		}
		if err != nil {
			return err.Error()
		}
		return ""
	case 4:
		engine.Fail(input)
		return ""
	default:
		return engine.Call(input)
	}
}
func main() {}
