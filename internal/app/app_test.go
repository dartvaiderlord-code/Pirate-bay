package app

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPersistence(t *testing.T) {
	dir := t.TempDir()
	open := func() *App {
		a, e := Open(dir, "ПК")
		if e != nil {
			t.Fatal(e)
		}
		return a
	}
	a := open()
	call := func(req request) response {
		b, _ := json.Marshal(req)
		s := a.Call(string(b))
		var res response
		if strings.Contains(s, `"error"`) || json.Unmarshal([]byte(s), &res) != nil {
			t.Fatal(s)
		}
		return res
	}
	id := call(request{Op: "create", Name: "Корабль"}).Value
	code := call(request{Op: "invite", ID: id}).Value
	if strings.Contains(a.Call(`{"op":"state"}`), code) {
		t.Fatal("leaked invitation")
	}
	ip := call(request{Op: "connect", ID: id}).Value
	if !strings.Contains(a.Call(`{"op":"forget","id":"`+id+`"}`), "error") {
		t.Fatal("forgot active network")
	}
	a.Stop()
	a = open()
	if ip != call(request{Op: "connect", ID: id}).Value {
		t.Fatal("address changed")
	}
	call(request{Op: "stop"})
	call(request{Op: "forget", ID: id})
	a = open()
	if len(call(request{Op: "state"}).Networks) != 0 {
		t.Fatal("not forgotten")
	}
	if id != call(request{Op: "join", Name: "Моя сеть", Code: code}).Value {
		t.Fatal("wrong room")
	}
}
