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

func TestModePersistence(t *testing.T) {
	dir := t.TempDir()
	open := func() *App {
		a, err := Open(dir, "ПК")
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	a := open()
	if a.config.Settings.Mode != "economy" {
		t.Fatal("wrong default")
	}
	legacy := a.config
	legacy.Settings.Mode = ""
	if err := a.save(legacy); err != nil {
		t.Fatal(err)
	}
	a = open()
	if a.config.Settings.Mode != "regular" {
		t.Fatal("old installation changed mode")
	}
	cfg := a.config.Settings
	cfg.Mode = "autonomous"
	raw, _ := json.Marshal(request{Op: "save", Settings: cfg})
	a.Call(string(raw))
	if open().config.Settings.Mode != "autonomous" {
		t.Fatal("choice not persisted")
	}
	cfg.Mode = "bad"
	raw, _ = json.Marshal(request{Op: "save", Settings: cfg})
	if !strings.Contains(a.Call(string(raw)), "error") || open().config.Settings.Mode != "autonomous" {
		t.Fatal("saved invalid mode")
	}
}
