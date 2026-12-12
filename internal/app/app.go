// Package app holds the private configuration and the shared UI commands.
package app

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/dartvaiderlord-code/Pirate-bay/internal/mesh"
	"golang.zx2c4.com/wireguard/tun"
)

type network struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}
type config struct {
	Seed     []byte
	Codes    map[string]string
	Networks []network
	Settings mesh.Settings
}
type request struct {
	Op       string        `json:"op"`
	ID       string        `json:"id"`
	Code     string        `json:"code"`
	Name     string        `json:"name"`
	Settings mesh.Settings `json:"settings"`
}
type response struct {
	Networks []network     `json:"networks"`
	Settings mesh.Settings `json:"settings"`
	OS       string        `json:"os"`
	Active   string        `json:"active"`
	Pending  bool          `json:"pending"`
	Status   *mesh.Status  `json:"status,omitempty"`
	Value    string        `json:"value,omitempty"`
	Route    string        `json:"route,omitempty"`
	Alert    string        `json:"alert,omitempty"`
}
type App struct {
	mu      sync.Mutex
	path    string
	config  config
	session *mesh.Session
	active  string
	pending *mesh.Room
	alert   string
}

func Open(dir, name string) (*App, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	a := &App{path: filepath.Join(dir, "bay.dat")}
	data, err := os.ReadFile(a.path)
	if errors.Is(err, os.ErrNotExist) {
		seed := make([]byte, 32)
		rand.Read(seed)
		if mesh.CleanName(name) == "" {
			name = "Моё устройство"
		}
		cfg := config{seed, map[string]string{}, []network{}, mesh.Settings{Name: name, Mode: mesh.Economy, Broker: mesh.DefaultBroker, STUN: mesh.DefaultSTUN}}
		return a, a.save(cfg)
	}
	if err != nil {
		return nil, err
	}
	data, err = unprotect(data)
	if err != nil || json.Unmarshal(data, &a.config) != nil || len(a.config.Seed) != 32 || a.config.Codes == nil {
		return nil, errors.New("Не удалось прочитать настройки устройства")
	}
	// Preserve the original 30-second policy for existing installations.
	if a.config.Settings.Mode == "" {
		a.config.Settings.Mode = mesh.Regular
	}
	return a, nil
}
func (a *App) save(c config) error {
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	data, err = protect(data)
	if err != nil {
		return err
	}
	path := a.path + ".new"
	if err := os.WriteFile(path, data, 0600); err != nil {
		return err
	}
	if err := os.Rename(path, a.path); err != nil {
		return err
	}
	a.config = c
	return nil
}

func (a *App) Stop() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.stop()
}
func (a *App) stop() {
	if a.session != nil {
		a.session.Close()
	}
	a.active = ""
	a.pending = nil
	a.session = nil
}
func (a *App) Fail(message string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.stop()
	a.alert = message
}

// The OS creates an adapter only after the user has authorized VPN access.
type Adapter func(ip netip.Addr) (tun.Device, error)

func (a *App) Activate(open Adapter) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pending == nil {
		return errors.New("Запрос на подключение отменён")
	}
	t, err := open(a.pending.IP)
	if err == nil {
		a.session, err = mesh.Start(a.pending, a.config.Settings, t)
	}
	if err != nil {
		a.stop()
		a.alert = err.Error()
		return err
	}
	a.pending = nil
	return nil
}
func Error(message string) string {
	b, _ := json.Marshal(map[string]string{"error": message})
	return string(b)
}

func (a *App) Call(raw string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	var req request
	if len(raw) > 16384 || json.Unmarshal([]byte(raw), &req) != nil {
		return Error("Ошибка запроса")
	}
	if a.session != nil {
		select {
		case <-a.session.Done():
			a.stop()
			a.alert = "Система закрыла VPN. Подключитесь заново."
		default:
		}
	}
	res := response{OS: runtime.GOOS}
	if err := a.handle(req, &res); err != nil {
		return Error(err.Error())
	}
	res.Networks = a.config.Networks
	res.Settings = a.config.Settings
	res.Active = a.active
	res.Pending = a.pending != nil
	if a.session != nil {
		status := a.session.Status()
		res.Status = &status
	}
	res.Alert = a.alert
	a.alert = ""
	b, _ := json.Marshal(res)
	return string(b)
}
func (a *App) handle(req request, res *response) error {
	idle := errors.New("Сначала отключитесь от текущей сети")
	cfg := a.config
	switch req.Op {
	case "state":
		return nil
	case "stop":
		a.stop()
		return nil
	case "save":
		if a.active != "" {
			return idle
		}
		s := req.Settings
		s.Name = mesh.CleanName(s.Name)
		s.Broker = strings.TrimSpace(s.Broker)
		s.Manual = strings.TrimSpace(s.Manual)
		s.STUN = strings.Join(strings.Fields(s.STUN), "\n")
		if err := s.Validate(); err != nil {
			return err
		}
		cfg.Settings = s
	case "create", "join":
		if a.active != "" {
			return idle
		}
		name := mesh.CleanName(req.Name)
		if name == "" {
			return errors.New("Укажите название сети до 32 символов")
		}
		code := mesh.NewCode()
		if req.Op == "join" {
			var err error
			code, err = mesh.Canonical(req.Code)
			if err != nil {
				return err
			}
		}
		hash := sha256.Sum256([]byte(code))
		id := hex.EncodeToString(hash[:10])
		res.Value = id
		if _, ok := cfg.Codes[id]; ok {
			return nil
		}
		cfg.Networks = append([]network{{id, name}}, cfg.Networks...)
		cfg.Codes = cloneCodes(cfg.Codes)
		cfg.Codes[id] = code
	case "forget":
		if a.active == req.ID {
			return idle
		}
		cfg.Networks = slices.DeleteFunc(slices.Clone(cfg.Networks), func(n network) bool { return n.ID == req.ID })
		cfg.Codes = cloneCodes(cfg.Codes)
		delete(cfg.Codes, req.ID)
	case "invite":
		if cfg.Codes[req.ID] == "" {
			return errors.New("Выберите сеть")
		}
		res.Value = cfg.Codes[req.ID]
		return nil
	case "connect":
		if a.active != "" {
			return idle
		}
		room, err := mesh.NewRoom(cfg.Codes[req.ID], cfg.Seed)
		if err != nil {
			return err
		}
		if ep, e := netip.ParseAddrPort(cfg.Settings.Manual); e == nil && room.Prefix.Contains(ep.Addr()) {
			return errors.New("Внешний адрес совпадает с подсетью VPN")
		}
		a.active = req.ID
		a.pending = room
		res.Value = room.IP.String()
		res.Route = room.Prefix.Addr().String()
		return nil
	case "mode", "search":
		if a.session == nil {
			return errors.New("Сначала подключитесь к сети")
		}
		if req.Op == "search" {
			return a.session.Search()
		}
		if req.ID == "" || cfg.Settings.Broker == "" {
			return errors.New("Укажите сервер знакомства и режим")
		}
		cfg.Settings.Mode = req.ID
		if err := cfg.Settings.Validate(); err != nil {
			return err
		}
		if err := a.save(cfg); err != nil {
			return err
		}
		a.session.SetMode(req.ID)
		return nil
	case "check", "access":
		if a.session == nil {
			return errors.New("Сначала подключитесь к сети")
		}
		if req.Op == "check" {
			return a.session.Check(req.ID)
		}
		return a.session.SetAccess(req.ID)
	case "contact", "import":
		if a.session == nil {
			return errors.New("Сначала подключитесь к сети")
		}
		if req.Op == "import" {
			return a.session.Import(req.Code)
		}
		str, err := a.session.Contact()
		res.Value = str
		return err
	default:
		return errors.New("Неизвестное действие")
	}
	return a.save(cfg)
}
func cloneCodes(codes map[string]string) map[string]string {
	out := make(map[string]string, len(codes)+1)
	for k, v := range codes {
		out[k] = v
	}
	return out
}
