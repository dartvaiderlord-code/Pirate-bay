package mesh

import (
	"context"
	"errors"
	"time"
)

const (
	Regular    = "regular"
	Economy    = "economy"
	Autonomous = "autonomous"

	// Allow concurrent joiners to finish exchanging announcements before
	// dropping the subscription. A lone client always stays discoverable.
	settleTime = 8 * time.Second
	searchTime = time.Minute
)

func validMode(mode string) bool {
	switch mode {
	case "", Regular, Economy, Autonomous:
		return true
	}
	return false
}

type brokerPolicy struct {
	mode        string
	stableSince time.Time
	searchUntil time.Time
	requested   bool
}

// A zero interval means the MQTT client must be disconnected. The caller
// evaluates this even when MQTT is down. STUN and WireGuard are independent.
func (p *brokerPolicy) interval(now time.Time, allOnline, ready bool) time.Duration {
	if !allOnline {
		p.stableSince = time.Time{}
	} else if p.stableSince.IsZero() {
		p.stableSince = now
	}
	if p.requested && ready {
		p.requested = false
		p.searchUntil = now.Add(searchTime)
	}
	if !allOnline || p.requested || now.Before(p.searchUntil) {
		return 30 * time.Second
	}
	switch p.mode {
	case Economy:
		return 5 * time.Minute
	case Autonomous:
		if now.Sub(p.stableSince) >= settleTime {
			return 0
		}
	}
	return 30 * time.Second
}

func (s *Session) allOnline() bool {
	if len(s.peers) == 0 {
		return false
	}
	for _, p := range s.peers {
		if !p.Online || p.Legacy || p.Path == "" {
			return false
		}
	}
	return true
}

// Only the session loop swaps the bus. Each run gets fresh queues, so
// callbacks from an old connection can never wake or publish on the next.
func (s *Session) syncBroker(now time.Time) {
	if s.settings.Broker == "" || s.ctx.Err() != nil {
		return
	}
	stable := !s.policy.stableSince.IsZero()
	online := s.allOnline()
	interval := s.policy.interval(now, online, s.status.Signal == "ready")
	s.status.PublishSeconds = int(interval / time.Second)
	s.status.SearchSeconds = 0
	if remaining := s.policy.searchUntil.Sub(now); remaining > 0 {
		s.status.SearchSeconds = int((remaining + time.Second - 1) / time.Second)
	}
	if interval == 0 {
		if s.bus.cancel != nil {
			s.bus.cancel()
			<-s.bus.done
			s.bus = &signal{}
		}
		s.status.Signal = "paused"
		return
	}
	if s.bus.cancel == nil {
		var ctx context.Context
		bus := newSignal()
		ctx, bus.cancel = context.WithCancel(s.ctx)
		s.bus = bus
		s.status.Signal = "connecting"
		go bus.run(ctx, s.settings.Broker, s.room.topic, s.tlsConfig)
	}
	if stable && !online {
		s.needPublish = true
	}
	if s.status.Signal != "ready" || len(s.candidates)+len(s.backup) == 0 {
		return
	}
	elapsed := now.Sub(s.lastPublish)
	if elapsed < time.Second || (!s.needPublish && elapsed < interval) {
		return
	}
	select {
	case s.bus.outgoing <- s.packet():
		s.lastPublish = now
		s.needPublish = false
	default:
	}
}

func (s *Session) notifyLoop() {
	select {
	case s.changed <- struct{}{}:
	default:
	}
}

// The app validates and persists the mode before applying it to this session.
func (s *Session) SetMode(mode string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !validMode(mode) || mode == s.policy.mode {
		return
	}
	s.policy = brokerPolicy{mode: mode}
	s.needPublish = true
	s.notifyLoop()
}

func (s *Session) Search() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.settings.Broker == "" {
		return errors.New("Поиск отключён. Укажите сервер знакомства или обменяйтесь адресами вручную.")
	}
	s.policy.requested = true
	s.needPublish = true
	s.notifyLoop()
	return nil
}
