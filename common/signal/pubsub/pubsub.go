package pubsub

import (
	"errors"
	"sync"

	"github.com/xtls/xray-core/common/signal/done"
)

type Subscriber struct {
	buffer chan interface{}
	done   *done.Instance
	// service and name are where Close takes the subscriber off (Rantau)
	service *Service
	name    string
}

func (s *Subscriber) push(msg interface{}) {
	select {
	case s.buffer <- msg:
	default:
	}
}

func (s *Subscriber) Wait() <-chan interface{} {
	return s.buffer
}

// Close ends the subscription and takes it off its service at once. The service used to keep closed subscribers
// until a sweep every 30 s, which ran twice after each burst of DNS lookups for every resolver they used (the app
// resolver's caches subscribe each lookup): isolated wake-ups of an otherwise idle VPN (Rantau, 2026-12-09).
func (s *Subscriber) Close() error {
	err := s.done.Close()
	if s.service != nil {
		s.service.remove(s.name, s)
	}
	return err
}

func (s *Subscriber) IsClosed() bool {
	return s.done.Done()
}

type Service struct {
	sync.RWMutex
	subs map[string][]*Subscriber
}

func NewService() *Service {
	return &Service{
		subs: make(map[string][]*Subscriber),
	}
}

// remove takes sub off name's subscribers.
func (s *Service) remove(name string, sub *Subscriber) {
	s.Lock()
	defer s.Unlock()
	subs := s.subs[name]
	for i, other := range subs {
		if other == sub {
			subs = append(subs[:i], subs[i+1:]...)
			subs[len(subs):cap(subs)][0] = nil // no reference left behind in the array
			break
		}
	}
	if len(subs) == 0 {
		delete(s.subs, name)
	} else {
		s.subs[name] = subs
	}
}

// Cleanup cleans up internal caches of subscribers: closed ones, which Close now takes off itself.
// Visible for testing only.
func (s *Service) Cleanup() error {
	s.Lock()
	defer s.Unlock()

	if len(s.subs) == 0 {
		return errors.New("nothing to do")
	}

	for name, subs := range s.subs {
		newSub := make([]*Subscriber, 0, len(subs))
		for _, sub := range subs {
			if !sub.IsClosed() {
				newSub = append(newSub, sub)
			}
		}
		if len(newSub) == 0 {
			delete(s.subs, name)
		} else {
			s.subs[name] = newSub
		}
	}

	if len(s.subs) == 0 {
		s.subs = make(map[string][]*Subscriber)
	}
	return nil
}

func (s *Service) Subscribe(name string) *Subscriber {
	sub := &Subscriber{
		buffer:  make(chan interface{}, 16),
		done:    done.New(),
		service: s,
		name:    name,
	}
	s.Lock()
	s.subs[name] = append(s.subs[name], sub)
	s.Unlock()
	return sub
}

func (s *Service) Publish(name string, message interface{}) {
	s.RLock()
	defer s.RUnlock()

	for _, sub := range s.subs[name] {
		if !sub.IsClosed() {
			sub.push(message)
		}
	}
}
