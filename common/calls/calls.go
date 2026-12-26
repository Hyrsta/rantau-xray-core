// Package calls knows whether a call or a game goes through the tunnel: small packets both ways on one UDP flow, many a
// second. The TUN counts them (proxy/tun), so those that go direct are seen too. Nothing about where they go or what they
// carry is kept.
package calls

import (
	"sync"
	"sync/atomic"
	"time"
)

const (
	small  = 400 // bytes: voice is 60 to 250, a game's packets are little more; a video's pictures and a QUIC download's are full
	many   = 12  // packets within a second, both ways together. Voice has 16 to 50 a second each way, a silent side about 3
	each   = 2   // of them at least this many each way
	within = time.Second
	after  = 10 * time.Second // a call goes on this long after the last time that it was seen: both sides may be silent
)

var (
	seen  atomic.Int64 // when a call was seen last, in nanoseconds since start; 0: never
	start = time.Now()
	clock = time.Now // replaced by tests
	begun []func()
)

// OnBegin has f called whenever a call begins. For init functions only.
func OnBegin(f func()) { begun = append(begun, f) }

// On tells whether a call or a game is on, or was a moment ago.
func On() bool {
	at := seen.Load()
	return at != 0 && clock().Sub(start)-time.Duration(at) < after
}

// Forget makes On false until a call is seen again. For tests.
func Forget() { seen.Store(0) }

func note(now time.Time) {
	at := int64(now.Sub(start))
	if was := seen.Swap(at); was == 0 || time.Duration(at-was) >= after {
		for _, f := range begun {
			go f() // a packet is waiting
		}
	}
}

// Flow counts the small packets of one UDP flow. The zero value is ready.
type Flow struct {
	mu       sync.Mutex
	up, down int
	first    time.Time
	last     time.Time // when it was a call
}

// Up counts a packet from the device, Down one to it.
func (f *Flow) Up(size int)   { f.count(size, 1, 0) }
func (f *Flow) Down(size int) { f.count(size, 0, 1) }

func (f *Flow) count(size, up, down int) {
	if size > small {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.up, f.down = f.up+up, f.down+down
	switch f.up + f.down {
	case 1:
		f.first = clock()
	case many:
		now, need := clock(), each
		if now.Sub(f.last) < after {
			need = 1 // it is a call: one side may only listen
		}
		if now.Sub(f.first) < within && min(f.up, f.down) >= need {
			f.last = now
			note(now)
		}
		f.up, f.down = 0, 0
	}
}
