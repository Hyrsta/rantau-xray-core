package calls

import (
	"testing"
	"time"
)

// A call is known after many small packets both ways within a second, and is over after seconds without them.
func TestWhatIsACall(t *testing.T) {
	type packet struct {
		every time.Duration
		size  int
	}
	for _, c := range []struct {
		name     string
		up, down packet
		want     time.Duration // known no later than this after the first packet; 0: never
	}{
		{"voice, 20 ms", packet{20 * time.Millisecond, 172}, packet{20 * time.Millisecond, 172}, 150 * time.Millisecond},
		{"voice, 60 ms", packet{60 * time.Millisecond, 120}, packet{60 * time.Millisecond, 120}, 500 * time.Millisecond},
		{"one side is silent", packet{60 * time.Millisecond, 120}, packet{300 * time.Millisecond, 60}, 2 * time.Second},
		{"a game", packet{50 * time.Millisecond, 90}, packet{100 * time.Millisecond, 380}, time.Second},
		{"a QUIC download", packet{2 * time.Millisecond, 45}, packet{time.Millisecond, 1250}, 0},
		{"nobody answers", packet{20 * time.Millisecond, 172}, packet{0, 0}, 0},
		{"hardly anybody answers", packet{60 * time.Millisecond, 120}, packet{700 * time.Millisecond, 60}, 0},
		{"a chat", packet{time.Second, 100}, packet{time.Second, 100}, 0},
		{"a relay's check of the line", packet{200 * time.Millisecond, 60}, packet{200 * time.Millisecond, 60}, 0},
	} {
		now := start.Add(time.Hour)
		clock = func() time.Time { return now }
		seen.Store(0)
		var flow Flow
		first, known := now, time.Duration(0)
		for ms := 0; ms < 10_000 && known == 0; ms++ {
			now = first.Add(time.Duration(ms) * time.Millisecond)
			if c.up.every > 0 && ms%int(c.up.every.Milliseconds()) == 0 {
				flow.Up(c.up.size)
			}
			if c.down.every > 0 && ms%int(c.down.every.Milliseconds()) == 0 {
				flow.Down(c.down.size)
			}
			if On() {
				known = now.Sub(first)
			}
		}
		if known > c.want || known == 0 && c.want > 0 {
			t.Errorf("%s: known after %v, want %v", c.name, known, c.want)
		}
		if known > 0 {
			if now = now.Add(after - time.Millisecond); !On() {
				t.Errorf("%s: over before %v", c.name, after)
			}
			if now = now.Add(time.Millisecond); On() {
				t.Errorf("%s: still on after %v", c.name, after)
			}
		}
	}
	clock = time.Now
	seen.Store(0)
}

// One speaks for half a minute, the other only listens: voice every 20 ms one way, a sign of life every 400 ms the other.
func TestACallGoesOnWhileOneSideListens(t *testing.T) {
	now := start.Add(time.Hour)
	clock = func() time.Time { return now }
	defer func() { clock = time.Now; seen.Store(0) }()
	seen.Store(0)
	var flow Flow
	for ms := 0; ms < 60_000; ms++ {
		now = now.Add(time.Millisecond)
		up, down := 20, 400
		if ms >= 30_000 {
			up, down = down, up
		}
		if ms < 1000 {
			down = 20
		}
		if ms%up == 0 {
			flow.Up(120)
		}
		if ms%down == 0 {
			flow.Down(120)
		}
		if ms >= 1000 && !On() {
			t.Fatalf("over after %d ms, in the middle of the call", ms)
		}
	}
}

// Whoever wants to know is told when a call begins, not at every packet of it, and again for the next one.
func TestACallBeginsOnce(t *testing.T) {
	now := start.Add(time.Hour)
	clock = func() time.Time { return now }
	was, told := begun, make(chan struct{}, 100)
	defer func() { begun, clock = was, time.Now; seen.Store(0) }()
	begun = nil
	OnBegin(func() { told <- struct{}{} })
	seen.Store(0)
	var flow Flow
	call := func() {
		for range 200 {
			now = now.Add(10 * time.Millisecond)
			flow.Up(small)
			flow.Down(small)
		}
	}
	for i := range 2 {
		call()
		<-told
		time.Sleep(20 * time.Millisecond)
		if n := len(told); n != 0 {
			t.Fatalf("call %d: told %d times more", i+1, n)
		}
		now = now.Add(after)
	}
}
