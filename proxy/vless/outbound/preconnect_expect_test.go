package outbound

import (
	"context"
	"errors"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/transport/internet/stat"
)

const (
	testRTT  = 100 * time.Millisecond
	testDial = 2 * testRTT // TCP, then REALITY
)

// expectPool is a pool whose dials take testDial, unless the test decides otherwise for one of them (by its number,
// from 0), after a first dial has landed, been used and the reserve closed: the state on a page's first lookup.
type expectPool struct {
	*preconnectPool
	mu     sync.Mutex
	dials  int
	conns  []*trackedConn
	decide map[int]func(context.Context) error
}

func newExpectPool(t *testing.T) *expectPool {
	p := &expectPool{decide: map[int]func(context.Context) error{}}
	p.preconnectPool = newPreconnectPool(2, p.connect)
	t.Cleanup(p.Close)
	return p
}

func (p *expectPool) connect(ctx context.Context) (stat.Connection, error) {
	p.mu.Lock()
	n, conn := p.dials, &trackedConn{}
	p.dials++
	p.mu.Unlock()
	if f := p.decide[n]; f != nil {
		if err := f(ctx); err != nil {
			return nil, err
		}
	} else {
		select {
		case <-time.After(testDial):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	p.mu.Lock()
	p.conns = append(p.conns, conn)
	p.mu.Unlock()
	return conn, nil
}

func (p *expectPool) dialed() int { p.mu.Lock(); defer p.mu.Unlock(); return p.dials }

// request does what Process does; it returns how long the connection took.
func (p *expectPool) request(ctx context.Context) (time.Duration, error) {
	began := time.Now()
	if conn := p.Take(); conn != nil {
		return time.Since(began), nil
	}
	_, err := p.Dial(ctx, p.connect)
	return time.Since(began), err
}

// learn lets one request through and the spares it caused expire.
func (p *expectPool) learn(t *testing.T) {
	t.Helper()
	if took, err := p.request(context.Background()); err != nil || took != testDial {
		t.Fatal("the first request", took, err)
	}
	time.Sleep(time.Minute)
	synctest.Wait()
	if r, f, w := p.counts(); r+f+w != 0 {
		t.Fatal("not at rest", r, f, w)
	}
	p.mu.Lock()
	p.dials, p.conns = 0, nil
	p.mu.Unlock()
}

// page asks for n names at once and makes each request when its answer is there; it returns the longest wait for a
// connection.
func (p *expectPool) page(t *testing.T, n int, announced bool) (longest time.Duration) {
	t.Helper()
	if announced {
		for range n {
			p.Expect()
		}
	}
	time.Sleep(testRTT)
	var wg sync.WaitGroup
	var most atomic.Int64
	for range n {
		wg.Go(func() {
			took, err := p.request(context.Background())
			if err != nil {
				t.Error(err)
			}
			for old := most.Load(); int64(took) > old && !most.CompareAndSwap(old, int64(took)); old = most.Load() {
			}
		})
	}
	wg.Wait()
	return time.Duration(most.Load())
}

// The point of it: a new name's connection is a round trip further when its request comes, and no more are opened.
func TestPreconnectExpectedRequestsWaitARoundTripLess(t *testing.T) {
	for _, n := range []int{1, 2, 3, 8} {
		synctest.Test(t, func(t *testing.T) {
			dials, waits := map[bool]int{}, map[bool]time.Duration{}
			for _, announced := range []bool{false, true} {
				p := newExpectPool(t)
				p.learn(t)
				waits[announced] = p.page(t, n, announced)
				time.Sleep(time.Second)
				synctest.Wait()
				if r, f, w := p.counts(); r != 2 || f != 0 || w != 0 || len(p.expected) != 0 {
					t.Errorf("%d names, announced %v: %d ready, %d in flight, %d waiting, %d expected", n, announced, r, f, w, len(p.expected))
				}
				dials[announced] = p.dialed()
				p.Close()
			}
			t.Logf("%d names at once: %v -> %v, dials %d -> %d", n, waits[false], waits[true], dials[false], dials[true])
			if waits[false] != testDial || waits[true] != testDial-testRTT {
				t.Errorf("%d names: waited %v without, %v with the announcement", n, waits[false], waits[true])
			}
			if dials[true] > dials[false] {
				t.Errorf("%d names: %d dials, %d without the announcement", n, dials[true], dials[false])
			}
		})
	}
}

// Spares that are there serve the announced requests first; only the others are dialed for.
func TestPreconnectExpectCountsTheReserve(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newExpectPool(t)
		p.learn(t)
		p.request(context.Background()) // leaves two spares
		time.Sleep(time.Second)
		before := p.dialed()
		p.Expect()
		p.Expect()
		synctest.Wait()
		if n := p.dialed() - before; n != 0 {
			t.Fatalf("%d dials for two requests that have a spare each", n)
		}
		p.Expect()
		synctest.Wait()
		if n := p.dialed() - before; n != 1 {
			t.Fatalf("%d dials for a third", n)
		}
	})
}

// At most preconnectBurstMax are dialed for; a lookup that leads to nothing leaves a spare with a spare's lifetime,
// which nothing replaces.
func TestPreconnectExpectedRequestThatNeverComes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newExpectPool(t)
		p.learn(t)
		for range 50 {
			p.Expect()
		}
		synctest.Wait()
		if n := p.dialed(); n != preconnectBurstMax {
			t.Fatalf("%d dials", n)
		}
		time.Sleep(preconnectExpectFor + time.Millisecond)
		if _, err := p.request(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(p.expected) != 0 {
			t.Fatal("still expected", len(p.expected))
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if r, f, w := p.counts(); r+f+w != 0 || p.dialed() != preconnectBurstMax {
			t.Fatalf("%d ready, %d in flight, %d waiting, %d dials", r, f, w, p.dialed())
		}
	})
}

// The dial that was started for a request is stuck (its SYN was lost): the request makes its own once it is late.
func TestPreconnectExpectedDialStuck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newExpectPool(t)
		p.learn(t)
		stuck := func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
		p.decide[0], p.decide[1], p.decide[2] = stuck, stuck, stuck // the reserve's own two as well
		p.Expect()
		time.Sleep(testRTT)
		took, err := p.request(context.Background())
		if want := testDial/4 + testDial + testRTT; err != nil || took != want {
			t.Fatalf("%v, %v; want %v", took, err, want)
		}
		if p.dialTime != testDial { // the time it held on is no part of its dial
			t.Fatal("a dial is taken to need", p.dialTime)
		}
	})
}

// The dial that was started for a request fails, and so do the reserve's two that could have stood in for it: the
// request makes its own at that moment, not when the dial would have been late.
func TestPreconnectExpectedDialFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newExpectPool(t)
		p.learn(t)
		fails := func(context.Context) error { time.Sleep(testDial * 6 / 10); return errors.New("reset") }
		p.decide[0], p.decide[1], p.decide[2] = fails, fails, fails
		p.Expect()
		time.Sleep(testRTT)
		took, err := p.request(context.Background())
		if want := testDial*6/10 + testDial; err != nil || took != want {
			t.Fatalf("%v, %v; want %v", took, err, want)
		}
	})
}

// Before a dial has landed on this network, and after a change of it, there is no telling when one is late: the request
// dials at once.
func TestPreconnectExpectedOnAnUnknownNetwork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newExpectPool(t)
		stuck := func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
		p.decide[0], p.decide[1] = stuck, stuck
		p.Expect()
		time.Sleep(testRTT)
		if took, err := p.request(context.Background()); err != nil || took != testDial {
			t.Fatal(took, err)
		}
	})
	synctest.Test(t, func(t *testing.T) {
		p := newExpectPool(t)
		p.learn(t)
		p.decide[0] = func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
		p.Expect()
		time.Sleep(testRTT)
		done := make(chan time.Duration)
		go func() { took, _ := p.request(context.Background()); done <- took }()
		time.Sleep(10 * time.Millisecond)
		p.drop() // it holds on for a dial through the old network
		if took := <-done; took != 10*time.Millisecond+testDial {
			t.Fatal(took)
		}
		if len(p.expected) != 0 {
			t.Fatal("the old network's requests are still expected")
		}
		time.Sleep(time.Minute)
	})
	synctest.Test(t, func(t *testing.T) { // what a dial took on the old network says nothing about the new one
		p := newExpectPool(t)
		p.learn(t)
		p.drop()
		for i := range 3 { // more than the reserve refills beside the request
			p.decide[i] = func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
		}
		for range 3 {
			p.Expect()
		}
		time.Sleep(testRTT)
		if took, err := p.request(context.Background()); err != nil || took != testDial {
			t.Fatal(took, err)
		}
	})
}

// Nothing is dialed for lookups while dials fail (the back-off) or after the outbound closed, and a request that holds
// on when it closes ends then, without a dial.
func TestPreconnectExpectKeepsTheReservesLimits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newExpectPool(t)
		p.learn(t)
		p.decide[0] = func(context.Context) error { return errors.New("offline") }
		p.Expect()
		synctest.Wait()
		p.Expect()
		synctest.Wait()
		if n := p.dialed(); n != 1 {
			t.Fatalf("%d dials during the back-off", n)
		}
		time.Sleep(5 * time.Second)
		p.Expect()
		time.Sleep(testRTT)
		done := make(chan error)
		go func() { _, err := p.request(context.Background()); done <- err }()
		synctest.Wait()
		before := p.dialed()
		p.Close()
		if err := <-done; !errors.Is(err, errPreconnectClosed) {
			t.Fatal(err)
		}
		p.Expect()
		time.Sleep(time.Second)
		synctest.Wait()
		if n := p.dialed(); n != before {
			t.Fatalf("%d dials after Close", n-before)
		}
	})
}

// A request that ends while it holds on takes nothing and dials nothing; its connection is the reserve's.
func TestPreconnectExpectedRequestEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newExpectPool(t)
		p.learn(t)
		p.Expect()
		time.Sleep(testRTT)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
		defer cancel()
		if _, err := p.request(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if r, f, w := p.counts(); r != 3 || f != 0 || w != 0 || p.dialed() != 3 {
			t.Fatalf("%d ready, %d in flight, %d waiting, %d dials", r, f, w, p.dialed())
		}
	})
}

// Lookups, requests that come or do not, slow and failing dials, requests that end and network changes, all at once:
// every request ends, and every connection is with a request or closed.
func TestPreconnectExpectAccounts(t *testing.T) {
	for seed := range uint64(40) {
		synctest.Test(t, func(t *testing.T) {
			r := rand.New(rand.NewPCG(seed, 7))
			p := newExpectPool(t)
			for i := range 2000 {
				switch d := time.Duration(r.IntN(400)) * time.Millisecond; r.IntN(10) {
				case 0:
					p.decide[i] = func(context.Context) error { time.Sleep(d); return errors.New("reset") }
				case 1:
					p.decide[i] = func(ctx context.Context) error {
						select {
						case <-time.After(5 * d):
							return nil
						case <-ctx.Done():
							return ctx.Err()
						}
					}
				}
			}
			var mu sync.Mutex
			taken := map[stat.Connection]int{}
			var wg sync.WaitGroup
			for range 150 {
				if r.IntN(4) > 0 {
					p.Expect()
				}
				if after, limit := time.Duration(r.IntN(300))*time.Millisecond, time.Duration(20+r.IntN(4000))*time.Millisecond; r.IntN(5) > 0 {
					wg.Go(func() {
						time.Sleep(after)
						ctx, cancel := context.WithTimeout(context.Background(), limit)
						defer cancel()
						conn := p.Take()
						if conn == nil {
							var err error
							if conn, err = p.Dial(ctx, p.connect); err != nil {
								return
							}
						}
						mu.Lock()
						taken[conn]++
						mu.Unlock()
					})
				}
				if r.IntN(30) == 0 {
					p.drop()
				}
				time.Sleep(time.Duration(r.IntN(60)) * time.Millisecond)
			}
			wg.Wait()
			time.Sleep(time.Minute)
			synctest.Wait()
			if rd, f, w := p.counts(); rd+f+w != 0 {
				t.Errorf("seed %d: %d ready, %d in flight, %d waiting a minute later", seed, rd, f, w)
			}
			p.mu.Lock()
			defer p.mu.Unlock()
			for _, conn := range p.conns {
				if n, closed := taken[conn], conn.closed.Load(); n > 1 || n == 1 && closed != 0 || n == 0 && closed == 0 {
					t.Errorf("seed %d: a connection taken %d times and closed %d times", seed, n, closed)
				}
			}
			if t.Failed() {
				return
			}
			if len(taken) < 60 {
				t.Errorf("seed %d: only %d requests were served", seed, len(taken))
			}
		})
	}
}

// Close at any moment of all that: it returns, every request ends, no connection is left open and none is made later.
func TestPreconnectCloseAmongExpectedRequests(t *testing.T) {
	for seed := range uint64(400) {
		synctest.Test(t, func(t *testing.T) {
			r := rand.New(rand.NewPCG(seed, 9))
			p := newExpectPool(t)
			p.learn(t)
			for i := range 200 {
				if r.IntN(3) == 0 {
					d, fails := time.Duration(r.IntN(8))*testRTT/2, r.IntN(2) == 0
					p.decide[i] = func(ctx context.Context) error {
						select {
						case <-time.After(d):
						case <-ctx.Done():
							return ctx.Err()
						}
						if fails {
							return errors.New("reset")
						}
						return nil
					}
				}
			}
			var mu sync.Mutex
			taken := map[stat.Connection]bool{}
			var wg sync.WaitGroup
			for range 12 {
				p.Expect()
				after := time.Duration(r.IntN(6)) * testRTT / 2
				wg.Go(func() {
					time.Sleep(after)
					conn := p.Take()
					if conn == nil {
						conn, _ = p.Dial(context.Background(), p.connect)
					}
					if conn != nil {
						mu.Lock()
						taken[conn] = true
						mu.Unlock()
					}
				})
			}
			time.Sleep(time.Duration(r.IntN(16)) * testRTT / 4)
			p.Close()
			synctest.Wait() // a request that had decided to dial at that very moment has begun
			before := p.dialed()
			wg.Wait()
			time.Sleep(time.Minute)
			synctest.Wait()
			if n := p.dialed() - before; n != 0 {
				t.Errorf("seed %d: %d dials after Close", seed, n)
			}
			for _, conn := range p.conns {
				if !taken[conn] && conn.closed.Load() == 0 {
					t.Errorf("seed %d: a connection was left open", seed)
				}
			}
		})
	}
}

// The narrowest case of it: the dial a request held on for fails, another one lands and serves it, and the outbound
// closes, all before the request's goroutine has run again. Its place in the reserve must still be given back, or Close
// waits for ever.
func TestPreconnectCloseJustAfterAReleasedRequestWasServed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newExpectPool(t)
		p.learn(t)
		p.Expect()
		time.Sleep(testRTT)
		done := make(chan stat.Connection, 1)
		go func() { conn, _ := p.Dial(context.Background(), p.connect); done <- conn }()
		synctest.Wait()
		pool, landing := p.preconnectPool, &trackedConn{}
		pool.mu.Lock()
		if len(pool.waiting) != 1 || !pool.waiting[0].holds {
			t.Fatal("the request does not hold on")
		}
		pool.waiting[0].holds = false
		close(pool.waiting[0].start)
		pool.landed(landing, nil, time.Minute, pool.path, false)
		pool.closed = true
		pool.cancel()
		pool.mu.Unlock()
		if conn := <-done; conn != stat.Connection(landing) {
			t.Fatal("not served")
		}
		before := p.dialed()
		p.Close() // synctest fails the test when this never returns
		if n := p.dialed() - before; n != 0 {
			t.Fatalf("%d dials after Close", n)
		}
	})
}

// SetPreconnectAhead: fewer connections for a page's names, and none at all with 0; no figure gives more than built in.
func TestPreconnectAheadIsTheEmbeddersChoice(t *testing.T) {
	defer SetPreconnectAhead(preconnectBurstMax)
	for most, want := range map[int]int{8: 8, 4: 4, 0: 0, -1: 0, 100: 8} {
		synctest.Test(t, func(t *testing.T) {
			SetPreconnectAhead(preconnectBurstMax)
			p := newExpectPool(t)
			p.learn(t)
			SetPreconnectAhead(most)
			for range 20 {
				p.Expect()
			}
			synctest.Wait()
			if got := p.dialed(); got != want {
				t.Errorf("%d: %d dials", most, got)
			}
		})
	}
}
