package outbound

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// raceDials hands each dial of a pool or of a request to the test, which ends it.
type raceDials chan *raceDial

type raceDial struct {
	own  bool
	ctx  context.Context
	done chan error
	conn *trackedConn
}

func (d raceDials) dial(own bool) func(context.Context) (stat.Connection, error) {
	return func(ctx context.Context) (stat.Connection, error) {
		r := &raceDial{own: own, ctx: ctx, done: make(chan error, 1), conn: &trackedConn{}}
		d <- r
		var err error
		select {
		case err = <-r.done:
		case <-ctx.Done():
			err = ctx.Err()
		}
		if err != nil {
			return &stat.CounterConnection{}, err // not nil, as Handler.Dial of app/proxyman/outbound gives it
		}
		return r.conn, nil
	}
}

// next returns the dial that started next: the spares of a refill and a request's own start in no set order.
func (d raceDials) next(t *testing.T, own bool) *raceDial {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case r := <-d:
			if r.own == own {
				return r
			}
			d <- r
			time.Sleep(time.Millisecond)
		case <-deadline:
			t.Fatal("no such dial started")
		}
	}
}

type raceResult struct {
	conn stat.Connection
	err  error
}

// ask is a request: it takes a spare, or dials as Process does.
func (d raceDials) ask(ctx context.Context, p *preconnectPool) chan raceResult {
	out := make(chan raceResult, 1)
	go func() {
		if conn := p.Take(); conn != nil {
			out <- raceResult{conn, nil}
			return
		}
		conn, err := p.Dial(ctx, d.dial(true))
		out <- raceResult{conn, err}
	}()
	return out
}

func (p *preconnectPool) counts() (ready, inFlight, waiting int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.ready), p.inFlight, len(p.waiting)
}

func wantCounts(t *testing.T, p *preconnectPool, ready, inFlight, waiting int) {
	t.Helper()
	eventually(t, func() bool { r, f, w := p.counts(); return r == ready && f == inFlight && w == waiting })
}

// A request whose own dial is stuck takes the first spare that is ready; its own dial becomes that spare.
func TestPreconnectRequestTakesWhicheverConnectionIsReadyFirst(t *testing.T) {
	d := make(raceDials, 16)
	p := newPreconnectPool(2, d.dial(false))
	defer p.Close()
	got := d.ask(context.Background(), p)
	own, a, b := d.next(t, true), d.next(t, false), d.next(t, false)
	wantCounts(t, p, 0, 2, 1)
	a.done <- nil
	if r := <-got; r.err != nil || r.conn != stat.Connection(a.conn) {
		t.Fatalf("got %v, %v", r.conn, r.err)
	}
	wantCounts(t, p, 0, 2, 0) // the other spare and the request's own dial: never more than two
	b.done <- nil
	own.done <- nil
	wantCounts(t, p, 2, 0, 0)
	if len(d) != 0 || own.conn.closed.Load() != 0 {
		t.Fatal("a connection was opened or closed that the request did not need")
	}
	// Both are spares like any other.
	if p.Take() == nil || p.Take() == nil {
		t.Fatal("the request's own connection is not a spare")
	}
}

// The usual case: the own dial ends first, and the reserve is untouched. Its failure is the request's as before.
func TestPreconnectOwnDialFirst(t *testing.T) {
	d := make(raceDials, 16)
	p := newPreconnectPool(2, d.dial(false))
	defer p.Close()
	got := d.ask(context.Background(), p)
	own := d.next(t, true)
	own.done <- nil
	if r := <-got; r.conn != stat.Connection(own.conn) {
		t.Fatalf("got %v, %v", r.conn, r.err)
	}
	wantCounts(t, p, 0, 2, 0)
	got = d.ask(context.Background(), p)
	offline := errors.New("offline")
	d.next(t, true).done <- offline
	if r := <-got; r.err != offline {
		t.Fatalf("got %v, %v", r.conn, r.err)
	}
	wantCounts(t, p, 0, 2, 0)
}

// Requests are served in the order they came, and a dial that one of them left behind serves the next.
func TestPreconnectServesTheOldestRequestFirst(t *testing.T) {
	d := make(raceDials, 16)
	p := newPreconnectPool(1, d.dial(false))
	defer p.Close()
	first := d.ask(context.Background(), p)
	firstOwn, spare := d.next(t, true), d.next(t, false)
	wantCounts(t, p, 0, 1, 1)
	second := d.ask(context.Background(), p)
	secondOwn := d.next(t, true)
	wantCounts(t, p, 0, 1, 2)
	spare.done <- nil
	if r := <-first; r.conn != stat.Connection(spare.conn) {
		t.Fatal("not the oldest")
	}
	wantCounts(t, p, 0, 1, 1)
	firstOwn.done <- nil
	if r := <-second; r.conn != stat.Connection(firstOwn.conn) {
		t.Fatal("the next request did not get the dial that was left behind")
	}
	wantCounts(t, p, 0, 1, 0)
	secondOwn.done <- nil
	wantCounts(t, p, 1, 0, 0)
}

// A request that ends while it waits ends its own dial and takes nothing.
func TestPreconnectEndedRequestTakesNothing(t *testing.T) {
	d := make(raceDials, 16)
	p := newPreconnectPool(1, d.dial(false))
	defer p.Close()
	ctx, cancel := context.WithCancel(context.Background())
	got := d.ask(ctx, p)
	own, spare := d.next(t, true), d.next(t, false)
	cancel()
	if r := <-got; !errors.Is(r.err, context.Canceled) || r.conn != nil {
		t.Fatalf("got %v, %v", r.conn, r.err)
	}
	<-own.ctx.Done()
	spare.done <- nil
	wantCounts(t, p, 1, 0, 0)
}

// left is a request that was served by a spare: its own dial, and the reserve's other dial if there is one.
func (d raceDials) left(t *testing.T, p *preconnectPool) (own *raceDial, others []*raceDial) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	got := d.ask(ctx, p)
	own = d.next(t, true)
	first := d.next(t, false)
	for range p.limit - 1 {
		others = append(others, d.next(t, false))
	}
	first.done <- nil
	if r := <-got; r.conn != stat.Connection(first.conn) {
		t.Fatalf("got %v, %v", r.conn, r.err)
	}
	cancel() // the request is over
	return own, others
}

// An own dial left to the reserve has a place there for as long as a spare's dial may take. It goes on after that, so its
// handshake does not break off in the middle, and is closed unused if the reserve is full when it ends.
func TestPreconnectLeftDialFinishesItsHandshake(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := make(raceDials, 16)
		p := newPreconnectPool(1, d.dial(false))
		defer p.Close()
		own, _ := d.left(t, p)
		time.Sleep(preconnectDialTimeout - time.Millisecond)
		wantCounts(t, p, 0, 1, 0)
		time.Sleep(2 * time.Millisecond)
		wantCounts(t, p, 0, 0, 0)
		time.Sleep(preconnectBackoff)
		p.Prefill()
		d.next(t, false).done <- nil // the place is free for another
		wantCounts(t, p, 1, 0, 0)
		if own.ctx.Err() != nil {
			t.Fatal("the dial was broken off")
		}
		own.done <- nil
		eventually(t, func() bool { return own.conn.closed.Load() == 1 })
		wantCounts(t, p, 1, 0, 0)
	})
}

// One that comes too late is a spare like any other if the reserve has a place for it.
func TestPreconnectLateDialFillsAFreePlace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := make(raceDials, 16)
		p := newPreconnectPool(1, d.dial(false))
		defer p.Close()
		own, _ := d.left(t, p)
		time.Sleep(2 * preconnectDialTimeout)
		own.done <- nil
		wantCounts(t, p, 1, 0, 0)
		time.Sleep(p.policy.ttlMax)
		wantCounts(t, p, 0, 0, 0)
		if own.conn.closed.Load() != 1 || len(d) != 0 {
			t.Fatalf("closed %d times, %d more dials", own.conn.closed.Load(), len(d))
		}
	})
}

// It serves a request that waits, also when the reserve has no place, and the reserve still never holds more than its limit.
func TestPreconnectLateDialServesAWaitingRequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := make(raceDials, 16)
		p := newPreconnectPool(2, d.dial(false))
		defer p.Close()
		own, others := d.left(t, p)
		others[0].done <- nil
		wantCounts(t, p, 1, 1, 0)
		time.Sleep(preconnectDialTimeout + preconnectBackoff + time.Millisecond)
		if p.Take() == nil {
			t.Fatal("no spare")
		}
		got := d.ask(context.Background(), p)
		second, a, b := d.next(t, true), d.next(t, false), d.next(t, false)
		wantCounts(t, p, 0, 2, 1)
		own.done <- nil
		if r := <-got; r.conn != stat.Connection(own.conn) {
			t.Fatalf("got %v, %v", r.conn, r.err)
		}
		a.done <- nil
		b.done <- nil
		second.done <- nil
		synctest.Wait()
		wantCounts(t, p, 2, 0, 0)
		if closed := a.conn.closed.Load() + b.conn.closed.Load() + second.conn.closed.Load(); closed != 1 || len(d) != 0 {
			t.Fatalf("%d of three closed, %d more dials", closed, len(d))
		}
	})
}

// It ends before the connect timeout of Xray does, which would count as a server that does not answer.
func TestPreconnectLeftDialEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := make(raceDials, 16)
		p := newPreconnectPool(1, d.dial(false))
		defer p.Close()
		started := time.Now()
		got := d.ask(context.Background(), p)
		own, spare := d.next(t, true), d.next(t, false)
		time.Sleep(2 * time.Second)
		spare.done <- nil
		<-got
		<-own.ctx.Done()
		if took := time.Since(started); took != preconnectOwnLimit || !errors.Is(own.ctx.Err(), context.Canceled) {
			t.Fatalf("ended after %v with %v", took, own.ctx.Err())
		}
		wantCounts(t, p, 0, 0, 0)
	})
}

// Its end without a connection is no second failure: the reserve would pause again, long after the dial was given up.
func TestPreconnectLateDialFailsOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := make(raceDials, 16)
		p := newPreconnectPool(1, d.dial(false))
		defer p.Close()
		d.left(t, p)
		time.Sleep(preconnectOwnLimit + time.Millisecond)
		p.Prefill()
		synctest.Wait()
		if len(d) != 1 {
			t.Fatalf("%d dials for the free place: the reserve pauses after %d failures", len(d), p.failures)
		}
	})
}

// The limit may be over at the moment the dial ends: it has no place to give back then.
func TestPreconnectLimitAfterTheEndTakesNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := make(raceDials, 16)
		p := newPreconnectPool(1, d.dial(false))
		defer p.Close()
		got := d.ask(context.Background(), p)
		own, spare := d.next(t, true), d.next(t, false)
		wantCounts(t, p, 0, 1, 1)
		w := p.waiting[0]
		spare.done <- nil
		<-got
		own.done <- nil
		wantCounts(t, p, 1, 0, 0)
		p.tooLate(w)
		wantCounts(t, p, 1, 0, 0)
	})
}

// One that goes on when the network changes is neither a spare of the new network nor given to a request there.
func TestPreconnectLateDialOfTheOldPathIsClosed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := make(raceDials, 16)
		p := newPreconnectPool(1, d.dial(false))
		defer p.Close()
		own, _ := d.left(t, p)
		p.drop()
		time.Sleep(time.Second)
		got := d.ask(context.Background(), p)
		fresh, spare := d.next(t, true), d.next(t, false)
		time.Sleep(preconnectDialTimeout - 500*time.Millisecond)
		wantCounts(t, p, 0, 1, 1) // it has lost its place, which was not one of the new network's
		if own.ctx.Err() != nil {
			t.Fatal("the dial was broken off")
		}
		own.done <- nil
		eventually(t, func() bool { return own.conn.closed.Load() == 1 })
		wantCounts(t, p, 0, 1, 1)
		fresh.done <- nil
		if r := <-got; r.conn != stat.Connection(fresh.conn) {
			t.Fatalf("got %v, %v", r.conn, r.err)
		}
		spare.done <- nil
		wantCounts(t, p, 1, 0, 0)
	})
}

// Close ends it, whether it still has its place or not.
func TestPreconnectCloseEndsLateDials(t *testing.T) {
	for _, after := range []time.Duration{time.Second, 5 * time.Second} {
		synctest.Test(t, func(t *testing.T) {
			d := make(raceDials, 16)
			p := newPreconnectPool(1, d.dial(false))
			own, _ := d.left(t, p)
			time.Sleep(after)
			started := time.Now()
			p.Close()
			if own.ctx.Err() == nil || time.Since(started) != 0 {
				t.Fatalf("after %v: Close took %v, the dial ended with %v", after, time.Since(started), own.ctx.Err())
			}
			time.Sleep(time.Minute)
			wantCounts(t, p, 0, 0, 0)
		})
	}
}

// After a network change a request does not sit out its dial through the old network.
func TestPreconnectNetworkChangeServesRequestsStuckOnTheOldPath(t *testing.T) {
	d := make(raceDials, 32)
	p := newPreconnectPool(2, d.dial(false))
	defer p.Close()
	var got []chan raceResult
	var stuck []*raceDial
	for range 3 {
		got = append(got, d.ask(context.Background(), p))
		stuck = append(stuck, d.next(t, true))
	}
	d.next(t, false)
	d.next(t, false)
	wantCounts(t, p, 0, 2, 3)
	DropPreconnects()
	var served atomic.Int32
	for range 3 {
		fresh := d.next(t, false)
		if fresh.ctx.Err() != nil {
			t.Fatal("a dial of the old path")
		}
		fresh.done <- nil
	}
	for _, g := range got {
		if r := <-g; r.err != nil {
			t.Fatal(r.err)
		}
		served.Add(1)
	}
	for _, own := range stuck {
		if own.ctx.Err() != nil {
			t.Fatal("a dial that may still finish was broken off")
		}
	}
	stuck[0].done <- nil // the old network still works: never a spare, though
	eventually(t, func() bool { return stuck[0].conn.closed.Load() == 1 })
	for _, own := range stuck {
		<-own.ctx.Done() // at the spares' limit
	}
	r, f, w := p.counts()
	if served.Load() != 3 || r+f > 2 || w != 0 {
		t.Fatalf("served %d, ready %d, in flight %d, waiting %d", served.Load(), r, f, w)
	}
}

// A network change reported several times opens the new network's connections once, after the last report, and no more
// than the requests that still wait on the old one.
func TestPreconnectNetworkChangeDialsOncePerChange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := make(raceDials, 64)
		p := newPreconnectPool(2, d.dial(false))
		defer p.Close()
		var got []chan raceResult
		var own []*raceDial
		for range 3 {
			got = append(got, d.ask(context.Background(), p))
			own = append(own, d.next(t, true))
		}
		d.next(t, false)
		d.next(t, false)
		for range 3 {
			p.drop()
			time.Sleep(30 * time.Millisecond)
		}
		own[1].done <- nil // the path was only reported, not lost, for two of them
		own[2].done <- nil
		time.Sleep(preconnectSettle - 31*time.Millisecond)
		synctest.Wait()
		if len(d) != 0 {
			t.Fatalf("%d dials before the change settled", len(d))
		}
		time.Sleep(2 * time.Millisecond)
		synctest.Wait()
		if len(d) != 1 {
			t.Fatalf("%d dials for one request left on the old path", len(d))
		}
		d.next(t, false).done <- nil
		for _, g := range got {
			if r := <-g; r.err != nil {
				t.Fatal(r.err)
			}
		}
		<-own[0].ctx.Done()
		time.Sleep(time.Minute)
		synctest.Wait()
		if len(d) != 0 {
			t.Fatalf("%d dials nobody waits for", len(d))
		}
	})
}

// A network that flaps, reported every 0.6 s for 24 s while nothing answers, costs a few dials more, not a round at each
// report. The first connection that lands serves the others two at a time again.
func TestPreconnectFlappingNetworkCostsFewRescueDials(t *testing.T) {
	for _, requests := range []int{1, 6} {
		synctest.Test(t, func(t *testing.T) {
			d := make(raceDials, 256)
			p := newPreconnectPool(2, d.dial(false))
			defer p.Close()
			var got []chan raceResult
			for range requests {
				got = append(got, d.ask(context.Background(), p))
				d.next(t, true)
			}
			d.next(t, false)
			d.next(t, false)
			for range 40 {
				p.drop()
				time.Sleep(600 * time.Millisecond)
			}
			synctest.Wait()
			t.Logf("%d requests: %d rescue dials for 40 reports", requests, len(d))
			if len(d) == 0 || len(d) > 7 {
				t.Errorf("%d requests: %d rescue dials", requests, len(d))
			}
			for len(d) > 0 {
				<-d
			}
			// The network comes to stay: whoever still waits is served within the longest gap.
			started := time.Now()
			p.drop()
			for range requests {
				d.next(t, false).done <- nil
			}
			for _, g := range got {
				if r := <-g; r.err != nil {
					t.Fatal(r.err)
				}
			}
			if took := time.Since(started); took > preconnectRescueRare+50*time.Millisecond {
				t.Errorf("%d requests: served after %v", requests, took)
			}
			time.Sleep(time.Minute) // the replaced dials end
		})
	}
}

// What an earlier, fruitless change cost does not hold back the dials of one some time after it.
func TestPreconnectRescueForgetsAnEarlierChange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := make(raceDials, 64)
		p := newPreconnectPool(2, d.dial(false))
		defer p.Close()
		ctx, cancel := context.WithCancel(context.Background())
		first := d.ask(ctx, p)
		for range 10 {
			p.drop()
			time.Sleep(600 * time.Millisecond)
		}
		cancel()
		<-first
		time.Sleep(preconnectRescueForget)
		second := d.ask(context.Background(), p)
		time.Sleep(10 * time.Millisecond)
		for len(d) > 0 {
			<-d
		}
		started := time.Now()
		p.drop()
		d.next(t, false).done <- nil
		if r := <-second; r.err != nil {
			t.Fatal(r.err)
		}
		if took := time.Since(started); took > preconnectSettle+50*time.Millisecond {
			t.Errorf("served after %v", took)
		}
		time.Sleep(time.Minute) // the replaced dials end
	})
}

// The new network is not ready when the first dials go out: they are repeated for the request on the old path, less and
// less often, until one lands, and not after that.
func TestPreconnectRescueIsRepeated(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := make(raceDials, 64)
		p := newPreconnectPool(2, d.dial(false))
		defer p.Close()
		got := d.ask(context.Background(), p)
		d.next(t, true)
		d.next(t, false)
		d.next(t, false)
		started := time.Now()
		p.drop()
		for range 3 {
			d.next(t, false).done <- errors.New("network is unreachable")
		}
		d.next(t, false).done <- nil
		if r := <-got; r.err != nil {
			t.Fatal(r.err)
		}
		// After 500 ms, then 500, 1000 and 2000 ms later.
		if took := time.Since(started); took < 3900*time.Millisecond || took > 4100*time.Millisecond {
			t.Fatal("served after", took)
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if len(d) != 0 {
			t.Fatalf("%d dials nobody waits for", len(d))
		}
	})
}

// A request that comes to Dial while a spare is ready (it landed after Take, or between two of Process's tries) takes
// it; the refill stands in for its own dial, so the number of connections is the same.
func TestPreconnectDialTakesAReadySpare(t *testing.T) {
	d := make(raceDials, 16)
	p := newPreconnectPool(2, d.dial(false))
	defer p.Close()
	if p.Take() != nil {
		t.Fatal("empty")
	}
	spare := d.next(t, false)
	d.next(t, false)
	spare.done <- nil
	wantCounts(t, p, 1, 1, 0)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	raced := PreconnectRaced()
	if conn, err := p.Dial(ctx, d.dial(true)); err != nil || conn != stat.Connection(spare.conn) {
		t.Fatalf("got %v, %v", conn, err)
	}
	wantCounts(t, p, 0, 2, 0)
	if d.next(t, false); len(d) != 0 || PreconnectRaced() != raced+1 {
		t.Fatalf("%d more dials, raced %d", len(d), PreconnectRaced()-raced)
	}
}

// Close ends the reserve's dials, one left behind by a request too, but not the dial a request still waits for (its
// handshake would break off for nothing), and dials nothing new.
func TestPreconnectCloseEndsOnlyTheReservesDials(t *testing.T) {
	d := make(raceDials, 16)
	p := newPreconnectPool(2, d.dial(false))
	first := d.ask(context.Background(), p)
	left, a, b := d.next(t, true), d.next(t, false), d.next(t, false)
	a.done <- nil
	<-first
	second := d.ask(context.Background(), p)
	own := d.next(t, true)
	wantCounts(t, p, 0, 2, 1)
	p.Close() // returns once the reserve's dials are over
	if left.ctx.Err() == nil || b.ctx.Err() == nil {
		t.Fatal("a dial of the reserve goes on after Close")
	}
	if own.ctx.Err() != nil {
		t.Fatal("Close broke off the dial of a waiting request")
	}
	own.done <- nil
	if r := <-second; r.err != nil || r.conn != stat.Connection(own.conn) {
		t.Fatalf("got %v, %v", r.conn, r.err)
	}
	if _, err := p.Dial(context.Background(), d.dial(true)); err != errPreconnectClosed || len(d) != 0 {
		t.Fatalf("a closed reserve dialed: %v", err)
	}
}

// A request that has ended dials nothing, also when Process tries again.
func TestPreconnectEndedRequestDialsNothing(t *testing.T) {
	d := make(raceDials, 64)
	p := newPreconnectPool(1, d.dial(false))
	defer p.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for range 20 {
		if _, err := p.Dial(ctx, d.dial(true)); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	}
	time.Sleep(20 * time.Millisecond)
	if len(d) != 0 {
		t.Fatalf("%d dials for a request that is over", len(d))
	}
}

// With the race off a request takes nothing but its own dial, also when a spare lands first; that spare is the next
// request's.
func TestPreconnectRaceOff(t *testing.T) {
	SetPreconnectRace(false)
	defer SetPreconnectRace(true)
	h := &Handler{testpre: 2, server: &protocol.ServerSpec{
		Destination: xnet.TCPDestination(xnet.ParseAddress("198.51.100.1"), 2083),
		User:        &protocol.MemoryUser{Account: &vless.MemoryAccount{Flow: vless.XRV}},
	}}
	defer h.Close()
	own := make(chan struct{})
	d := dialerFunc(func(ctx context.Context) (stat.Connection, error) {
		if !session.IsPreconnect(ctx) {
			<-own
		}
		return &trackedConn{}, nil
	})
	done := make(chan error, 1)
	go func() {
		ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
			Target: xnet.TCPDestination(xnet.DomainAddress("www.example.com"), 443),
		}})
		done <- h.Process(ctx, &transport.Link{}, d)
	}()
	eventually(t, func() bool {
		h.preMu.Lock()
		defer h.preMu.Unlock()
		return h.prePool != nil && readyCount(h.prePool) == 2
	})
	select {
	case <-done:
		t.Fatal("the request did not wait for its own dial")
	case <-time.After(50 * time.Millisecond):
	}
	close(own)
	<-done
	if readyCount(h.prePool) != 2 {
		t.Fatal("the reserve was touched")
	}
}

type dialerFunc func(context.Context) (stat.Connection, error)

func (f dialerFunc) Dial(ctx context.Context, _ xnet.Destination) (stat.Connection, error) {
	return f(ctx)
}
func (dialerFunc) DestIpAddress() xnet.IP                                { return nil }
func (dialerFunc) SetOutboundGateway(context.Context, *session.Outbound) {}

// countingDialer counts the outbound's dials; each fails.
type countingDialer struct{ dials atomic.Int32 }

func (d *countingDialer) Dial(context.Context, xnet.Destination) (stat.Connection, error) {
	d.dials.Add(1)
	return nil, errors.New("reset")
}
func (*countingDialer) DestIpAddress() xnet.IP                                { return nil }
func (*countingDialer) SetOutboundGateway(context.Context, *session.Outbound) {}

// After the outbound closed (the engine's Stop), a request that was waiting does not try the server again, and a
// late one does not start: with a reserve, without one, and for a health probe.
func TestClosedOutboundDialsNothing(t *testing.T) {
	for _, c := range []struct {
		name    string
		testpre uint32
		health  bool
	}{{"reserve", 2, false}, {"no reserve", 0, false}, {"health probe", 2, true}} {
		h := &Handler{testpre: c.testpre, server: &protocol.ServerSpec{
			Destination: xnet.TCPDestination(xnet.ParseAddress("198.51.100.1"), 2083),
			User:        &protocol.MemoryUser{Account: &vless.MemoryAccount{Flow: vless.XRV}},
		}}
		d := &countingDialer{}
		process := func() error {
			ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
				Target: xnet.TCPDestination(xnet.DomainAddress("www.example.com"), 443),
			}})
			if c.health {
				ctx = session.ContextWithPreconnectDisabled(ctx)
			}
			return h.Process(ctx, &transport.Link{}, d)
		}
		done := make(chan error, 1)
		go func() { done <- process() }()
		eventually(t, func() bool { return d.dials.Load() > 0 })
		h.Close() // between two of the request's tries
		before := d.dials.Load()
		if err := <-done; err == nil {
			t.Fatal("no error")
		}
		if err := process(); err != errPreconnectClosed {
			t.Errorf("%s: a request after Close: %v", c.name, err)
		}
		if after := d.dials.Load() - before; after > 1 { // one may have been about to begin
			t.Errorf("%s: %d dials after Close", c.name, after)
		}
	}
}
