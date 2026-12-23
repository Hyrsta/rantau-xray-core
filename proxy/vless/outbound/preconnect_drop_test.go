package outbound

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/transport/internet/stat"
)

// A network change drops the ready spares and the ones still being dialed; the next request refills as before.
func TestPreconnectDropClosesReadyAndInFlightSpares(t *testing.T) {
	dialed := make(chan *trackedConn, 8)
	hold := make(chan struct{})
	var held atomic.Bool
	p := newPreconnectPool(2, func(context.Context) (stat.Connection, error) {
		if held.Load() {
			<-hold
		}
		c := &trackedConn{}
		dialed <- c
		return c, nil
	})
	defer p.Close()
	p.Take()
	eventually(t, func() bool { return readyCount(p) == 2 })
	old := []*trackedConn{<-dialed, <-dialed}

	DropPreconnects()
	if readyCount(p) != 0 || old[0].closed.Load() != 1 || old[1].closed.Load() != 1 {
		t.Fatal("ready spares of the old network kept")
	}

	// Dials that began before a drop went through the old network: closed when they land, never handed out.
	held.Store(true)
	if p.Take() != nil {
		t.Fatal("a spare after the drop")
	}
	DropPreconnects()
	close(hold)
	late := []*trackedConn{<-dialed, <-dialed}
	eventually(t, func() bool { return late[0].closed.Load() == 1 && late[1].closed.Load() == 1 })
	if readyCount(p) != 0 {
		t.Fatal("a spare dialed through the old network was kept")
	}

	held.Store(false)
	p.Take()
	eventually(t, func() bool { return readyCount(p) == 2 })
	if p.Take() == nil {
		t.Fatal("the reserve did not refill after the change")
	}
}

// Failures on the old network stop holding refills back after a drop.
func TestPreconnectDropClearsTheOldNetworksBackoff(t *testing.T) {
	var fail atomic.Bool
	fail.Store(true)
	var calls atomic.Int32
	p := newPreconnectPool(1, func(context.Context) (stat.Connection, error) {
		calls.Add(1)
		if fail.Load() {
			return nil, errors.New("offline")
		}
		return &trackedConn{}, nil
	})
	defer p.Close()
	p.Take()
	eventually(t, func() bool { p.mu.Lock(); defer p.mu.Unlock(); return p.failures == 1 && p.inFlight == 0 })
	fail.Store(false)
	DropPreconnects()
	p.Take()
	eventually(t, func() bool { return readyCount(p) == 1 })
	if calls.Load() != 2 {
		t.Fatalf("%d dials", calls.Load())
	}
}

// A closed pool is no longer reached by DropPreconnects.
func TestPreconnectCloseLeavesTheOpenPools(t *testing.T) {
	p := newPreconnectPool(1, func(context.Context) (stat.Connection, error) { return &trackedConn{}, nil })
	p.Close()
	pools.Lock()
	_, open := pools.open[p]
	pools.Unlock()
	if open {
		t.Fatal("closed pool still listed")
	}
	DropPreconnects()
}

// A spare is past its lifetime as soon as either clock says so. Go's monotonic clock stops while the device sleeps;
// a time without a monotonic reading (here: what the wall clock reads after a sleep) is compared by the wall clock.
func TestPreconnectSparesExpireByTheWallClock(t *testing.T) {
	expires := time.Now().Add(30 * time.Second)
	if !spareFresh(time.Now(), expires) {
		t.Fatal("a new spare is not fresh")
	}
	if spareFresh(time.Now().Add(10*time.Minute).Round(0), expires) {
		t.Fatal("ten minutes later by the wall clock the spare is still fresh")
	}
	if spareFresh(time.Now().Add(31*time.Second), expires) {
		t.Fatal("a spare past its lifetime is fresh")
	}

	conn := &trackedConn{}
	p := newPreconnectPool(1, func(context.Context) (stat.Connection, error) { return conn, nil })
	defer p.Close()
	p.Take()
	eventually(t, func() bool { return readyCount(p) == 1 })
	p.mu.Lock()
	p.ready[0].expires = time.Now().Add(-time.Second).Round(0) // its wall time has passed
	p.mu.Unlock()
	if p.Take() != nil {
		t.Fatal("a spare past its wall-clock lifetime was handed out")
	}
	if conn.closed.Load() != 1 {
		t.Fatal("the stale spare was not closed")
	}
}

// Prefill starts what a request would and no more; a full, failing or closed reserve dials nothing.
func TestPreconnectPrefillDialsUpToTheLimitWithoutDemand(t *testing.T) {
	var calls atomic.Int32
	var fail atomic.Bool
	p := newPreconnectPool(2, func(context.Context) (stat.Connection, error) {
		calls.Add(1)
		if fail.Load() {
			return nil, errors.New("offline")
		}
		return &trackedConn{}, nil
	})
	p.Prefill()
	eventually(t, func() bool { return readyCount(p) == 2 })
	p.Prefill()
	if calls.Load() != 2 || !p.lastDemand.IsZero() {
		t.Fatalf("%d dials, demand at %v", calls.Load(), p.lastDemand)
	}
	fail.Store(true)
	DropPreconnects()
	p.Prefill()
	eventually(t, func() bool { p.mu.Lock(); defer p.mu.Unlock(); return p.failures == 2 && p.inFlight == 0 })
	p.Prefill() // inside the cooldown
	p.Close()
	p.Prefill()
	if calls.Load() != 4 {
		t.Fatalf("%d dials", calls.Load())
	}
}

// Dials still waiting on the old path end with it and do not hold back the new path's.
func TestPreconnectDropFreesTheOldPathsDials(t *testing.T) {
	var stuck atomic.Bool
	stuck.Store(true)
	var ended atomic.Int32
	limit := make(chan struct{})
	p := newPreconnectPool(2, func(ctx context.Context) (stat.Connection, error) {
		if stuck.Load() {
			select {
			case <-ctx.Done():
				t.Error("the drop broke off a dial")
			case <-limit:
			}
			ended.Add(1)
			return nil, context.DeadlineExceeded
		}
		return &trackedConn{}, nil
	})
	defer p.Close()
	p.Take()
	p.Take()
	p.mu.Lock()
	waiting := p.inFlight
	p.mu.Unlock()
	if waiting != 2 {
		t.Fatalf("%d dials under way", waiting)
	}
	time.Sleep(20 * time.Millisecond) // both inside the old path's dial
	stuck.Store(false)
	DropPreconnects()
	p.Take()
	eventually(t, func() bool { return readyCount(p) == 2 })
	if ended.Load() != 0 {
		t.Fatal("the reserve waited for the old path's dials")
	}
	close(limit)
	eventually(t, func() bool { return ended.Load() == 2 })
	time.Sleep(20 * time.Millisecond)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.inFlight != 0 || p.failures != 0 {
		t.Fatalf("in flight %d, failures %d", p.inFlight, p.failures)
	}
}

// An unlock after the device slept: the reserve may still hold spares from before the sleep, whose timers stopped with
// the clock. Prefill closes them and dials new ones.
func TestPrefillReplacesSparesFromBeforeASleep(t *testing.T) {
	d := make(raceDials, 16)
	p := newPreconnectPool(2, d.dial(false))
	defer p.Close()
	p.Prefill()
	old := []*raceDial{d.next(t, false), d.next(t, false)}
	for _, r := range old {
		r.done <- nil
	}
	wantCounts(t, p, 2, 0, 0)
	p.Prefill()
	wantCounts(t, p, 2, 0, 0) // a full reserve is left alone
	p.mu.Lock()
	for _, spare := range p.ready {
		spare.expires = time.Now().Add(-time.Second).Round(0) // its wall time has passed
	}
	p.mu.Unlock()
	p.Prefill()
	wantCounts(t, p, 0, 2, 0)
	for _, r := range old {
		if r.conn.closed.Load() != 1 {
			t.Fatal("an old spare is still open")
		}
	}
	d.next(t, false).done <- nil
	d.next(t, false).done <- nil
	wantCounts(t, p, 2, 0, 0)
}
