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
