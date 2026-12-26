package outbound

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	xctx "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// A demand-driven reserve, never a connection multiplexer. At most two extra
// connections can be dialing/idle, and each carries exactly one request with
// Vision as usual. No application payload is sent until a caller takes it.
// How long a spare may wait, whether it is checked before use and whether an
// expiring spare is replaced come from preconnectBuildPolicy (preconnect_policy.go).
const (
	preconnectMax         = 2
	preconnectDialTimeout = 3 * time.Second
	preconnectBackoff     = 250 * time.Millisecond
	// preconnectOwnLimit is how long a request's own dial that was left to the reserve may take in all. Past
	// preconnectDialTimeout it has no place in the reserve any more, but it goes on: breaking it off would show as a
	// handshake that stops in the middle. One second less than Xray's own limit for a TCP connect, so that it never
	// ends as a failed dial, which the engine would take for a server that does not answer (dial_alarm.go).
	preconnectOwnLimit = 15 * time.Second
	// preconnectSettle after the last network change the reserve is dialed for the requests that still wait for a dial
	// through the old network (rescueLocked): Android reports one change several times within some milliseconds, and
	// what was only reported, not lost, has mostly landed by then.
	preconnectSettle = 500 * time.Millisecond
	// Rescue rounds that bring nothing are preconnectRescueGap apart, then twice that, up to preconnectRescueRare, however
	// often the network is reported in between, and all but the first are one dial. A connection through the new network
	// starts afresh, and so does a report preconnectRescueForget after the last round.
	preconnectRescueGap    = 500 * time.Millisecond
	preconnectRescueRare   = 8 * time.Second
	preconnectRescueForget = 10 * time.Second
	// How long after its lookup an announced request may still come (Expect).
	preconnectExpectFor = 3 * time.Second
	// The most spares, ready or being dialed, for announced requests (SetPreconnectAhead takes some away).
	preconnectBurstMax = 8
)

// Servers close a connection that sends no VLESS request within their handshake
// timeout: 60 s on Xray v26.10.31 (measured on production 2026-11-03: 59.4 s
// Singapore, 59.9 s Tokyo), 4 s on older servers. A spare must be used or dropped
// well before that; the check catches a server that hung up earlier anyway.
type preconnectPolicy struct {
	ttlMin, ttlMax time.Duration // each spare's lifetime, chosen at random in [ttlMin, ttlMax]
	check          time.Duration // >0: before use, read through TLS this long to find a closed spare
	warm           time.Duration // >0: replace an expiring spare while the last real request is this recent
}

var preconnectHits, preconnectMisses, preconnectDials, preconnectStale, preconnectRaced atomic.Int64

// Aggregate process-lifetime counters, without browsing destinations or payloads.
func PreconnectHits() int64   { return preconnectHits.Load() }
func PreconnectMisses() int64 { return preconnectMisses.Load() }
func PreconnectDials() int64  { return preconnectDials.Load() }

// PreconnectStale counts spares found closed by the server when a request wanted them.
func PreconnectStale() int64 { return preconnectStale.Load() }

// PreconnectRaced counts the misses that did not wait for their own dial after all: another connection was ready first
// (preconnectPool.Dial).
func PreconnectRaced() int64 { return preconnectRaced.Load() }

// PreconnectPolicy names this build's reserve policy for logs, e.g. "trial 20s-40s check 2ms warm 0s".
func PreconnectPolicy() string {
	p := preconnectBuildPolicy
	return fmt.Sprintf("%s %v-%v check %v warm %v", preconnectPolicyName, p.ttlMin, p.ttlMax, p.check, p.warm)
}

type preconnectSpare struct {
	conn    stat.Connection
	expires time.Time
	timer   *time.Timer
}

type preconnectPool struct {
	mu          sync.Mutex
	ctx         context.Context
	cancel      context.CancelFunc
	dial        func(context.Context) (stat.Connection, error)
	limit       int
	policy      preconnectPolicy
	dialTimeout time.Duration
	ready       []*preconnectSpare
	inFlight    int
	failures    uint
	nextTry     time.Time
	lastDemand  time.Time
	closed      bool
	wg          sync.WaitGroup
	// path counts DropPreconnects: a spare whose dial began before the last drop went through the old network.
	path uint64
	// waiting are the requests whose own dial is under way, the oldest first (Dial).
	waiting []*preconnectWaiter
	settle  time.Duration // preconnectSettle
	rescue  *time.Timer   // the next dials for requests waiting on an old path (rescueLocked); nil before the first
	// The last round of those dials, if it has brought nothing yet, and how long the next one keeps off (else 0).
	rescued   time.Time
	rescueGap time.Duration
	// expected are the requests announced and not yet here, each by when it was announced, the oldest first (Expect).
	expected []time.Time
	// dialTime is how long a dial takes on this network, a moving average; 0 before the first one has landed.
	dialTime time.Duration
}

// pools are the open reserves, for DropPreconnects.
var pools struct {
	sync.Mutex
	open map[*preconnectPool]struct{}
}

// DropPreconnects closes every ready spare and the ones still being dialed: the device's network changed (the
// Rantau engine calls it when the app says so), and a spare made through the old network may wait on a path that
// is gone, where nothing closes it (no FIN, no reset), so the 2 ms check passes it and the request that takes it
// waits until it gives up. The next request dials through the new network and refills the reserve as before.
// Earlier dial failures stop holding refills back: they were the old network's.
func DropPreconnects() {
	pools.Lock()
	open := make([]*preconnectPool, 0, len(pools.open))
	for p := range pools.open {
		open = append(open, p)
	}
	pools.Unlock()
	for _, p := range open {
		p.drop()
	}
}

func (p *preconnectPool) drop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.path++
	// The old path's dials no longer count: one left waiting there would hold a refill back for up to dialTimeout, just
	// when the new network's first requests want the spares. They finish or time out by themselves and are closed then
	// (landed): on a network that only changed its report, breaking them off would show as cut handshakes.
	p.inFlight = 0
	for _, spare := range p.ready {
		spare.timer.Stop()
		discardPreconnect(spare.conn)
	}
	p.ready = nil
	p.failures = 0
	p.nextTry = time.Time{}
	p.expected, p.dialTime = nil, 0
	p.releaseLocked()
	if time.Since(p.rescued) > preconnectRescueForget {
		p.rescueGap = 0
	}
	p.rescueLocked(p.settle)
}

// rescueLocked arranges dials in wait for the requests whose own dial goes through a network that is gone (Dial): as
// many as there are such requests, up to the limit, and again when they fail (landed) or the network is reported once
// more, but ever more rarely while nothing lands (preconnectRescueGap): a network that flaps must not cost a round of
// dials at every report. They would otherwise sit out their dial, up to 16 s, unless another request came along. mu is
// held.
func (p *preconnectPool) rescueLocked(wait time.Duration) {
	if p.rescue != nil {
		p.rescue.Stop()
	}
	if p.closed || p.strandedLocked() == 0 {
		return
	}
	p.rescue = time.AfterFunc(max(wait, p.rescueGap-time.Since(p.rescued)), func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.closed {
			return
		}
		now, want, before := time.Now(), p.strandedLocked(), p.inFlight
		if p.rescueGap > 0 {
			want = min(want, 1) // the last round brought nothing: one is enough to see whether this network works
		}
		if p.dialLocked(now, min(want, p.limit)); p.inFlight > before {
			p.rescued = now
			p.rescueGap = min(max(preconnectRescueGap, 2*p.rescueGap), preconnectRescueRare)
		}
	})
}

// strandedLocked counts the requests waiting for a dial through an old network. mu is held.
func (p *preconnectPool) strandedLocked() (n int) {
	for _, w := range p.waiting {
		if w.path != p.path {
			n++
		}
	}
	return n
}

func newPreconnectPool(limit int, dial func(context.Context) (stat.Connection, error)) *preconnectPool {
	if limit > preconnectMax {
		limit = preconnectMax
	}
	ctx, cancel := context.WithCancel(context.Background())
	p := &preconnectPool{ctx: ctx, cancel: cancel, dial: dial, limit: limit, policy: preconnectBuildPolicy, dialTimeout: preconnectDialTimeout, settle: preconnectSettle}
	pools.Lock()
	if pools.open == nil {
		pools.open = map[*preconnectPool]struct{}{}
	}
	pools.open[p] = struct{}{}
	pools.Unlock()
	return p
}

// lifetime spreads spares over [ttlMin, ttlMax] so their closes do not tick at a fixed interval.
func (p *preconnectPool) lifetime() time.Duration {
	if spread := p.policy.ttlMax - p.policy.ttlMin; spread > 0 {
		return p.policy.ttlMin + rand.N(spread+1)
	}
	return p.policy.ttlMin
}

// Take returns immediately when the reserve is empty; callers use their normal
// request-context dial. Only demand calls can create work, with a bounded retry
// cooldown after errors. A spare the server already closed is discarded and the
// next one tried, so a stale spare never fails the request: at worst it dials.
func (p *preconnectPool) Take() stat.Connection {
	refilled := false
	for {
		spare, ok := p.pop(!refilled)
		refilled = true
		if !ok {
			return nil
		}
		if spare == nil {
			preconnectMisses.Add(1)
			return nil
		}
		if p.usable(spare) {
			preconnectHits.Add(1)
			return spare.conn
		}
	}
}

// usable is the check before a spare taken off the reserve carries a request; one the server closed is discarded.
func (p *preconnectPool) usable(spare *preconnectSpare) bool {
	if p.policy.check > 0 && !preconnectAlive(spare.conn, p.policy.check) {
		preconnectStale.Add(1)
		discardPreconnect(spare.conn)
		return false
	}
	return true
}

// pop removes the first unexpired spare (nil when there is none) and, once per
// request, starts refills up to the limit. ok is false after Close.
func (p *preconnectPool) pop(demand bool) (spare *preconnectSpare, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, false
	}
	now := time.Now()
	spare = p.freshLocked(now)
	if demand {
		p.lastDemand = now
		if spare != nil {
			p.arrivedLocked(now)
		}
		p.refillLocked(now)
	}
	return spare, true
}

// freshLocked takes the first unexpired spare off the reserve (nil when there is none). mu is held.
func (p *preconnectPool) freshLocked(now time.Time) *preconnectSpare {
	for len(p.ready) > 0 {
		s := p.ready[0]
		p.ready = p.ready[1:]
		s.timer.Stop()
		if spareFresh(now, s.expires) {
			return s
		}
		discardPreconnect(s.conn)
	}
	return nil
}

// refillLocked starts dials up to the limit. The spares started together share one lifetime,
// drawn at random as before, so they close within the same moment: on a phone that is one
// radio wake for both closes instead of two (2026-11-20 battery pass). The lifetime still
// differs from one refill to the next.
func (p *preconnectPool) refillLocked(now time.Time) { p.dialLocked(now, p.limit) }

// dialLocked starts dials until there are want spares, ready or being dialed.
func (p *preconnectPool) dialLocked(now time.Time, want int) {
	if now.Before(p.nextTry) || p.spareLocked() >= want {
		return
	}
	life := p.lifetime()
	for p.spareLocked() < want {
		p.fillLocked(life)
	}
}

// fillLocked starts one dial of the reserve. mu is held.
func (p *preconnectPool) fillLocked(life time.Duration) {
	p.inFlight++
	p.wg.Add(1)
	go p.fill(life, p.path)
}

// spareLocked counts the reserve's connections, ready or being dialed, but for the ones that requests hold on for
// (Dial). mu is held.
func (p *preconnectPool) spareLocked() int {
	n := len(p.ready) + p.inFlight
	for _, w := range p.waiting {
		if w.holds {
			n--
		}
	}
	return n
}

// Expect announces a request: the name it is for was just asked of a resolver behind the server, so the request comes
// about one round trip later. Its connection is dialed now and has that round trip less to go by then. A page that asks
// for many names at once has its connections under way together, not two at a time.
//
// It opens no more connections than before: a spare that is there or on its way already serves the first announced
// requests, and a request that was announced holds on for the dial that was started for it instead of making its own
// (Dial). An answer that leads to no request (a name asked in advance, one that does not exist) leaves a spare behind,
// with a spare's lifetime.
func (p *preconnectPool) Expect() {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	p.forgetLocked(now)
	if p.closed {
		return
	}
	p.expected = append(p.expected, now)
	p.dialLocked(now, min(len(p.expected), preconnectBurstMax-int(aheadLess.Load())))
}

// forgetLocked drops the announced requests that did not come. mu is held.
func (p *preconnectPool) forgetLocked(now time.Time) {
	for len(p.expected) > 0 && now.Sub(p.expected[0]) > preconnectExpectFor {
		p.expected = p.expected[1:]
	}
}

// arrivedLocked takes the oldest announced request off the list for one that is here, and tells when it was announced
// (zero when none was). Which name a request is for does not matter: the connections are alike. mu is held.
func (p *preconnectPool) arrivedLocked(now time.Time) (since time.Time) {
	if p.forgetLocked(now); len(p.expected) > 0 {
		since = p.expected[0]
		p.expected = p.expected[1:]
	}
	return since
}

// tookLocked notes how long a dial took. One that was held up (a lost packet) counts as twice the usual at most. mu is
// held.
func (p *preconnectPool) tookLocked(d time.Duration) {
	if p.dialTime == 0 {
		p.dialTime = d
		return
	}
	p.dialTime += (min(d, 2*p.dialTime) - p.dialTime) / 4
}

// releaseLocked lets requests that hold on for a dial of the reserve make their own, the newest first, until as many
// hold on as there are such dials: one of them failed, or the network changed. mu is held.
func (p *preconnectPool) releaseLocked() {
	short := -p.spareLocked()
	for i := len(p.waiting) - 1; i >= 0 && short > 0; i-- {
		if w := p.waiting[i]; w.holds {
			w.holds = false
			close(w.start)
			short--
		}
	}
}

// Prefill starts the dials a request would start (up to the limit, nothing when the reserve is full, after Close or
// inside the cooldown after failures), without a request. The spares are the same as any: the same number, look and
// lifetime, and none is replaced when it expires unused. Spares too old for a request (made before the device slept,
// which stopped their timers: spareFresh) are closed first, so they do not pass for a full reserve.
func (p *preconnectPool) Prefill() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return
	}
	now := time.Now()
	p.ready = slices.DeleteFunc(p.ready, func(spare *preconnectSpare) bool {
		if spareFresh(now, spare.expires) {
			return false
		}
		spare.timer.Stop()
		discardPreconnect(spare.conn)
		return true
	})
	p.dialLocked(now, p.limit)
}

// spareFresh tells a spare inside its lifetime by both of Go's clocks. The monotonic one, which timers and time
// comparisons use, stops while the device sleeps (Android, macOS), so after a sleep a spare made just before it
// looked seconds old, although the server closed it long ago (it waits 60 s for a first request) and that close may
// never have reached the device. The wall clock goes on through a sleep.
func spareFresh(now, expires time.Time) bool {
	return now.Before(expires) && now.Round(0).Before(expires.Round(0))
}

// preconnectAlive reports whether an unused spare is still open. It reads through
// the TLS layer, which consumes the server's post-handshake records (REALITY sends
// them as the real site would); a raw-socket peek would either eat those bytes or
// hide a close behind them. A read that times out leaves a TLS connection usable.
// A VLESS server never speaks first, so any data, EOF or other error means closed.
func preconnectAlive(conn stat.Connection, wait time.Duration) bool {
	if conn.SetReadDeadline(time.Now().Add(wait)) != nil {
		return false
	}
	var one [1]byte
	n, err := conn.Read(one[:])
	var timeout net.Error
	if n > 0 || !errors.As(err, &timeout) || !timeout.Timeout() {
		return false
	}
	return conn.SetReadDeadline(time.Time{}) == nil
}

// fill dials one spare; path is the pool's network when the dial was started (refillLocked, under mu).
func (p *preconnectPool) fill(life time.Duration, path uint64) {
	defer p.wg.Done()
	ctx, cancel := context.WithTimeout(p.ctx, p.dialTimeout)
	preconnectDials.Add(1)
	began := time.Now()
	conn, err := p.dial(ctx)
	cancel()
	p.mu.Lock()
	defer p.mu.Unlock()
	if err == nil && p.path == path {
		p.tookLocked(time.Since(began))
	}
	p.landed(conn, err, life, path, false)
}

// landed takes the end of a dial that counts as in flight: the connection goes to the request that has waited
// longest for its own dial (Dial), else into the reserve, late (tooLate) only if a place is free. mu is held.
func (p *preconnectPool) landed(conn stat.Connection, err error, life time.Duration, path uint64, late bool) {
	if p.path == path {
		p.inFlight-- // a drop forgot the old path's
	}
	if err != nil || p.closed || p.path != path {
		if conn != nil {
			discardPreconnect(conn)
		}
		if err != nil && !p.closed && p.path == path {
			if p.failures < 5 {
				p.failures++
			}
			backoff := preconnectBackoff * time.Duration(1<<(p.failures-1))
			p.nextTry = time.Now().Add(backoff)
			p.rescueLocked(backoff)
		}
		p.releaseLocked()
		return
	}
	p.failures = 0
	p.nextTry = time.Time{}
	p.rescueGap = 0
	if len(p.waiting) > 0 {
		w := p.waiting[0]
		p.waiting = p.waiting[1:]
		if w.holds { // for this one: it has no dial of its own
			w.holds, w.gone = false, true
			w.cancel()
			w.spare <- conn
			return
		}
		if w.path != p.path {
			// Its own dial went through a network that may be gone: not wanted any more, nor may it be a spare. If that
			// network still works it finishes its handshake like any spare that is not used, instead of breaking off.
			w.gone = true
			w.limit = time.AfterFunc(p.dialTimeout, w.cancel)
			w.spare <- conn
			p.dialLocked(time.Now(), min(p.strandedLocked(), p.limit)) // for the others on the old path
			return
		}
		// The request's own dial takes this one's place in the reserve, for as long as any spare's may take (tooLate).
		w.served, w.life = true, life
		w.extra = late && len(p.ready)+p.inFlight >= p.limit
		p.inFlight++
		w.limit = time.AfterFunc(p.dialTimeout, func() { p.tooLate(w) })
		w.close = context.AfterFunc(p.ctx, w.cancel)
		p.wg.Add(1)
		w.spare <- conn
		return
	}
	if late && len(p.ready)+p.inFlight >= p.limit { // it comes on top of the places
		discardPreconnect(conn)
		return
	}
	spare := &preconnectSpare{conn: conn, expires: time.Now().Add(life)}
	p.ready = append(p.ready, spare)
	spare.timer = time.AfterFunc(life, func() { p.expire(spare) })
}

// tooLate takes the place in the reserve from a request's own dial that needs longer than a spare's may, as if it had
// failed: the next request starts another. The dial itself goes on up to preconnectOwnLimit (finished).
func (p *preconnectPool) tooLate(w *preconnectWaiter) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if w.over {
		return
	}
	w.late = true
	w.limit = time.AfterFunc(time.Until(w.began.Add(preconnectOwnLimit)), w.cancel)
	p.landed(nil, context.DeadlineExceeded, w.life, w.path, false)
}

// finished takes the end of a request's own dial that was left to the reserve. A connection that came too late serves
// the request that waits longest, or takes a place in the reserve if one is free, and is closed unused otherwise.
// mu is held.
func (p *preconnectPool) finished(w *preconnectWaiter, conn stat.Connection, err error) {
	w.over = true
	w.limit.Stop()
	w.close()
	if w.late {
		if err != nil { // tooLate has counted the failure; the outbound's dialer gives an empty connection with it
			if conn != nil {
				discardPreconnect(conn)
			}
			return
		}
		if p.path == w.path {
			p.inFlight++ // tooLate had taken it off
		}
	}
	p.landed(conn, err, w.life, w.path, w.late || w.extra)
}

// preconnectWaiter is a request whose own dial is under way. All but the channels is guarded by the pool's mu.
type preconnectWaiter struct {
	spare  chan stat.Connection // room for one
	cancel context.CancelFunc   // ends the own dial
	path   uint64               // the pool's path when the own dial began
	began  time.Time            // when that was
	served bool                 // it was given a spare: its own dial is the reserve's now
	late   bool                 // served: the own dial has lost its place in the reserve (tooLate)
	extra  bool                 // served by such a late one while the reserve was full: the own dial is one too many
	over   bool                 // served: the own dial has ended
	gone   bool                 // nobody wants the own dial's connection any more
	life   time.Duration        // served: the spare's lifetime, for the connection that replaces it
	limit  *time.Timer          // served, or replaced after a network change: ends an own dial that takes too long
	close  func() bool          // served: undoes the own dial's end with the pool
	holds  bool                 // it has not dialed yet: a dial of the reserve was started for it (Expect)
	start  chan struct{}        // holds: closed when it is to dial after all (releaseLocked)
}

// raceOff: a request waits for its own dial only (SetPreconnectRace).
var raceOff atomic.Bool

// SetPreconnectRace turns preconnectPool.Dial off and on (on unless told), for the requests that dial from now on, and
// with it announced requests (Expect): off,
// a request without a spare waits for its own dial and nothing else, as before 2026-12-22. The embedder's way back without a new build (the Rantau engine's RACE=off).
func SetPreconnectRace(on bool) { raceOff.Store(!on) }

// aheadLess is how many fewer than preconnectBurstMax may be dialed for announced requests (SetPreconnectAhead).
var aheadLess atomic.Int32

// SetPreconnectAhead sets the most spares for the requests announced from now on, up to preconnectBurstMax. With 0
// announcing does nothing: a request finds a spare or dials.
func SetPreconnectAhead(most int) {
	aheadLess.Store(int32(preconnectBurstMax - min(max(most, 0), preconnectBurstMax)))
}

var errPreconnectClosed = errors.New("the outbound is closed")

// Dial makes a connection for a request that found no spare: its own dial, or a connection of the reserve that is
// ready first. The refill the request started, and the dials of the requests beside it, run at the same time, and on
// a lossy line one of them is often stuck for a second or more (a lost SYN) or a few round trips (a lost piece of the
// handshake); the request then no longer waits for exactly that one. The dial it did not need becomes the spare that
// it took, so the connections opened are the same ones as without this: the same number, at the same moments.
//
// A request whose own dial began before a network change (DropPreconnects) goes on waiting for it, but if it still does
// preconnectSettle later the reserve dials through the new network for it, instead of leaving it to sit out a dial on a
// path that is gone (up to 16 s).
//
// A spare that is ready by now (it landed just after Take, or while Process waited between two tries) serves the
// request at once, and the refill it causes takes the place of the request's own dial.
//
// A request that was announced (Expect) holds on for the dial that was started then, as long as such a dial takes on this
// network and a quarter more, and makes its own only after that, or as soon as that dial fails. Before the first dial
// has landed on a network there is no such time, and the request dials at once.
//
// dial gets a context that ends when ctx does; once the dial is left to the reserve it ends with preconnectOwnLimit and
// with the outbound instead. A request still waiting when the outbound closes keeps its own dial, as without this:
// Close ends the spares' dials and no other, and nothing is dialed after it.
func (p *preconnectPool) Dial(ctx context.Context, dial func(context.Context) (stat.Connection, error)) (stat.Connection, error) {
	type result struct {
		conn stat.Connection
		err  error
	}
	if err := ctx.Err(); err != nil {
		return nil, err // an ended request dials nothing, not even for a moment
	}
	own := make(chan result, 1)
	p.mu.Lock()
	for {
		if p.closed {
			p.mu.Unlock()
			return nil, errPreconnectClosed
		}
		spare := p.freshLocked(time.Now())
		if spare == nil {
			break
		}
		p.mu.Unlock()
		if p.usable(spare) {
			p.mu.Lock()
			if now := time.Now(); !p.closed {
				p.arrivedLocked(now)
				p.refillLocked(now)
			}
			p.mu.Unlock()
			preconnectRaced.Add(1)
			return spare.conn, nil
		}
		p.mu.Lock()
	}
	dialCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	now := time.Now()
	w := &preconnectWaiter{spare: make(chan stat.Connection, 1), cancel: cancel, path: p.path, began: now}
	var hold time.Duration
	if since := p.arrivedLocked(now); !since.IsZero() && p.spareLocked() > 0 {
		if hold = since.Add(p.dialTime + p.dialTime/4).Sub(now); hold > 0 {
			w.holds, w.start = true, make(chan struct{})
		}
	}
	p.waiting = append(p.waiting, w)
	if w.holds {
		p.refillLocked(now) // the reserve has one less
	}
	p.mu.Unlock()
	go func() {
		var conn stat.Connection
		err := errPreconnectClosed
		if w.start != nil {
			p.hold(w, dialCtx, hold)
		}
		if w.start == nil || p.wanted(w) {
			conn, err = dial(dialCtx)
		}
		cancel()
		p.mu.Lock()
		defer p.mu.Unlock()
		if err == nil && p.path == w.path {
			p.tookLocked(time.Since(w.began))
		}
		switch {
		case w.served:
			p.finished(w, conn, err)
			p.wg.Done()
		case w.gone:
			if w.limit != nil {
				w.limit.Stop()
			}
			if conn != nil {
				discardPreconnect(conn)
			}
		default:
			p.leave(w)
			own <- result{conn, err}
		}
	}()
	select {
	case conn := <-w.spare:
		preconnectRaced.Add(1)
		return conn, nil
	case r := <-own:
		return r.conn, r.err
	case <-ctx.Done():
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	select { // what came at the same moment belongs to nobody
	case conn := <-w.spare:
		discardPreconnect(conn)
	case r := <-own:
		if r.conn != nil {
			discardPreconnect(r.conn)
		}
	default:
		w.gone = true
		p.leave(w)
		cancel()
	}
	return nil, ctx.Err()
}

// hold keeps w's own dial back while a dial of the reserve is under way for it, for limit at most.
func (p *preconnectPool) hold(w *preconnectWaiter, ctx context.Context, limit time.Duration) {
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-w.start:
	case <-ctx.Done():
	}
}

// wanted ends w's holding on, and tells whether it is to dial now: not when it has its connection or its request ended,
// nor when the outbound has closed, after which nothing is dialed.
func (p *preconnectPool) wanted(w *preconnectWaiter) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	w.holds, w.began = false, time.Now()
	return !w.gone && !p.closed
}

// leave takes w off the waiting requests. mu is held.
func (p *preconnectPool) leave(w *preconnectWaiter) {
	if i := slices.Index(p.waiting, w); i >= 0 {
		p.waiting = slices.Delete(p.waiting, i, i+1)
	}
}

// expire drops an unused spare at the end of its lifetime. It is replaced only
// inside the policy's warm window after a real request (never in normal builds),
// so an idle device stops making connections once that window has passed.
func (p *preconnectPool) expire(spare *preconnectSpare) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i, s := range p.ready {
		if s == spare {
			p.ready = append(p.ready[:i], p.ready[i+1:]...)
			discardPreconnect(s.conn)
			if now := time.Now(); !p.closed && p.policy.warm > 0 && now.Sub(p.lastDemand) < p.policy.warm {
				p.refillLocked(now)
			}
			return
		}
	}
}

// A reserve has never carried application data. Close the raw TLS transport
// directly: TLS close_notify may block for five seconds and must not stall the
// pool lock or a request falling back to its normal dial.
func discardPreconnect(conn stat.Connection) {
	conn = stat.TryUnwrapStatsConn(conn)
	if conn == nil {
		return
	}
	if tlsConn, ok := conn.(interface{ NetConn() net.Conn }); ok {
		conn = tlsConn.NetConn()
	}
	conn.Close()
}

func (p *preconnectPool) Close() {
	pools.Lock()
	delete(pools.open, p)
	pools.Unlock()
	p.mu.Lock()
	p.closed = true
	p.cancel()
	if p.rescue != nil {
		p.rescue.Stop()
	}
	for _, spare := range p.ready {
		spare.timer.Stop()
		discardPreconnect(spare.conn)
	}
	p.ready = nil
	p.mu.Unlock()
	// No worker can be added after closed is set under mu. Real TCP/REALITY
	// dialing honors this cancellation; wait for owned sockets to be released.
	p.wg.Wait()
}

func (h *Handler) takePreconnect(ctx context.Context, dialer internet.Dialer) stat.Connection {
	// Health checks must test a new connection without stealing a warm app spare
	// or manufacturing app demand that would refill an otherwise idle reserve.
	if session.IsPreconnectDisabled(ctx) {
		return nil
	}
	if pool := h.reserve(ctx, dialer); pool != nil {
		return pool.Take()
	}
	return nil
}

// dialRequest makes the connection of a request that takePreconnect had no spare for (preconnectPool.Dial).
// A closed handler dials nothing: a request that waited through the engine's Stop, or whose dial failed after it, must
// not open connections to a server the device has just left (errPreconnectClosed, which ends Process's retries).
func (h *Handler) dialRequest(ctx context.Context, dialer internet.Dialer) (stat.Connection, error) {
	h.preMu.Lock()
	closed := h.preClosed
	h.preMu.Unlock()
	if closed {
		return nil, errPreconnectClosed
	}
	if h.testpre == 0 || h.reverse != nil || raceOff.Load() || session.IsPreconnectDisabled(ctx) {
		return h.dialServer(ctx, dialer)
	}
	pool := h.reserve(ctx, dialer)
	if pool == nil {
		return nil, errPreconnectClosed
	}
	// The dial may outlive the request, whose Outbound changes while it runs: it gets a copy.
	outbounds := slices.Clone(session.OutboundsFromContext(ctx))
	if last := len(outbounds) - 1; last >= 0 {
		ob := *outbounds[last]
		outbounds[last] = &ob
	}
	return pool.Dial(ctx, func(dialCtx context.Context) (stat.Connection, error) {
		return h.dialServer(session.ContextWithOutbounds(dialCtx, outbounds), dialer)
	})
}

// PrefillPreconnects fills the reserve without a request, for an embedder that knows one is about to come (the
// Rantau engine, only when asked to: docs/PRECONNECT.md). It returns at once; dialer is the outbound's own handler.
func (h *Handler) PrefillPreconnects(dialer internet.Dialer) {
	if h.testpre == 0 || h.reverse != nil {
		return
	}
	if pool := h.reserve(context.Background(), dialer); pool != nil {
		pool.Prefill()
	}
}

// ExpectRequest announces a request to the server that comes about a round trip from now (preconnectPool.Expect), for an
// embedder that sees the lookup before it. It returns at once; dialer is the outbound's own handler. Nothing happens
// while the race is off (SetPreconnectRace), whose waiting the announced request needs, or with SetPreconnectAhead(0).
func (h *Handler) ExpectRequest(dialer internet.Dialer) {
	if h.testpre == 0 || h.reverse != nil || raceOff.Load() || aheadLess.Load() == preconnectBurstMax {
		return
	}
	if pool := h.reserve(context.Background(), dialer); pool != nil {
		pool.Expect()
	}
}

// reserve is the handler's pool, made on first use; nil once the handler is closed.
func (h *Handler) reserve(ctx context.Context, dialer internet.Dialer) *preconnectPool {
	h.preMu.Lock()
	defer h.preMu.Unlock()
	if h.preClosed {
		return nil
	}
	if h.prePool == nil {
		// The pool owns its lifetime. Preserve gateway/source routing values in a
		// private session, never mutable per-request Outbound pointers or cancellation.
		outbounds := session.OutboundsFromContext(ctx)
		var template session.Outbound
		if len(outbounds) > 0 {
			template.Gateway = outbounds[len(outbounds)-1].Gateway
		}
		template.Name = "vless"
		template.Target = h.server.Destination
		var inbound *session.Inbound
		if in := session.InboundFromContext(ctx); in != nil {
			inbound = &session.Inbound{Source: in.Source, Local: in.Local}
		}
		h.prePool = newPreconnectPool(int(h.testpre), func(ctx context.Context) (stat.Connection, error) {
			ob := template
			ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{&ob})
			if inbound != nil {
				copy := *inbound
				ctx = session.ContextWithInbound(ctx, &copy)
			}
			ctx = xctx.ContextWithID(ctx, session.NewID())
			ctx = session.ContextWithPreconnect(ctx)
			return h.dialServer(ctx, dialer)
		})
	}
	return h.prePool
}
