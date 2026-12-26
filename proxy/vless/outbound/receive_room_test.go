package outbound

import (
	"context"
	"io"
	gonet "net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/calls"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// sizeServer is dialed over a real TCP connection, takes what is sent to it, answers with size bytes and ends when the
// test says so, or at once.
type sizeServer struct {
	pipeServer
	listener gonet.Listener
	size     int
	leaves   bool
	end      chan struct{}
}

var oneDial sync.Mutex

func (s sizeServer) Dial(context.Context, xnet.Destination) (stat.Connection, error) {
	oneDial.Lock() // the next connection accepted is this one
	defer oneDial.Unlock()
	near, err := gonet.Dial("tcp", s.listener.Addr().String())
	if err != nil {
		return nil, err
	}
	far, err := s.listener.Accept()
	if err != nil {
		return nil, err
	}
	go func() { _, _ = io.Copy(io.Discard, far) }()
	go func() {
		defer far.Close()
		_, err := far.Write(make([]byte, 2+s.size)) // version 0, no addons, the answer
		if err == nil && !s.leaves {                // a busy computer may refuse it: no buffer space
			<-s.end
		}
	}()
	return near, nil
}

type countAll struct {
	mu   sync.Mutex
	n    int
	want int
	full chan struct{}
	fail bool // the app takes no more than want
}

func (c *countAll) WriteMultiBuffer(mb buf.MultiBuffer) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.n += int(mb.Len()); c.n >= c.want && c.full != nil {
		close(c.full)
		c.full = nil
	}
	buf.ReleaseMulti(mb)
	if c.fail && c.n >= c.want {
		return io.ErrClosedPipe
	}
	return nil
}

// roomTest makes the clock the test's own, has a call on all the time, lets every look find new losses and a full queue,
// and counts who asks for room.
type roomTest struct {
	t        *testing.T
	listener gonet.Listener
	clock    atomic.Int64 // nanoseconds
	lost     atomic.Uint32
	mu       sync.Mutex
	asked    []int
	held     []int // the buffers set afterwards
}

// What a connection can hold with the room and without.
const (
	roomMost  = roomWanted
	roomUsual = 2 << 20
)

func newRoomTest(t *testing.T) *roomTest {
	r := &roomTest{t: t}
	wasWiden, wasHold, wasLine, wasCall, wasNow := widen, hold, lineNow, callIsOn, roomNow
	t.Cleanup(func() { widen, hold, lineNow, callIsOn, roomNow = wasWiden, wasHold, wasLine, wasCall, wasNow })
	widen = func(_ *gonet.TCPConn, want int) (int, int, bool) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.asked = append(r.asked, want)
		return roomMost, roomUsual, true
	}
	hold = func(_ *gonet.TCPConn, buffer, room int) bool {
		if room != roomMost {
			r.t.Errorf("a room of %d", room)
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		r.held = append(r.held, buffer)
		return true
	}
	callIsOn = func() bool { return true }
	lineNow = func(*gonet.TCPConn) lineState { return lineState{late: r.lost.Add(roomLate), counts: true} }
	roomNow = func() time.Time { return time.Unix(1, r.clock.Load()) }
	var err error
	if r.listener, err = gonet.Listen("tcp", "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.listener.Close() })
	return r
}

func (r *roomTest) pass(d time.Duration) { r.clock.Add(int64(d)) }
func (r *roomTest) asks() []int          { r.mu.Lock(); defer r.mu.Unlock(); return slices.Clone(r.asked) }
func (r *roomTest) buffers() []int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.held)
}

// wantNone waits until no connection counts as a download or has the room: Process returns with the first of its two
// directions that fails, the other one follows.
func (r *roomTest) wantNone() {
	r.t.Helper()
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(time.Millisecond) {
		downloads.Lock()
		n, wide := len(downloads.looked), roomy.Load()
		downloads.Unlock()
		if n == 0 && wide == 0 {
			return
		}
		if time.Now().After(end) {
			r.t.Fatalf("%d downloads and %d places left after every connection ended", n, wide)
		}
	}
}

// process sends size bytes up through the outbound to the server and brings its answer to the app.
func (r *roomTest) process(ctx context.Context, up int, server sizeServer, app buf.Writer) {
	h := &Handler{policyManager: quickPolicy{}, server: &protocol.ServerSpec{
		Destination: xnet.TCPDestination(xnet.ParseAddress("198.51.100.1"), 443),
		User:        &protocol.MemoryUser{Account: &vless.MemoryAccount{ID: protocol.NewID(uuid.New())}},
	}}
	defer h.Close()
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: xnet.TCPDestination(xnet.ParseAddress("198.51.100.10"), 80)}})
	_ = h.Process(ctx, &transport.Link{Reader: &heldReader{size: up, hold: server.end}, Writer: app}, server)
}

// start brings up bytes to a server and down bytes from it and leaves the connection open; the function it returns ends
// it.
func (r *roomTest) start(up, down int) (end func()) {
	r.t.Helper()
	server := sizeServer{listener: r.listener, size: down, end: make(chan struct{})}
	full, over := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(over)
		r.process(context.Background(), up, server, &countAll{want: down, full: full})
	}()
	select {
	case <-full:
	case <-time.After(20 * time.Second):
		r.t.Fatal("the answer did not come")
	}
	return func() {
		close(server.end)
		select {
		case <-over:
		case <-time.After(20 * time.Second):
			r.t.Error("the connection did not end")
		}
	}
}

// roomFrom is the least a connection has brought when it asks for room beside a call, if every look finds new losses and it is alone;
// roomSure is enough for it however the data is cut into pieces.
const (
	roomFrom = roomAfter + (roomLossy-1)*roomAgain
	roomSure = roomFrom + roomAgain/2
)

// Through the outbound itself, on every system: a connection asks for more room after roomLossy looks and not before, no
// more than roomConns have it at a time, and one that ends gives its place back.
func TestOnlyLongDownloadsAskForRoom(t *testing.T) {
	r := newRoomTest(t)
	r.start(0, roomFrom-1)()
	if got := r.asks(); len(got) != 0 {
		t.Fatalf("a connection that brought less than roomFrom asked for room: %v", got)
	}
	var ends []func()
	for range roomConns + 2 {
		ends = append(ends, r.start(0, roomSure))
		r.pass(roomBeside) // it is idle now
	}
	if got := r.asks(); len(got) != roomConns || got[0] != roomWanted {
		t.Fatalf("%d long downloads asked for %v, want %d times %d", len(ends), got, roomConns, roomWanted)
	}
	for _, end := range ends {
		end()
	}
	r.wantNone()
	r.start(0, roomSure)()
	if got := r.asks(); len(got) != roomConns+1 {
		t.Fatalf("a download after the others ended did not ask for room: %v", got)
	}
	r.wantNone()
}

// What goes up is no download: it neither asks for room nor keeps another from it.
func TestAnUploadIsNoOtherDownload(t *testing.T) {
	r := newRoomTest(t)
	upload := r.start(3*roomAfter, 1000)
	if got := r.asks(); len(got) != 0 {
		t.Fatalf("an upload asked for room: %v", got)
	}
	r.start(0, roomSure)()
	if got := r.asks(); len(got) != 1 {
		t.Fatalf("a download beside an upload asked for %v", got)
	}
	upload()
	r.wantNone()
}

// However connections end (the server leaves, the app takes no more, the request is given up), none of them counts as
// a running download afterwards: otherwise nobody would get the room any more.
func TestBrokenDownloadsDoNotCount(t *testing.T) {
	r := newRoomTest(t)
	clock := roomNow
	roomNow = func() time.Time { r.pass(roomBeside); return clock() } // every look finds the others idle: some get the room
	var wait sync.WaitGroup
	for i := range 24 {
		wait.Go(func() {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			server := sizeServer{listener: r.listener, size: 2 * roomSure, end: make(chan struct{})}
			app := &countAll{want: roomAfter + i%7*roomAgain/2, full: make(chan struct{})}
			switch full := app.full; i % 4 {
			case 0:
				server.leaves = true
			case 1:
				app.fail = true
			case 2:
				go func() { <-full; cancel() }()
			case 3:
				go func() { <-full; close(server.end) }()
			}
			if i%4 != 3 {
				defer close(server.end)
			}
			over := make(chan struct{})
			go func() { defer close(over); r.process(ctx, 0, server, app) }()
			select {
			case <-over:
			case <-time.After(20 * time.Second):
				t.Errorf("connection %d did not end", i)
			}
		})
	}
	wait.Wait()
	r.wantNone()
	roomNow = clock
	before := len(r.asks())
	if before == 0 {
		t.Fatal("none of them had the room")
	}
	r.start(0, roomSure)()
	if got := r.asks(); len(got) != before+1 {
		t.Fatalf("a download after the broken ones did not ask for room: %v", got[before:])
	}
}

// With SetReceiveRoom(false) a connection is never looked at, however long and lossy; one that begins after it is on
// again is.
func TestRoomOff(t *testing.T) {
	r := newRoomTest(t)
	SetReceiveRoom(false)
	defer SetReceiveRoom(true)
	r.start(0, roomSure)()
	if got := r.asks(); len(got) != 0 {
		t.Fatalf("asked for %v", got)
	}
	SetReceiveRoom(true)
	r.start(0, roomSure)()
	if got := r.asks(); len(got) != 1 {
		t.Fatalf("on again: %v", got)
	}
}

// roomDownload is one connection's roomWriter, without the outbound.
type roomDownload struct {
	*roomWriter
	t *testing.T
}

func (r *roomTest) download() roomDownload {
	r.t.Helper()
	conn, err := gonet.Dial("tcp", r.listener.Addr().String())
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { conn.Close() })
	w := newRoomWriter(buf.Discard, conn)
	r.t.Cleanup(w.done)
	return roomDownload{w, r.t}
}

func (d roomDownload) bring(n int) {
	d.t.Helper()
	for ; n > 0; n -= buf.Size {
		b := buf.New()
		b.Extend(int32(min(n, buf.Size)))
		if err := d.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
			d.t.Fatal(err)
		}
	}
}

// Beside a call a connection asks for room after roomLossy looks in a row that found new packets out of order: not without any, not
// for those of its own start, not where the kernel does not count them, and not again after it has the room.
func TestRoomOnlyOnALineThatLoses(t *testing.T) {
	r := newRoomTest(t)
	const unknown = 1 << 31
	for _, c := range []struct {
		name  string
		lost  []uint32 // the kernel's count at each look; the last one stays
		looks int      // the look at which it asks for room; 0: never
	}{
		{"none", []uint32{0}, 0},
		{"some at the start", []uint32{1700}, 0},
		{"at the start, its tail and one more", []uint32{1700, 1714, 2540}, 0}, // seen with a short queue
		{"always", []uint32{3000, 3000 + roomLate, 3900}, 3},
		{"now and then", []uint32{800, 1600, 1600, 2400, 3200, 3200 + roomLate - 1, 4000}, 0},
		{"later", []uint32{0, 0, 0, 700, 1500, 2300}, 6},
		{"a kernel that does not count", []uint32{unknown}, 0},
		{"no answer once", []uint32{800, 1600, unknown, 1600, 2400, 3200, 4000}, 7},
	} {
		asked, looks := 0, 0
		widen = func(*gonet.TCPConn, int) (int, int, bool) { asked = looks; return roomMost, roomUsual, true }
		lineNow = func(*gonet.TCPConn) lineState {
			looks++
			n := c.lost[min(looks, len(c.lost))-1]
			return lineState{late: n, counts: n != unknown}
		}
		d := r.download()
		d.bring(roomAfter - buf.Size)
		if looks != 0 {
			t.Fatal("looked before the connection had brought enough")
		}
		d.bring(buf.Size + 11*roomAgain)
		if want := c.looks; asked != want || looks != 12 {
			t.Errorf("%s: asked at look %d of %d, want %d", c.name, asked, looks, want)
		}
		d.done()
		r.wantNone()
	}
}

// Beside a call nobody asks for room while another download runs, and what was lost meanwhile does not count afterwards. Another
// download is a connection that has brought roomAfter bytes and roomAgain more within the last roomBeside.
func TestRoomOnlyForTheOnlyDownload(t *testing.T) {
	const slice = roomBeside / 5
	for _, c := range []struct {
		name string
		// other is what the other connection does before each of the download's looks; it has brought roomAfter before.
		other func(r *roomTest, d roomDownload, look int)
		looks int // the look at which the download asks for room; 0: never
	}{
		{"runs as fast", func(_ *roomTest, d roomDownload, _ int) { d.bring(roomAgain) }, 0},
		{"brings just enough", func(_ *roomTest, d roomDownload, look int) {
			if look%4 == 1 { // every 4 slices
				d.bring(roomAgain)
			}
		}, 0},
		{"is slower than that", func(_ *roomTest, d roomDownload, look int) {
			if look%9 == 1 { // every 9 slices: 5 after its look the download is alone
				d.bring(roomAgain)
			}
		}, 8},
		{"is idle", func(*roomTest, roomDownload, int) {}, 7}, // 5 slices after its last look, then roomLossy looks
		{"closes", func(_ *roomTest, d roomDownload, look int) {
			if look < 3 {
				d.bring(roomAgain)
			} else if look == 3 {
				d.done()
			}
		}, 5},
		{"is a video in bursts", func(_ *roomTest, d roomDownload, look int) {
			if look%5 == 1 { // 3 MB, then a pause of 4 slices
				d.bring(3 * roomAgain)
			}
		}, 0},
		{"has the room itself", func(_ *roomTest, d roomDownload, look int) {
			d.wide, d.most = true, roomMost
			d.bring(roomAgain)
			d.wide = false
		}, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRoomTest(t)
			other, d := r.download(), r.download()
			other.bring(roomAfter)
			d.bring(roomAfter - roomAgain)
			asked := 0
			for look := 1; look <= 20 && asked == 0; look++ {
				r.pass(slice)
				c.other(r, other, look)
				before := len(r.asks())
				d.bring(roomAgain)
				if len(r.asks()) > before {
					asked = look
				}
			}
			if asked != c.looks {
				t.Fatalf("asked at look %d, want %d", asked, c.looks)
			}
			d.done()
			other.done()
			r.wantNone()
		})
	}
}

// heldReader gives a request of size bytes and a few more, then nothing until the connection is over.
type heldReader struct {
	sent bool
	size int
	hold <-chan struct{}
}

func (r *heldReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if !r.sent {
		r.sent = true
		return buf.MultiBuffer{buf.FromBytes([]byte("ping"))}, nil
	}
	if r.size > 0 {
		b := buf.New()
		b.Extend(int32(min(r.size, buf.Size)))
		r.size -= int(b.Len())
		return buf.MultiBuffer{b}, nil
	}
	<-r.hold
	return nil, context.Canceled
}

// Without a call every download gets the room at its first look, whatever the line does and whoever else downloads, and
// gives its place back.
func TestEveryDownloadHasTheRoomWithoutACall(t *testing.T) {
	r := newRoomTest(t)
	callIsOn = func() bool { return false }
	lineNow = func(*gonet.TCPConn) lineState { return lineState{counts: true} }
	r.start(0, roomAfter/2)()
	if got := r.asks(); len(got) != 0 {
		t.Fatalf("less than a download asked for %v", got)
	}
	var ends []func()
	for range roomConns + 2 {
		ends = append(ends, r.start(0, roomAfter+roomAgain))
	}
	if got := r.asks(); len(got) != roomConns {
		t.Fatalf("%d downloads asked for %v, want %d", len(ends), got, roomConns)
	}
	for _, end := range ends {
		end()
	}
	r.wantNone()
}

// A download gets no room while much waits for the app to read it, but at the first look at which it does not.
func TestNoRoomWhileTheAppDoesNotRead(t *testing.T) {
	r := newRoomTest(t)
	callIsOn = func() bool { return false }
	full := true
	lineNow = func(*gonet.TCPConn) lineState { return lineState{counts: true, full: full} }
	d := r.download()
	d.bring(roomAfter + 2*roomAgain)
	if got := r.asks(); len(got) != 0 {
		t.Fatalf("asked for %v while the app did not read", got)
	}
	full = false
	d.bring(roomAgain)
	if got := r.asks(); len(got) != 1 {
		t.Fatalf("asked for %v when the app read again", got)
	}
}

// A call takes the room back at once where the queue stands, later where it stands later, and not from the only download
// on a line that loses packets: once 2 MB more have come. After the call it has the room again.
func TestACallTakesTheRoomBack(t *testing.T) {
	const least = 200 * time.Millisecond
	for _, c := range []struct {
		name   string
		trip   func(look int) time.Duration
		loses  bool
		beside bool
		want   []int // the buffers set for one download: when the call takes the room, and at the first look after it
	}{
		{"the queue stands", func(int) time.Duration { return least + roomQueue }, false, false,
			[]int{roomUsual, roomMost}},
		{"the kernel does not say", func(int) time.Duration { return 0 }, false, false,
			[]int{roomUsual, roomMost}},
		{"no queue", func(int) time.Duration { return least + roomQueue - time.Millisecond }, false, false, nil},
		{"a queue at the second look", func(look int) time.Duration {
			if look < 2 {
				return least
			}
			return 2 * least
		}, false, false, []int{roomMost}},
		{"the line loses packets", func(int) time.Duration { return 2 * least }, true, false, nil},
		{"it does, but another download runs", func(int) time.Duration { return 2 * least }, true, true,
			[]int{roomUsual, roomMost}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRoomTest(t)
			call, look := false, 0
			callIsOn = func() bool { return call }
			lineNow = func(*gonet.TCPConn) lineState {
				line := lineState{counts: true, trip: c.trip(look), least: least}
				if c.loses {
					line.late = r.lost.Add(roomLate)
				}
				return line
			}
			d := r.download()
			d.bring(roomAfter + 3*roomAgain)
			if got := r.asks(); len(got) != 1 {
				t.Fatalf("asked for %v", got)
			}
			other := func() {
				if c.beside {
					o := r.download()
					o.never = true
					o.bring(roomAfter)
				}
			}
			other()
			if c.beside {
				d.bring(roomAgain)
			}
			call = true
			makeWay()
			for look = 1; look <= 3; look++ {
				other()
				d.bring(roomAgain)
			}
			call = false
			d.bring(2 * roomAgain)
			if got := r.buffers(); !slices.Equal(got, c.want) {
				t.Fatalf("buffers %v, want %v", got, c.want)
			}
			if got := r.asks(); len(got) != 1 {
				t.Fatalf("asked for %v", got)
			}
		})
	}
}

// The buffer gets smaller when 2 MB more have come, wherever the last look was; once is enough.
func TestTheBufferGoesTwoMegabytesLater(t *testing.T) {
	r := newRoomTest(t)
	call := false
	callIsOn = func() bool { return call }
	lineNow = func(*gonet.TCPConn) lineState { return lineState{counts: true} }
	d := r.download()
	d.bring(roomAfter + roomAgain/2)
	call = true
	makeWay()
	for _, step := range []struct {
		bring int
		want  []int
	}{{roomMost/2 - buf.Size, nil}, {buf.Size, []int{roomUsual}}, {3 * roomAgain, []int{roomUsual}}} {
		d.bring(step.bring)
		if got := r.buffers(); !slices.Equal(got, step.want) {
			t.Fatalf("after %d more bytes buffers %v, want %v", step.bring, got, step.want)
		}
	}
}

// A download that began when the queue stood already knows no shorter round trip than that: another's counts.
func TestTheShortestRoundTripIsThatOfAllDownloads(t *testing.T) {
	r := newRoomTest(t)
	call, trip := false, 200*time.Millisecond
	callIsOn = func() bool { return call }
	lineNow = func(*gonet.TCPConn) lineState { return lineState{counts: true, trip: trip, least: trip} }
	first := r.download()
	first.bring(roomAfter)
	trip += roomQueue
	d := r.download()
	d.bring(roomAfter)
	first.never = true // only the second one is asked about
	call = true
	d.bring(roomAgain + roomMost/2)
	if got := r.buffers(); !slices.Equal(got, []int{roomUsual}) {
		t.Fatalf("buffers %v, want %v", got, []int{roomUsual})
	}
}

// Where the system gives no room (it gives enough by itself, or refuses), it is asked once.
func TestASystemWithoutRoomIsAskedOnce(t *testing.T) {
	r := newRoomTest(t)
	callIsOn = func() bool { return false }
	give := widen
	widen = func(tcp *gonet.TCPConn, want int) (int, int, bool) {
		give(tcp, want)
		return 0, 0, false
	}
	d := r.download()
	d.bring(roomAfter + 5*roomAgain)
	if got := r.asks(); len(got) != 1 {
		t.Fatalf("asked for %v", got)
	}
	d.done()
	r.wantNone()
}

// The first small packets both ways make way, without a look at the downloads.
func TestACallIsSeenAtOnce(t *testing.T) {
	r := newRoomTest(t)
	calls.Forget()
	defer calls.Forget()
	callIsOn = calls.On
	d := r.download()
	d.bring(roomAfter)
	var flow calls.Flow
	for range 25 {
		flow.Up(172)
		flow.Down(172)
	}
	back := func() bool { downloads.Lock(); defer downloads.Unlock(); return d.back }
	for end := time.Now().Add(20 * time.Second); !back(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the download kept the room")
		}
	}
	d.done()
	r.wantNone()
}
