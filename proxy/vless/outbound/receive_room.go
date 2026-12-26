package outbound

import (
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/calls"
	"github.com/xtls/xray-core/proxy"
)

// Android sets how much one connection may hold on the way to the phone by the kind of network: 16 MB on mobile data
// but 2 MB on Wi-Fi, of which half to two thirds is real data. On a long line (China to Tokyo or Jakarta, 150-250 ms)
// that is too little for a fast one, and on one that loses packets what came after a lost packet fills that room until
// the lost one is sent again, and the server has to stop. A connection that has brought roomAfter bytes gets roomWanted
// instead, or what the phone allows. A page or a chat never gets that far, so nothing changes for them. At most
// roomConns have it at a time, so a weak phone never holds more than 16 MB this way. The window an app offers says no
// more than a phone on mobile data says anyway, and the first packets stay as they were. 8 MB would be faster still on
// the longest lines (200 ms and 1 %: 40 against 33 Mbps), but what lies in the phone unread when a download is given up
// is the customer's data: 2 MB more than before with 4 MB of room, 6 MB more with 8.
//
// More data on the way than the line carries only waits in the line's queue. The downloads do not mind, a call beside
// them does (2026-12-25, 200 ms, 50 Mbps, three downloads: over 0.4 s late 17 to 29 % of the time with the room, 8 to 19
// without). So while a call or a game is on, a download gets the room only if roomLossy looks in a row have found that
// the line loses packets and that no other download runs, where the queue stays short; and one that has it gives it
// back where the queue stands. README.md has the figures.
const (
	roomAfter  = 4 << 20
	roomWanted = 4 << 20
	roomConns  = 4
	roomAgain  = 1 << 20 // how much a connection brings from one look to the next
	roomLossy  = 3       // looks in a row that must find new losses: a download also loses some while it speeds up
	roomLate   = 50      // new ones that count: a loss puts hundreds of the next packets out of order, fewer are its tail
	roomBeside = 5 * time.Second
	roomQueue  = 25 * time.Millisecond // the queue stands: the round trip is this much over the shortest
)

// lineState is what the kernel says of a connection.
type lineState struct {
	late        uint32 // packets that have come out of order
	counts      bool   // whether it says so: Linux 5.4 and later
	trip, least time.Duration
	full        bool // much waits for the app to read it: the window may be 0 (setRoom)
}

var (
	roomy    atomic.Int32   // connections that have the room now
	widen    = widenReceive // replaced by tests, like the next ones
	hold     = holdReceive
	lineNow  = readLineState
	callIsOn = calls.On
	roomNow  = time.Now
)

func init() { calls.OnBegin(makeWay) }

// roomOff: no connection is looked at (SetReceiveRoom).
var roomOff atomic.Bool

// SetReceiveRoom turns the larger room off and on (on unless told), for the connections that begin from now on: the
// embedder's way back without a new build.
func SetReceiveRoom(on bool) { roomOff.Store(!on) }

func newRoomWriter(w buf.Writer, conn net.Conn) *roomWriter {
	r := &roomWriter{Writer: w, conn: conn, left: roomAfter}
	if roomOff.Load() {
		r.left = 0 // never looks
	}
	return r
}

// downloads has every connection that has brought roomAfter bytes, until it is over.
var downloads = struct {
	sync.Mutex
	looked map[*roomWriter]time.Time // its last look
}{looked: map[*roomWriter]time.Time{}}

// roomWriter counts what a server connection brings, looks at roomAfter bytes and then every roomAgain, and gives it the
// room or takes it back.
type roomWriter struct {
	buf.Writer
	conn net.Conn
	left int
	all  atomic.Int64 // what it has brought
	// guarded by downloads
	tcp   *net.TCPConn
	seen  uint32        // out of order at the last look
	lossy int           // looks in a row that have found new ones
	needs bool          // roomLossy were, and no other download has run since: it keeps the room beside a call
	least time.Duration // its shortest round trip
	wide  bool          // it has the room
	never bool          // the system gives it none
	most  int           // its buffer with the room,
	usual int           // and without
	back  bool          // it gives the room back until the call is over,
	due   int64         // once it has brought so many bytes
}

func (w *roomWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if w.left > 0 {
		n := int(mb.Len())
		w.all.Add(int64(n))
		if w.left -= n; w.left <= 0 {
			w.look()
		}
	}
	return w.Writer.WriteMultiBuffer(mb)
}

func (w *roomWriter) look() {
	raw, _, _ := proxy.UnwrapRawConn(w.conn)
	tcp, ok := raw.(*net.TCPConn)
	if !ok {
		return
	}
	w.left = roomAgain
	line := lineNow(tcp)
	downloads.Lock()
	defer downloads.Unlock()
	w.tcp = tcp
	switch {
	case !w.alone():
		w.lossy, w.needs = 0, false
	case line.counts && line.late-w.seen >= roomLate:
		w.lossy++
		w.needs = w.needs || w.lossy >= roomLossy
	default:
		w.lossy = 0
	}
	if line.counts {
		w.seen = line.late
	}
	w.settle(line)
	if rest := w.due - w.all.Load(); w.back && rest > 0 {
		w.left = int(min(rest, roomAgain))
	}
}

// alone notes that this download goes on, and tells whether no other has looked in the last roomBeside: none brings
// roomAgain in that time.
func (w *roomWriter) alone() bool {
	now, alone := roomNow(), true
	for other, at := range downloads.looked {
		if other != w && now.Sub(at) < roomBeside {
			alone = false
		}
	}
	downloads.looked[w] = now
	return alone
}

// settle gives the connection the room or takes it back. downloads is locked.
func (w *roomWriter) settle(line lineState) {
	if line.least > 0 && (w.least == 0 || line.least < w.least) {
		w.least = line.least
	}
	call := callIsOn() && !w.needs
	switch all := w.all.Load(); {
	case w.wide && w.back && !call:
		w.back = !hold(w.tcp, w.most, w.most)
	case w.wide && w.back && all >= w.due:
		hold(w.tcp, w.usual, w.most)
		w.due = math.MaxInt64
	case w.wide && !w.back && call && queueStands(line):
		// Not at once: in the lab three downloads beside the call were 6 to 8 % slower so, with losses.
		w.back, w.due = true, all+int64(w.most/2)
	case !w.wide && !w.never && !call && !line.full && roomy.Load() < roomConns:
		if w.most, w.usual, w.wide = widen(w.tcp, roomWanted); w.wide {
			roomy.Add(1)
		} else {
			w.never = true
		}
	}
}

// queueStands: what is on the way waits in the line's queue. Where it does not (a line faster than the downloads), the
// room makes no call later.
func queueStands(line lineState) bool {
	least := line.least
	for w := range downloads.looked {
		if w.least > 0 {
			least = min(least, w.least)
		}
	}
	return line.trip == 0 || least == 0 || line.trip-least >= roomQueue
}

// makeWay: a call begins.
func makeWay() {
	downloads.Lock()
	defer downloads.Unlock()
	for w := range downloads.looked {
		w.settle(lineNow(w.tcp))
	}
}

// done: the connection brings nothing any more. It is no download any longer, and its place is free for another.
func (w *roomWriter) done() {
	downloads.Lock()
	defer downloads.Unlock()
	delete(downloads.looked, w)
	if w.wide {
		w.wide = false
		roomy.Add(-1)
	}
}
