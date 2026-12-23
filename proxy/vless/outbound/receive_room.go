package outbound

import (
	"net"
	"sync/atomic"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/proxy"
)

// Android sets how much one connection may hold on the way to the phone by the kind of network: 16 MB on mobile data
// but 2 MB on Wi-Fi, of which half to two thirds is real data. On a long line that loses packets (China to Tokyo or
// Jakarta, 150-250 ms, 1 %) what came after a lost packet fills that room until the lost one is sent again, and the
// server has to stop. A connection that has brought roomAfter bytes gets roomWanted instead, or what the phone allows;
// a page or a chat never gets that far, so nothing changes for them. At most roomConns have it at a time, so a weak
// phone never holds more than 16 MB this way. The window an app offers says no more than a phone on mobile data says
// anyway, and the first packets stay as they were. 8 MB would be faster still on the longest lines (200 ms and 1 %: 40
// against 33 Mbps), but what lies in the phone unread when a download is given up is the customer's data: 2 MB more than
// before with 4 MB of room, 6 MB more with 8.
const (
	roomAfter  = 4 << 20
	roomWanted = 4 << 20
	roomConns  = 4
)

var (
	roomy atomic.Int32   // connections that have the room now
	widen = widenReceive // replaced by tests
)

// roomWriter counts what a server connection brings and widens it once.
type roomWriter struct {
	buf.Writer
	conn net.Conn
	left int
	wide bool
}

func (w *roomWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if w.left > 0 {
		if w.left -= int(mb.Len()); w.left <= 0 {
			w.widen()
		}
	}
	return w.Writer.WriteMultiBuffer(mb)
}

func (w *roomWriter) widen() {
	raw, _, _ := proxy.UnwrapRawConn(w.conn)
	tcp, ok := raw.(*net.TCPConn)
	if !ok {
		return
	}
	if w.wide = roomy.Add(1) <= roomConns && widen(tcp, roomWanted); !w.wide {
		roomy.Add(-1)
	}
}

// done gives the place to another connection; the connection brings nothing any more.
func (w *roomWriter) done() {
	if w.wide {
		w.wide = false
		roomy.Add(-1)
	}
}
