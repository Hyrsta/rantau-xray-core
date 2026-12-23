package outbound

import (
	"context"
	gonet "net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// sizeServer is dialed over a real TCP connection, answers with size bytes and ends when the test says so.
type sizeServer struct {
	pipeServer
	listener gonet.Listener
	size     int
	end      chan struct{}
}

func (s sizeServer) Dial(context.Context, xnet.Destination) (stat.Connection, error) {
	near, err := gonet.Dial("tcp", s.listener.Addr().String())
	if err != nil {
		return nil, err
	}
	far, err := s.listener.Accept()
	if err != nil {
		return nil, err
	}
	go func() {
		defer far.Close()
		_, _ = far.Write(make([]byte, 2+s.size)) // version 0, no addons, the answer
		<-s.end
	}()
	return near, nil
}

type countAll struct {
	mu   sync.Mutex
	n    int
	want int
	full chan struct{}
}

func (c *countAll) WriteMultiBuffer(mb buf.MultiBuffer) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.n += int(mb.Len()); c.n >= c.want && c.full != nil {
		close(c.full)
		c.full = nil
	}
	buf.ReleaseMulti(mb)
	return nil
}

// Through the outbound itself, on every system: a connection asks for more room once it has brought roomAfter bytes and
// not before, no more than roomConns have it at a time, and one that ends gives its place back.
func TestOnlyLongDownloadsAskForRoom(t *testing.T) {
	var mu sync.Mutex
	var asked []int
	defer func(was func(*gonet.TCPConn, int) bool) { widen = was }(widen)
	widen = func(_ *gonet.TCPConn, want int) bool {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, want)
		return true
	}
	listener, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	// start brings size bytes through a connection and leaves it open; the function it returns ends it.
	start := func(size int) (end func()) {
		h := &Handler{policyManager: quickPolicy{}, server: &protocol.ServerSpec{
			Destination: xnet.TCPDestination(xnet.ParseAddress("198.51.100.1"), 443),
			User:        &protocol.MemoryUser{Account: &vless.MemoryAccount{ID: protocol.NewID(uuid.New())}},
		}}
		ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
			Target: xnet.TCPDestination(xnet.ParseAddress("198.51.100.10"), 80),
		}})
		server := sizeServer{listener: listener, size: size, end: make(chan struct{})}
		full, over := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(over)
			_ = h.Process(ctx, &transport.Link{Reader: &heldReader{hold: server.end}, Writer: &countAll{want: size, full: full}}, server)
		}()
		select {
		case <-full:
		case <-time.After(20 * time.Second):
			t.Error("the answer did not come")
		}
		return func() {
			close(server.end)
			select {
			case <-over:
			case <-time.After(20 * time.Second):
				t.Error("the connection did not end")
			}
			_ = h.Close()
		}
	}
	asks := func() []int { mu.Lock(); defer mu.Unlock(); return slices.Clone(asked) }

	start(roomAfter - 1)()
	if got := asks(); len(got) != 0 {
		t.Fatalf("a connection that brought less than roomAfter asked for room: %v", got)
	}
	var ends []func()
	for range roomConns + 2 {
		ends = append(ends, start(2*roomAfter))
	}
	if got := asks(); len(got) != roomConns || got[0] != roomWanted {
		t.Fatalf("%d long downloads asked for %v, want %d times %d", len(ends), got, roomConns, roomWanted)
	}
	for _, end := range ends {
		end()
	}
	if n := roomy.Load(); n != 0 {
		t.Fatalf("%d places still taken after every connection ended", n)
	}
	start(roomAfter)()
	if got := asks(); len(got) != roomConns+1 {
		t.Fatalf("a download after the others ended did not ask for room: %v", got)
	}
}

// heldReader gives a request, then nothing until the connection is over.
type heldReader struct {
	sent bool
	hold <-chan struct{}
}

func (r *heldReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if !r.sent {
		r.sent = true
		return buf.MultiBuffer{buf.FromBytes([]byte("ping"))}, nil
	}
	<-r.hold
	return nil, context.Canceled
}
