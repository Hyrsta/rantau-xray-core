package outbound

import (
	"context"
	gonet "net"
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

// endingServer takes the connection and the request and ends it without an answer after a moment, as a VLESS server does whose
// own connection to the site failed.
type endingServer struct {
	pipeServer
	after time.Duration
}

func (s endingServer) Dial(context.Context, xnet.Destination) (stat.Connection, error) {
	near, far := gonet.Pipe()
	go func() {
		defer far.Close()
		go func() {
			chunk := make([]byte, 512)
			for {
				if _, err := far.Read(chunk); err != nil {
					return
				}
			}
		}()
		time.Sleep(s.after)
	}()
	return near, nil
}

// waitingReader gives mb and then nothing until the program leaves.
type waitingReader struct {
	mb   buf.MultiBuffer
	left chan struct{}
}

func (r *waitingReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if mb := r.mb; mb != nil {
		r.mb = nil
		return mb, nil
	}
	<-r.left
	return nil, context.Canceled
}

func TestTheAnswerObserverHearsWhetherASiteAnswered(t *testing.T) {
	var mu sync.Mutex
	var heard []bool
	SetAnswerObserver(func(_ context.Context, answered bool) { mu.Lock(); heard = append(heard, answered); mu.Unlock() })
	defer SetAnswerObserver(nil)
	h := &Handler{policyManager: quickPolicy{}, server: &protocol.ServerSpec{
		Destination: xnet.TCPDestination(xnet.ParseAddress("198.51.100.1"), 443),
		User:        &protocol.MemoryUser{Account: &vless.MemoryAccount{ID: protocol.NewID(uuid.New())}},
	}}
	defer h.Close()
	for _, c := range []struct {
		name   string
		udp    bool
		server interface {
			Dial(context.Context, xnet.Destination) (stat.Connection, error)
			DestIpAddress() xnet.IP
			SetOutboundGateway(context.Context, *session.Outbound)
		}
		leaves time.Duration // when the program closes; 0: it waits
		want   []bool
	}{
		{"an answer", false, pipeServer{}, 0, []bool{true}},
		{"the server ends it", false, endingServer{after: 50 * time.Millisecond}, 0, []bool{false}},
		{"the program closes first", false, endingServer{after: 400 * time.Millisecond}, 50 * time.Millisecond, nil},
		{"UDP that nothing answers", true, endingServer{after: 50 * time.Millisecond}, 0, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			mu.Lock()
			heard = nil
			mu.Unlock()
			target := xnet.TCPDestination(xnet.ParseAddress("198.51.100.10"), 80)
			if c.udp {
				target = xnet.UDPDestination(xnet.ParseAddress("198.51.100.10"), 53)
			}
			ctx, cancel := context.WithCancel(session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: target}}))
			defer cancel()
			reader := &waitingReader{mb: buf.MultiBuffer{buf.FromBytes([]byte("ping"))}, left: make(chan struct{})}
			if c.leaves > 0 {
				time.AfterFunc(c.leaves, func() { close(reader.left) })
			} else {
				defer close(reader.left)
			}
			ended := make(chan struct{})
			go func() {
				defer close(ended)
				_ = h.Process(ctx, &transport.Link{Reader: reader, Writer: &collect{}}, c.server)
			}()
			select {
			case <-ended:
			case <-time.After(time.Second):
			}
			time.Sleep(50 * time.Millisecond)
			mu.Lock()
			defer mu.Unlock()
			if len(heard) != len(c.want) || len(heard) == 1 && heard[0] != c.want[0] {
				t.Fatalf("heard %v, want %v", heard, c.want)
			}
		})
	}
}
