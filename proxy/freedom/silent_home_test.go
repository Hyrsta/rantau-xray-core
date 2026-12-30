package freedom

import (
	"context"
	"errors"
	"io"
	gonet "net"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xerrors "github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/pipe"
)

var (
	deadHome = net.TCPDestination(net.ParseAddress("101.9.9.9"), 443)
	goodHome = net.TCPDestination(net.ParseAddress("101.1.2.3"), 443)
)

func TestOtherHome(t *testing.T) {
	ip := net.ParseIP
	cases := []struct {
		name     string
		protocol string
		site     string
		target   net.Destination
		resolver *fakeResolver
		want     string
		asks     bool
	}{
		{"another home address", "tls", "cx.cnki.net", deadHome, &fakeResolver{ips: []net.IP{ip("101.1.2.3"), ip("101.1.2.4")}}, "101.1.2.3", true},
		{"plain HTTP", "http1", "cx.cnki.net", deadHome, &fakeResolver{ips: []net.IP{ip("101.1.2.3")}}, "101.1.2.3", true},
		{"foreign and local answers passed over", "tls", "cx.cnki.net", deadHome, &fakeResolver{ips: []net.IP{ip("43.1.1.1"), ip("10.0.0.1"), ip("101.1.2.3")}}, "101.1.2.3", true},
		{"the app's address is the answer", "tls", "cx.cnki.net", deadHome, &fakeResolver{ips: []net.IP{ip("101.9.9.9")}}, "", true},
		{"the app's address is in the answer", "tls", "cx.cnki.net", deadHome, &fakeResolver{ips: []net.IP{ip("101.1.2.3"), ip("101.9.9.9")}}, "", true},
		{"answer abroad", "tls", "cx.cnki.net", deadHome, &fakeResolver{ips: []net.IP{ip("43.1.1.1")}}, "", true},
		{"empty answer", "tls", "cx.cnki.net", deadHome, &fakeResolver{}, "", true},
		{"lookup failed", "tls", "cx.cnki.net", deadHome, &fakeResolver{ips: []net.IP{ip("101.1.2.3")}, err: errors.New("timeout")}, "", true},
		{"address abroad", "tls", "cx.cnki.net", net.TCPDestination(net.ParseAddress("43.1.1.1"), 443), &fakeResolver{ips: []net.IP{ip("101.1.2.3")}}, "", false},
		{"no name", "tls", "", deadHome, &fakeResolver{ips: []net.IP{ip("101.1.2.3")}}, "", false},
		{"other protocol", "bittorrent", "cx.cnki.net", deadHome, &fakeResolver{ips: []net.IP{ip("101.1.2.3")}}, "", false},
		{"HTTP/3", "quic", "cx.cnki.net", net.UDPDestination(net.ParseAddress("101.9.9.9"), 443), &fakeResolver{ips: []net.IP{ip("101.1.2.3")}}, "", false},
		{"IPv6", "tls", "cx.cnki.net", net.TCPDestination(net.ParseAddress("2402:4e00::1"), 443), &fakeResolver{ips: []net.IP{ip("101.1.2.3")}}, "", false},
		{"domain", "tls", "cx.cnki.net", net.TCPDestination(net.DomainAddress("cx.cnki.net"), 443), &fakeResolver{ips: []net.IP{ip("101.1.2.3")}}, "", false},
	}
	for _, c := range cases {
		ctx, ob := sniffed(c.protocol, c.site, c.target)
		got, ok := otherHome(ctx, testHome, c.resolver, ob, c.target)
		if ok != (c.want != "") || ok && got != net.TCPDestination(net.ParseAddress(c.want), 443) {
			t.Errorf("%s: got %v %v, want %q", c.name, got, ok, c.want)
		}
		if asked := c.resolver.lookups > 0; asked != c.asks {
			t.Errorf("%s: looked up %d times, want lookup %v", c.name, c.resolver.lookups, c.asks)
		}
	}
	ctx, ob := sniffed("tls", "cx.cnki.net", deadHome)
	if _, ok := otherHome(ctx, nil, &fakeResolver{ips: []net.IP{ip("101.1.2.3")}}, ob, deadHome); ok {
		t.Error("an instance that did not opt in gets a second address")
	}
}

// closeConn tells when it was closed.
type closeConn struct {
	gonet.Conn
	closed atomic.Bool
}

func (c *closeConn) Close() error { c.closed.Store(true); return nil }

// scripted answers each address in its own way and keeps the order of the dials.
type scripted struct {
	mu     sync.Mutex
	dials  []net.Destination
	answer map[net.Address]func(context.Context) (stat.Connection, error)
}

func (s *scripted) dial(ctx context.Context, dest net.Destination) (stat.Connection, error) {
	s.mu.Lock()
	s.dials = append(s.dials, dest)
	s.mu.Unlock()
	return s.answer[dest.Address](ctx)
}

func (s *scripted) dialed() []net.Destination {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]net.Destination(nil), s.dials...)
}

func connects(c stat.Connection, after time.Duration) func(context.Context) (stat.Connection, error) {
	return func(ctx context.Context) (stat.Connection, error) {
		select {
		case <-time.After(after):
			return c, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func silentAddress(ctx context.Context) (stat.Connection, error) { <-ctx.Done(); return nil, ctx.Err() }

func fails(err error) func(context.Context) (stat.Connection, error) {
	return func(context.Context) (stat.Connection, error) { return nil, err }
}

func TestDialBeside(t *testing.T) {
	refused, unreachable := error(syscall.ECONNREFUSED), error(syscall.ENETUNREACH)
	first, second := &closeConn{}, &closeConn{}
	give := func() (net.Destination, bool) { return goodHome, true }
	none := func() (net.Destination, bool) { return net.Destination{}, false }
	cases := []struct {
		name   string
		target func(context.Context) (stat.Connection, error)
		good   func(context.Context) (stat.Connection, error)
		other  func() (net.Destination, bool)
		want   stat.Connection
		went   net.Destination
		err    error
		dials  int
	}{
		{"answers at once: nothing else is dialed", connects(first, 0), connects(second, 0), give, first, deadHome, nil, 1},
		{"silent: the other address", silentAddress, connects(second, 0), give, second, goodHome, nil, 2},
		{"refused: the other address at once", fails(refused), connects(second, 0), give, second, goodHome, nil, 2},
		{"slow but first", connects(first, 80*time.Millisecond), connects(second, 5*time.Second), give, first, deadHome, nil, 2},
		{"refused, no other address", fails(refused), nil, none, nil, deadHome, refused, 1},
		{"slow, no other address", connects(first, 80*time.Millisecond), nil, none, first, deadHome, nil, 1},
		{"no network: nothing else is dialed", fails(unreachable), connects(second, 0), give, nil, deadHome, unreachable, 1},
		{"no network, as the dialer says it", fails(xerrors.New("failed to dial to dest").Base(unreachable)), connects(second, 0), give, nil, deadHome, unreachable, 1},
		{"both fail: the app's address's error", fails(refused), fails(unreachable), give, nil, deadHome, refused, 2},
	}
	for _, c := range cases {
		s := &scripted{answer: map[net.Address]func(context.Context) (stat.Connection, error){deadHome.Address: c.target, goodHome.Address: c.good}}
		began := time.Now()
		conn, went, err := dialBeside(context.Background(), s.dial, deadHome, c.other, 30*time.Millisecond)
		if conn != c.want || went != c.went || !errors.Is(err, c.err) || (err == nil) != (c.err == nil) {
			t.Errorf("%s: got %v at %v, %v", c.name, conn, went, err)
		}
		if n := len(s.dialed()); n != c.dials {
			t.Errorf("%s: %d dials, want %d", c.name, n, c.dials)
		}
		if took := time.Since(began); took > 2*time.Second {
			t.Errorf("%s: took %v", c.name, took)
		}
	}
	if first.closed.Load() || second.closed.Load() {
		t.Error("a connection in use was closed")
	}
}

// The app's address and the other one connect at nearly the same time: the one not used is closed.
func TestDialBesideClosesTheLateConnection(t *testing.T) {
	first, second := &closeConn{}, &closeConn{}
	s := &scripted{answer: map[net.Address]func(context.Context) (stat.Connection, error){
		deadHome.Address: connects(first, 60*time.Millisecond),
		// Connects although its dial was ended, as one can that was just done.
		goodHome.Address: func(context.Context) (stat.Connection, error) { time.Sleep(100 * time.Millisecond); return second, nil },
	}}
	conn, _, err := dialBeside(context.Background(), s.dial, deadHome, func() (net.Destination, bool) { return goodHome, true }, 20*time.Millisecond)
	if err != nil || conn != first {
		t.Fatalf("got %v, %v", conn, err)
	}
	for end := time.Now().Add(2 * time.Second); !second.closed.Load(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the late connection stayed open")
		}
	}
	if first.closed.Load() {
		t.Fatal("the connection in use was closed")
	}
}

// Without internet the lookup can take long, and an app must still hear soon that it is offline: no lookup when the
// device has no network, and never more than silentLast on top of the app's own address.
func TestDialBesideDoesNotWaitForASlowLookup(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	slow := func() (net.Destination, bool) { <-release; return net.Destination{}, false }
	for _, c := range []struct {
		err   error
		limit time.Duration
	}{{syscall.ENETUNREACH, 500 * time.Millisecond}, {syscall.EHOSTUNREACH, 500 * time.Millisecond}, {syscall.ECONNREFUSED, silentLast + time.Second}} {
		s := &scripted{answer: map[net.Address]func(context.Context) (stat.Connection, error){deadHome.Address: fails(c.err)}}
		began := time.Now()
		if _, _, err := dialBeside(context.Background(), s.dial, deadHome, slow, 20*time.Millisecond); !errors.Is(err, c.err) {
			t.Errorf("%v: got %v", c.err, err)
		}
		if took := time.Since(began); took > c.limit {
			t.Errorf("%v: took %v, want under %v", c.err, took, c.limit)
		}
	}
}

// The app goes away while both are dialed: both dials end.
func TestDialBesideEndsWithTheApp(t *testing.T) {
	s := &scripted{answer: map[net.Address]func(context.Context) (stat.Connection, error){deadHome.Address: silentAddress, goodHome.Address: silentAddress}}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, _, err := dialBeside(ctx, s.dial, deadHome, func() (net.Destination, bool) { return goodHome, true }, 10*time.Millisecond)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("connected")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("still dialing after the app went away")
	}
}

func TestDialHomeRemembersASilentAddress(t *testing.T) {
	conn := &closeConn{}
	s := &scripted{answer: map[net.Address]func(context.Context) (stat.Connection, error){deadHome.Address: fails(syscall.ECONNREFUSED), goodHome.Address: connects(conn, 0)}}
	h := &Handler{home: testHome, homeResolver: &fakeResolver{ips: []net.IP{net.ParseIP("101.1.2.3")}}}
	ctx, ob := sniffed("tls", "cx.cnki.net", deadHome)
	for i, want := range [][]net.Destination{{deadHome, goodHome}, {deadHome, goodHome, goodHome}} { // the second goes straight there
		if got, went, err := h.dialHome(ctx, s.dial, ob, deadHome); err != nil || got != stat.Connection(conn) || went != goodHome {
			t.Fatalf("dial %d: %v at %v, %v", i, got, went, err)
		}
		if got := s.dialed(); len(got) != len(want) || got[len(got)-1] != goodHome {
			t.Fatalf("dial %d: dialed %v, want %v", i, got, want)
		}
	}
	// The other address stops answering: the app's own is tried again.
	s.answer[goodHome.Address], s.answer[deadHome.Address] = fails(errors.New("refused")), connects(conn, 0)
	if _, _, err := h.dialHome(ctx, s.dial, ob, deadHome); err == nil {
		t.Fatal("connected to an address that refuses")
	}
	if _, went, err := h.dialHome(ctx, s.dial, ob, deadHome); err != nil || went != deadHome {
		t.Fatalf("after the other address failed: %v, %v", went, err)
	}
}

func TestSilentHomesHoldAndLimit(t *testing.T) {
	var s silentHomes
	now := time.Now()
	if s.marked(deadHome.Address, now) {
		t.Fatal("marked from the start")
	}
	s.mark(deadHome.Address, now)
	if !s.marked(deadHome.Address, now.Add(silentHold-time.Second)) || s.marked(goodHome.Address, now) {
		t.Fatal("not held, or another address held")
	}
	if s.marked(deadHome.Address, now.Add(silentHold)) || len(s.until) != 0 {
		t.Fatal("held for too long")
	}
	for i := range silentMax + 50 {
		s.mark(net.IPAddress([]byte{101, 2, byte(i >> 8), byte(i)}), now)
	}
	if len(s.until) != silentMax {
		t.Fatalf("%d addresses kept, want at most %d", len(s.until), silentMax)
	}
	s.mark(deadHome.Address, now.Add(silentHold)) // the old ones make room
	if len(s.until) != 1 {
		t.Fatalf("%d addresses kept after their time", len(s.until))
	}
}

// homeDialer is the outbound's dialer: the dead address never answers, the good one is a local server.
type homeDialer struct {
	server string
	mu     sync.Mutex
	dials  []net.Destination
}

func (d *homeDialer) Dial(ctx context.Context, dest net.Destination) (stat.Connection, error) {
	d.mu.Lock()
	d.dials = append(d.dials, dest)
	d.mu.Unlock()
	if dest == deadHome {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return (&gonet.Dialer{}).DialContext(ctx, "tcp", d.server)
}
func (*homeDialer) DestIpAddress() net.IP                                 { return nil }
func (*homeDialer) SetOutboundGateway(context.Context, *session.Outbound) {}

type defaultPolicy struct{ policy.DefaultManager }

// The whole outbound: what the app sent to the dead address reaches the site at its other address, and the answer
// comes back.
func TestProcessReachesASiteWhoseHomeAddressIsSilent(t *testing.T) {
	server, err := gonet.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() {
		for {
			c, err := server.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				b := make([]byte, 5)
				if _, err := io.ReadFull(c, b); err == nil {
					_, _ = c.Write(append([]byte("got "), b...))
				}
			}()
		}
	}()
	h := &Handler{home: testHome, homeResolver: &fakeResolver{ips: []net.IP{net.ParseIP("101.1.2.3")}}}
	if err := h.Init(&Config{}, defaultPolicy{}); err != nil {
		t.Fatal(err)
	}
	dialer := &homeDialer{server: server.Addr().String()}
	for i, limit := range []time.Duration{silentAfter + 2*time.Second, silentAfter / 2} { // the second does not wait
		ctx, ob := sniffed("tls", "cx.cnki.net", deadHome)
		ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{ob})
		upReader, upWriter := pipe.New(pipe.WithoutSizeLimit())
		downReader, downWriter := pipe.New(pipe.WithoutSizeLimit())
		_ = upWriter.WriteMultiBuffer(buf.MergeBytes(nil, []byte("hello")))
		_ = upWriter.Close()
		began := time.Now()
		if err := h.Process(ctx, &transport.Link{Reader: upReader, Writer: downWriter}, dialer); err != nil {
			t.Fatalf("connection %d: %v", i, err)
		}
		mb, err := downReader.ReadMultiBuffer()
		if err != nil || mb.String() != "got hello" {
			t.Fatalf("connection %d: %q, %v", i, mb.String(), err)
		}
		if took := time.Since(began); took > limit {
			t.Errorf("connection %d took %v, want under %v", i, took, limit)
		}
	}
	if len(dialer.dials) != 3 {
		t.Errorf("dialed %v, want the dead address once and the other twice", dialer.dials)
	}
}
