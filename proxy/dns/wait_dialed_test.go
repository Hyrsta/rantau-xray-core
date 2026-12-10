package dns

import (
	"context"
	gonet "net"
	"runtime/pprof"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/pipe"
	"golang.org/x/net/dns/dnsmessage"
)

// countingDialer counts its dials and fails them: a flow answered here must not dial.
type countingDialer struct{ dials atomic.Int32 }

func (d *countingDialer) Dial(context.Context, net.Destination) (stat.Connection, error) {
	d.dials.Add(1)
	return nil, context.Canceled
}
func (*countingDialer) DestIpAddress() net.IP                                 { return nil }
func (*countingDialer) SetOutboundGateway(context.Context, *session.Outbound) {}

// answers passes on what Process writes back to the app.
type answers chan buf.MultiBuffer

func (a answers) WriteMultiBuffer(mb buf.MultiBuffer) error { a <- mb; return nil }

// A flow whose queries are all answered here never dials, and nothing of it waits to read the connection it never
// has (Rantau, 2026-12-10): before, a goroutine of its own read the answers there, with an 8 KB buffer taken at
// once, until the flow ended, for each of a phone's lookups.
func TestAFlowAnsweredHereReadsNoConnection(t *testing.T) {
	h := &Handler{timeout: time.Minute, rules: []*DNSRule{{action: RuleAction_Return, rCode: dnsmessage.RCodeRefused}}}
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
		Target: net.UDPDestination(net.ParseAddress("172.19.0.1"), 53),
	}})
	in, toProcess := pipe.New()
	back := make(answers, 1)
	dialer := new(countingDialer)
	done := make(chan error, 1)
	// The flow's goroutines carry a label of their own, which tells them from other tests' in this process.
	pprof.Do(ctx, pprof.Labels("flow", t.Name()), func(ctx context.Context) {
		go func() { done <- h.Process(ctx, &transport.Link{Reader: in, Writer: back}, dialer) }()
	})

	query := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 7, RecursionDesired: true})
	_ = query.StartQuestions()
	_ = query.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("example.com."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET})
	raw, _ := query.Finish()
	if err := toProcess.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes(raw)}); err != nil {
		t.Fatal(err)
	}
	select {
	case mb := <-back:
		var answer dnsmessage.Message
		if err := answer.Unpack(mb[0].Bytes()); err != nil || answer.ID != 7 || answer.RCode != dnsmessage.RCodeRefused {
			t.Fatalf("answer %+v, %v", answer.Header, err)
		}
		buf.ReleaseMulti(mb)
	case <-time.After(5 * time.Second):
		t.Fatal("no answer")
	}

	time.Sleep(50 * time.Millisecond) // the flow waits for its next query
	var goroutines strings.Builder
	_ = pprof.Lookup("goroutine").WriteTo(&goroutines, 1)
	flow := 0
	for _, g := range strings.Split(goroutines.String(), "\n\n") {
		if !strings.Contains(g, `"flow":"`+t.Name()+`"`) || !strings.Contains(g, "proxy/dns.(*Handler).Process") {
			continue // another test's, or the logger the flow's first line started
		}
		count, _ := strconv.Atoi(strings.Fields(g)[0])
		flow += count
		if strings.Contains(g, "outboundConn).waitDialed") || strings.Contains(g, "outboundConn).Read") ||
			strings.Contains(g, "common/buf.readOneUDP") {
			t.Errorf("a goroutine waits for answers on the connection the flow never dialed:\n%s", g)
		}
	}
	if flow != 2 { // Process, and the reader of the app's queries
		t.Errorf("%d goroutines in the flow, want 2:\n%s", flow, goroutines.String())
	}
	if n := dialer.dials.Load(); n != 0 {
		t.Errorf("%d dials", n)
	}

	toProcess.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Process did not end with its flow")
	}
}

func TestWaitDialed(t *testing.T) {
	dialed := func() *outboundConn {
		return &outboundConn{connReady: make(chan struct{}, 1), dialer: func() (stat.Connection, error) {
			near, far := gonet.Pipe()
			go func() {
				defer far.Close()
				_, _ = far.Read(make([]byte, 16))
				_, _ = far.Write([]byte("answer"))
			}()
			return near, nil
		}}
	}

	c := dialed()
	waited := make(chan bool, 1)
	go func() { waited <- c.waitDialed() }()
	time.Sleep(20 * time.Millisecond)
	if _, err := c.Write([]byte("query")); err != nil { // dials
		t.Fatal(err)
	}
	if !<-waited {
		t.Fatal("not dialed after a dial")
	}
	got := make([]byte, 6)
	if n, err := c.Read(got); err != nil || string(got[:n]) != "answer" {
		t.Fatalf("read %q, %v", got[:n], err)
	}
	c.Close()
	if c.waitDialed() {
		t.Fatal("dialed after Close")
	}

	c = dialed()
	go func() { waited <- c.waitDialed() }()
	time.Sleep(20 * time.Millisecond)
	c.Close()
	select {
	case ok := <-waited:
		if ok {
			t.Fatal("dialed, closed before a dial")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not end the wait")
	}
}
