package dns

import (
	"context"
	"io"
	"net"
	"net/url"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// NetworkChanged closes a DNS over HTTPS server's connections, one in use by a lookup included; the next lookup
// connects again.
func TestDoHNetworkChangedClosesItsConnections(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	u, _ := url.Parse("https://" + l.Addr().String() + "/dns-query")
	s := NewDoHNameServer(u, nil, true, false, false, 0, nil) // h2c, dialed directly: no TLS to set up here
	dial := s.httpClient.Transport.(*http2.Transport).DialTLSContext
	conn, err := dial(context.Background(), "tcp", l.Addr().String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	server := <-accepted
	if len(s.conns) != 1 {
		t.Fatalf("%d connections known", len(s.conns))
	}

	(&DNS{clients: []*Client{{server: s}}}).NetworkChanged()
	_ = server.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := server.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("the connection was not closed: %v", err)
	}
	if len(s.conns) != 0 {
		t.Fatalf("%d connections known after the change", len(s.conns))
	}
	if _, err := conn.Write([]byte("x")); err == nil {
		t.Fatal("the closed connection still writes")
	}
	if _, err := dial(context.Background(), "tcp", l.Addr().String(), nil); err != nil {
		t.Fatalf("no new connection after the change: %v", err)
	}
	(<-accepted).Close()
}

// A name server without kept connections is left alone.
func TestNetworkChangedSkipsOtherServers(t *testing.T) {
	(&DNS{clients: []*Client{{server: NewLocalNameServer()}}}).NetworkChanged()
}

// A connection that went without a read for dohSleptAfter by the wall clock (the device slept, and HTTP/2's ping
// timers with it) is closed before the next lookup; a recent one is kept.
func TestDoHConnectionIdleThroughASleepIsClosed(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	u, _ := url.Parse("https://" + l.Addr().String() + "/dns-query")
	s := NewDoHNameServer(u, nil, true, false, false, 0, nil)
	dial := s.httpClient.Transport.(*http2.Transport).DialTLSContext
	if _, err := dial(context.Background(), "tcp", l.Addr().String(), nil); err != nil {
		t.Fatal(err)
	}
	var c *dohConn
	for c = range s.conns {
	}
	c.lastRead.Store(time.Now().Add(-dohSleptAfter + 10*time.Second).UnixNano())
	s.closeSlept()
	if len(s.conns) != 1 {
		t.Fatal("a recently read connection was closed")
	}
	c.lastRead.Store(time.Now().Add(-dohSleptAfter).UnixNano())
	s.closeSlept()
	if len(s.conns) != 0 {
		t.Fatal("a connection idle through a sleep was kept")
	}
}
