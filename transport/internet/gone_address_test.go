package internet

import (
	"context"
	"errors"
	"io"
	"net"
	"runtime"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
)

func remembered() int {
	openConns.Lock()
	defer openConns.Unlock()
	return len(openConns.conns)
}

func TestCloseGoneAddresses(t *testing.T) {
	defer func(on bool, list func() ([]net.Addr, error)) { rememberConns, interfaceAddrs = on, list }(rememberConns, interfaceAddrs)
	rememberConns = true
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(conn, conn); conn.Close() }()
		}
	}()
	dial := func() net.Conn {
		conn, err := (&DefaultSystemDialer{}).Dial(context.Background(), nil, xnet.DestinationFromAddr(ln.Addr()), nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := conn.(*net.TCPConn); !ok {
			t.Fatalf("a wrapped connection: %T", conn)
		}
		return conn
	}
	conn, closed := dial(), dial()
	closed.Close()
	ended := make(chan error, 1)
	go func() { _, err := conn.Read(make([]byte, 1)); ended <- err }()

	addrs := func(list ...string) func() ([]net.Addr, error) {
		return func() (out []net.Addr, err error) {
			for _, s := range list {
				ip, n, err := net.ParseCIDR(s)
				if err != nil {
					t.Fatal(err)
				}
				out = append(out, &net.IPNet{IP: ip, Mask: n.Mask})
			}
			return out, nil
		}
	}
	for name, list := range map[string]func() ([]net.Addr, error){
		"the address is there": addrs("192.168.1.7/24", "127.0.0.1/8"),
		"unknown":              func() ([]net.Addr, error) { return nil, errors.New("refused") },
		"none":                 addrs(),
	} {
		interfaceAddrs = list
		if n := CloseGoneAddresses(); n != 0 {
			t.Fatalf("%s: %d closed", name, n)
		}
	}
	if _, err := conn.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := <-ended; err != nil { // the echo's byte
		t.Fatal(err)
	}
	go func() { _, err := conn.Read(make([]byte, 1)); ended <- err }()
	interfaceAddrs = addrs("10.0.0.5/24", "fe80::1/64")
	if n := CloseGoneAddresses(); n != 1 {
		t.Fatalf("%d closed, not the one that was open", n)
	}
	select {
	case err := <-ended:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the reader still waits")
	}
	if n := CloseGoneAddresses(); n != 0 {
		t.Fatalf("closed again: %d", n)
	}

	// Connections nobody holds any more are forgotten.
	func() {
		for range 20 {
			dial().Close()
		}
	}()
	conn, closed = nil, nil
	for try := 0; remembered() > 0; try++ {
		if try == 100 {
			t.Fatalf("%d connections remembered after they were gone", remembered())
		}
		runtime.GC()
		time.Sleep(20 * time.Millisecond)
	}
}
