package internet_test

import (
	"context"
	gonet "net"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

// TestDialedUDPPortIsNobodyElses opens many sockets of other programs before and after the ones dialed here: macOS
// gives a dual-stack socket the port of an IPv4 one opened earlier, and what comes to that port to the IPv4 one.
func TestDialedUDPPortIsNobodyElses(t *testing.T) {
	const others, dials = 1000, 200 // of the 16,384 ports: without a port of its own about 12 dials share one
	taken := map[int]string{}
	open := func(network string) int {
		conn, err := gonet.ListenPacket(network, ":0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn.LocalAddr().(*gonet.UDPAddr).Port
	}
	for range others {
		taken[open("udp4")] = "IPv4"
		taken[open("udp6")] = "IPv6"
	}

	echo, err := gonet.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		b := make([]byte, 64)
		for {
			n, from, err := echo.ReadFrom(b)
			if err != nil {
				return
			}
			echo.WriteTo(b[:n], from)
		}
	}()

	dialed := map[int]bool{}
	for range dials {
		conn, err := internet.DialSystem(context.Background(), net.DestinationFromAddr(echo.LocalAddr()), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		port := conn.LocalAddr().(*gonet.UDPAddr).Port
		dialed[port] = true
		if other := taken[port]; other != "" {
			t.Errorf("port %d is also that of another program's %s socket", port, other)
		}
		conn.Write([]byte("hello"))
		conn.SetReadDeadline(time.Now().Add(time.Second))
		if n, err := conn.Read(make([]byte, 64)); n != 5 || err != nil {
			t.Errorf("port %d: no answer (%v)", port, err)
		}
	}
	for range others {
		for _, network := range []string{"udp4", "udp6", "udp"} {
			if port := open(network); dialed[port] {
				t.Errorf("another program's %s socket got the port %d of a dialed one", network, port)
			}
		}
	}
}

// TestDialedUDPTakesTheLastDescriptor: the socket that holds the port needs a descriptor for a moment. A flow for which
// there is only one goes on without it.
func TestDialedUDPTakesTheLastDescriptor(t *testing.T) {
	var limit syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &limit); err != nil {
		t.Fatal(err)
	}
	low := limit
	low.Cur = 256
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &low); err != nil {
		t.Fatal(err)
	}
	defer syscall.Setrlimit(syscall.RLIMIT_NOFILE, &limit)
	var last *os.File
	for {
		f, err := os.Open(os.DevNull)
		if err != nil {
			break
		}
		defer f.Close()
		last = f
	}
	last.Close()
	conn, err := internet.DialSystem(context.Background(), net.UDPDestination(net.LocalHostIP, 9), nil)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}
