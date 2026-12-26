package tls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	gotls "crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"math/big"
	"net"
	"runtime"
	"slices"
	"testing"

	utls "github.com/refraction-networking/utls"
	"github.com/xtls/xray-core/common/protocol"
)

// What Chrome 133.0.6943.137 of the Android 16 emulator sent (2026-12-25), as it is and with the processor's AES
// capability hidden from it (AT_HWCAP): the only two parts of its hello that differed. 0 stands for GREASE.
var (
	chromeSuites    = []uint16{0, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x9c, 0x9d, 0x2f, 0x35}
	chromeSuitesNo  = []uint16{0, 0x1303, 0x1301, 0x1302, 0xcca9, 0xcca8, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xc013, 0xc014, 0x9c, 0x9d, 0x2f, 0x35}
	chromeECHAead   = uint16(1) // AES-128-GCM
	chromeECHAeadNo = uint16(3) // ChaCha20-Poly1305
)

type seenHello struct {
	suites     []uint16
	extensions map[uint16]int // type to length; GREASE left out
	echAead    uint16
}

func readHello(t *testing.T, raw []byte) (seen seenHello) {
	t.Helper()
	grease := func(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }
	take := func(n int) []byte { part := raw[:n]; raw = raw[n:]; return part }
	number := func() int { return int(binary.BigEndian.Uint16(take(2))) }
	take(4 + 2 + 32)
	take(int(take(1)[0]))
	for suites := take(number()); len(suites) > 0; suites = suites[2:] {
		suite := binary.BigEndian.Uint16(suites)
		if grease(suite) {
			suite = 0
		}
		seen.suites = append(seen.suites, suite)
	}
	take(int(take(1)[0]))
	number()
	seen.extensions = map[uint16]int{}
	for len(raw) > 0 {
		kind := uint16(number())
		body := take(number())
		if grease(kind) {
			continue
		}
		seen.extensions[kind] = len(body)
		if kind == 0xfe0d {
			seen.echAead = binary.BigEndian.Uint16(body[3:])
			seen.extensions[kind] = 0 // one of four lengths, drawn for each hello
		}
	}
	return seen
}

func withNoAES(t *testing.T, value bool) {
	old := NoAES
	NoAES = value
	t.Cleanup(func() { NoAES = old })
}

// The rare hello is for a processor that is known to have no AES instructions. An Android app whose list Go could not read
// (processor_android.c of the engine missing, or refused by the phone) sends the usual one, at each start.
func TestAnUnreadListSendsTheUsualHello(t *testing.T) {
	const random, page, hwcap, hwcap2, clock = 25, 6, 16, 26, 33
	arm64 := uintptr(0x1ff) // FP, ASIMD, EVTSTRM, AES, PMULL, SHA1, SHA2, CRC32, ATOMICS
	arm := uintptr(0x3fb0d6)
	for _, test := range []struct {
		name  string
		arch  string
		list  []uintptr
		found bool
		want  bool
	}{
		{"arm64, AES", "arm64", []uintptr{page, 4096, hwcap, arm64, hwcap2, 0, clock, 1}, true, false},
		{"arm64, no AES", "arm64", []uintptr{page, 4096, hwcap, 0x83, hwcap2, 0}, false, true},
		{"arm64, AES without PMULL", "arm64", []uintptr{hwcap, 0x8b}, false, true},
		{"arm64, list not read", "arm64", nil, false, false},
		{"arm64, list without the processor", "arm64", []uintptr{page, 4096, random, 1}, false, false},
		{"arm64, an empty answer", "arm64", []uintptr{hwcap, 0}, false, false},
		{"arm64, half an entry", "arm64", []uintptr{page, 4096, hwcap}, false, false},
		{"32-bit app, phone with AES", "arm", []uintptr{hwcap, arm, hwcap2, 0x1f}, false, false},
		{"32-bit app, phone without AES", "arm", []uintptr{hwcap, arm, hwcap2, 0}, false, false},
		{"32-bit app, list not read", "arm", nil, false, false},
		{"32-bit app, list without HWCAP2", "arm", []uintptr{hwcap, arm}, false, false},
		{"PC with AES", "amd64", nil, true, false},
		{"PC without AES", "amd64", nil, false, true},
		{"a system without a list (Apple, Windows on ARM)", "arm64", nil, true, false},
	} {
		if got := noAES(test.arch, test.list, test.found); got != test.want {
			t.Errorf("%s: %v, want %v", test.name, got, test.want)
		}
	}
	if runtime.GOARCH == "arm64" && NoAES && len(processorList()) == 0 {
		t.Error("this process has no list and would send the rare hello")
	}
}

func TestChromeHelloFollowsTheProcessor(t *testing.T) {
	hello := func(noAES bool) seenHello {
		withNoAES(t, noAES)
		conn := UChrome(nil, &utls.Config{ServerName: "www.example.com", SessionTicketsDisabled: true}, utls.HelloChrome_Auto)
		if err := conn.BuildHandshakeState(); err != nil {
			t.Fatal(err)
		}
		return readHello(t, conn.HandshakeState.Hello.Raw)
	}
	for range 20 { // GREASE and the order of extensions are drawn for each
		with, without := hello(false), hello(true)
		if !slices.Equal(with.suites, chromeSuites) || with.echAead != chromeECHAead {
			t.Fatalf("with AES: %x, ECH %d", with.suites, with.echAead)
		}
		if !slices.Equal(without.suites, chromeSuitesNo) || without.echAead != chromeECHAeadNo {
			t.Fatalf("without AES: %x, ECH %d", without.suites, without.echAead)
		}
		if len(with.extensions) != len(without.extensions) {
			t.Fatalf("extensions %v, without AES %v", with.extensions, without.extensions)
		}
		for kind, size := range with.extensions {
			if got, there := without.extensions[kind]; !there || got != size {
				t.Fatalf("extension %d: %d bytes, without AES %d (%v)", kind, size, got, there)
			}
		}
	}
}

// Go's servers (Caddy too) follow the client's first suite, so the order decides what the connection is encrypted with.
func TestAGoServerChoosesByTheHello(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"www.example.com"}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	config := &gotls.Config{Certificates: []gotls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	site, err := gotls.Listen("tcp", "127.0.0.1:0", config)
	if err != nil {
		t.Fatal(err)
	}
	defer site.Close()
	go func() {
		for {
			conn, err := site.Accept()
			if err != nil {
				return
			}
			go func() { _ = conn.(*gotls.Conn).Handshake() }()
		}
	}()
	for noAES, want := range map[bool]uint16{false: utls.TLS_AES_128_GCM_SHA256, true: utls.TLS_CHACHA20_POLY1305_SHA256} {
		withNoAES(t, noAES)
		if !noAES && !protocol.HasAESGCMHardwareSupport {
			continue // the server's side of the choice needs AES instructions here
		}
		ours, err := net.Dial("tcp", site.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer ours.Close()
		conn := UChrome(ours, &utls.Config{ServerName: "www.example.com", InsecureSkipVerify: true}, utls.HelloChrome_Auto)
		if err := conn.Handshake(); err != nil {
			t.Fatal(err)
		}
		if got := conn.ConnectionState().CipherSuite; got != want {
			t.Errorf("no AES %v: %x, want %x", noAES, got, want)
		}
	}
}
