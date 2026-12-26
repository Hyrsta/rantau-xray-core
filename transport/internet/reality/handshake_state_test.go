package reality

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	goreality "github.com/xtls/reality"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	xtls "github.com/xtls/xray-core/transport/internet/tls"
)

// A verified connection keeps nothing of its handshake (Rantau, 2026-12-10): its key shares' private keys, a 9 KB
// ML-KEM key among them, and both hellos stayed with it for its whole life. It still carries data both ways after.
func TestAVerifiedConnectionDropsItsHandshakeState(t *testing.T) {
	site := tlsSite(t, "www.example.com")
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	shortID := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	server := (&Config{Dest: site, Type: "tcp", ServerNames: []string{"www.example.com"}, PrivateKey: key.Bytes(),
		ShortIds: [][]byte{shortID}}).GetREALITYConfig()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			raw, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				conn, err := goreality.Server(context.Background(), raw, server)
				if err != nil {
					raw.Close()
					return
				}
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	go goreality.DetectPostHandshakeRecordsLens(server) // as the TCP listener does
	measuredSite(site + " www.example.com 2")           // Chrome's fingerprint asks for h2

	// The disguise site (Go's TLS, as Caddy's) follows the client's first suite, so the hello decides the cipher (tls.UChrome).
	for _, noAES := range []bool{false, true} {
		t.Run(fmt.Sprintf("noAES=%v", noAES), func(t *testing.T) {
			defer func(old bool) { xtls.NoAES = old }(xtls.NoAES)
			xtls.NoAES = noAES
			raw, err := net.Dial("tcp", l.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			client := &Config{Fingerprint: "chrome", ServerName: "www.example.com", PublicKey: key.PublicKey().Bytes(), ShortId: shortID}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			conn, err := UClient(raw, client, ctx, xnet.TCPDestination(xnet.LocalHostIP, 443))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			u := conn.(*UConn)
			if !u.Verified {
				t.Fatal("not verified")
			}
			state := u.HandshakeState
			if state.State13.KeyShareKeys != nil || state.Hello != nil || state.ServerHello != nil || state.MasterSecret != nil ||
				state.State13.TrafficSecret != nil || state.State13.Transcript != nil {
				t.Fatalf("the handshake's state is kept: keys %v, hello %v, server hello %v", state.State13.KeyShareKeys != nil,
					state.Hello != nil, state.ServerHello != nil)
			}
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			for _, message := range []string{"hello", string(make([]byte, 40000))} { // the second: several records
				if _, err := conn.Write([]byte(message)); err != nil {
					t.Fatal(err)
				}
				got := make([]byte, len(message))
				if _, err := io.ReadFull(conn, got); err != nil || string(got) != message {
					t.Fatalf("echo of %d bytes: %v", len(message), err)
				}
			}
			if suite := u.ConnectionState().CipherSuite; noAES && suite != tls.TLS_CHACHA20_POLY1305_SHA256 ||
				!noAES && protocol.HasAESGCMHardwareSupport && suite != tls.TLS_AES_128_GCM_SHA256 {
				t.Errorf("cipher suite %x", suite)
			}
		})
	}
}

// tlsSite is a TLS 1.3 site on this computer standing in for REALITY's target, at the returned address.
func tlsSite(t *testing.T, name string) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				if conn.(*tls.Conn).Handshake() != nil {
					return
				}
				raw := conn.(*tls.Conn).NetConn()
				_ = raw.(*net.TCPConn).CloseWrite()
				_, _ = io.Copy(io.Discard, raw)
			}()
		}
	}()
	return l.Addr().String()
}

// measuredSite waits until REALITY has measured the records its target sends after a handshake, at most 10 s.
func measuredSite(key string) {
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if lens, ok := goreality.GlobalPostHandshakeRecordsLens.Load(key); ok {
			if _, done := lens.([]int); done {
				return
			}
		}
	}
}
