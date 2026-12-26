package tls

import (
	"net"
	"runtime"
	"slices"
	_ "unsafe" // for go:linkname

	utls "github.com/refraction-networking/utls"
	"github.com/refraction-networking/utls/dicttls"
	"github.com/xtls/xray-core/common/protocol"
)

// NoAES (Rantau, 2026-12-25): this processor has no AES instructions, so Chrome on it sends its rarer hello.
var NoAES = noAES(runtime.GOARCH, processorList(), protocol.HasAESGCMHardwareSupport)

// The kernel's list about this process, as Go's runtime read it; empty where it could not, or where there is none.
//
//go:linkname processorList runtime.getAuxv
func processorList() []uintptr

// noAES asks what Chrome asks (BoringSSL's EVP_has_aes_hardware): the processor, not what Go can use. A phone's answer is
// taken from the kernel's list alone. Where that list was not read, for whatever reason, the answer is not known and
// every phone must send the usual hello: an app published for Android cannot read it by itself (engine/processor_android.c
// is what lets it), and then every customer would send the rare one. The 32-bit app always sends the usual hello, as it
// did before: Go has no AES code there, which says nothing about the phone.
func noAES(arch string, list []uintptr, found bool) bool {
	switch arch {
	case "amd64":
		return !found // asked of the processor itself
	case "arm64":
		const hwcap, aes, pmull = 16, 1 << 3, 1 << 4
		for i := 0; i+1 < len(list); i += 2 {
			if list[i] == hwcap {
				return list[i+1] != 0 && list[i+1]&(aes|pmull) != aes|pmull
			}
		}
	}
	return false
}

// UChrome is utls.UClient, except that Chrome's hello is the one that Chrome sends from a processor without AES
// instructions where this is one: ChaCha20 before AES in each group of cipher suites, and in the ECH extension's
// GREASE. Seen in Chrome 133.0.6943.137 on Android, whose AES capability was hidden from it, and in Chrome 159; nothing
// else of the hello differs. A server that follows the client's order (Go's, so Caddy's) then chooses ChaCha20, which costs such a
// processor about a tenth of AES-GCM's time.
func UChrome(c net.Conn, config *utls.Config, id utls.ClientHelloID) *utls.UConn {
	if NoAES && id == utls.HelloChrome_Auto {
		if spec, err := utls.UTLSIdToSpec(id); err == nil {
			chachaFirst(&spec)
			config = config.Clone()
			config.PreferSkipResumptionOnNilExtension = true // as uTLS sets it for its own Chrome
			conn := utls.UClient(c, config, utls.HelloCustom)
			if conn.ApplyPreset(&spec) == nil {
				return conn
			}
		}
	}
	return utls.UClient(c, config, id)
}

func chachaFirst(spec *utls.ClientHelloSpec) {
	rank := func(suite uint16) int { // each group stays where it is: TLS 1.3, ECDHE with an AEAD, the rest
		switch suite {
		case utls.GREASE_PLACEHOLDER:
			return 0
		case utls.TLS_CHACHA20_POLY1305_SHA256:
			return 1
		case utls.TLS_AES_128_GCM_SHA256, utls.TLS_AES_256_GCM_SHA384:
			return 2
		case utls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305, utls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305:
			return 3
		case utls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, utls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, utls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:
			return 4
		}
		return 5
	}
	slices.SortStableFunc(spec.CipherSuites, func(a, b uint16) int { return rank(a) - rank(b) })
	for _, extension := range spec.Extensions {
		if ech, ok := extension.(*utls.GREASEEncryptedClientHelloExtension); ok {
			ech.CandidateCipherSuites = []utls.HPKESymmetricCipherSuite{{KdfId: dicttls.HKDF_SHA256, AeadId: dicttls.AEAD_CHACHA20_POLY1305}}
		}
	}
}
