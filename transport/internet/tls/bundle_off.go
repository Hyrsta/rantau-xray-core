//go:build !xray_tls_bundle

package tls

import (
	"crypto/x509"
	"sync"
)

// Rantau: the CA bundle that Xray's TLS security trusts when it is not told to use the system's roots
// (golang.org/x/crypto/x509roots/fallback/bundle, 0.13 MB) is left out unless built with -tags xray_tls_bundle
// (bundle.go), as the engine never uses Xray's TLS security (its server connection is REALITY). The pool is
// empty instead, so such a connection trusts only the certificates its configuration names, and fails
// otherwise: it never trusts more than with the bundle.
var bundleCertPool = sync.OnceValue(func() *x509.CertPool {
	return x509.NewCertPool()
})
