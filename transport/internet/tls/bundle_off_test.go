//go:build !xray_tls_bundle

package tls

import (
	"crypto/x509"
	"testing"
)

// Without -tags xray_tls_bundle, a TLS connection told not to use the system's roots trusts no CA but the ones
// its configuration names (bundle_off.go).
func TestTheBundleNeedsItsTag(t *testing.T) {
	if pool := (&Config{}).GetTLSConfig().RootCAs; pool == nil || !pool.Equal(x509.NewCertPool()) {
		t.Fatal("the TLS settings trust a CA bundle built without the xray_tls_bundle tag")
	}
	if pool := (&Config{UseSystemCa: true}).GetTLSConfig().RootCAs; pool == nil || pool.Equal(x509.NewCertPool()) {
		t.Fatal("the TLS settings told to use the system's roots have none")
	}
}
