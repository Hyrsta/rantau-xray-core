package dns

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/dns"
	"golang.org/x/net/dns/dnsmessage"
)

// recovered is a resolver that has an address for every name now.
type recovered struct{ cache *CacheController }

func (s recovered) getCacheController() *CacheController { return s.cache }

func (s recovered) sendQuery(_ context.Context, _ chan<- error, fqdn string, _ dns.IPOption) {
	s.cache.updateRecord(&dnsRequest{reqType: dnsmessage.TypeA, domain: fqdn, start: time.Now()},
		&IPRecord{IP: []net.IP{{2, 2, 2, 2}}, Expire: time.Now().Add(time.Minute)})
}

// Only addresses are given past their lifetime. A failure is asked again: given, it would last as much longer, and the
// app would hear of a site that works that it does not exist.
func TestOnlyAddressesAreServedStale(t *testing.T) {
	past := time.Now().Add(-time.Second)
	for name, c := range map[string]struct {
		kept IPRecord
		want string
	}{
		"address":        {IPRecord{IP: []net.IP{{1, 1, 1, 1}}, Expire: past}, "1.1.1.1"},
		"no such name":   {IPRecord{RCode: dnsmessage.RCodeNameError, Expire: past}, "2.2.2.2"},
		"server failure": {IPRecord{RCode: dnsmessage.RCodeServerFailure, Expire: past}, "2.2.2.2"},
		"no address":     {IPRecord{Expire: past}, "2.2.2.2"},
	} {
		t.Run(name, func(t *testing.T) {
			server := recovered{NewCacheController("test", false, true, 3600)}
			defer server.cache.cacheCleanup.Close()
			server.cache.ips["site.example."] = &record{A: &c.kept}
			ips, _, err := queryIP(t.Context(), server, "site.example", dns.IPOption{IPv4Enable: true})
			if err != nil || len(ips) != 1 || ips[0].String() != c.want {
				t.Fatalf("got %v, %v; want %s", ips, err, c.want)
			}
		})
	}
}
