package freedom

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// A site's address at home that does not answer (WithMainlandSites, 2026-12-30). A site can keep a front for
// visitors abroad at an address that is itself at home: DNS abroad gives cx.cnki.net as 115.31.65.33, in Beijing,
// which takes no connection from inside China, while DNS at home gives 121.194.4.230, which does. homeTarget leaves
// such an address alone, because it is home, so a browser with its own DNS over HTTPS never opened the page.
//
// So a TCP connection with a sniffed name to a home address is dialed as before, and only when nothing has come of it
// after silentAfter, or the other side refused it, the instance's resolver is asked for the name and the first home address of its
// answer is dialed beside it. The first to connect is used. An answer that holds the app's address gives no second
// address: the app has the address it would have been given anyway. An address that lost this way is passed over for
// silentHold, so a page's other connections do not each wait. A dial that failed for the device's own reason (no
// network) fails as before, without a lookup, so an app still hears at once that it is offline. Nothing is logged
// above info or reported.
const (
	silentAfter = time.Second
	silentHold  = 10 * time.Minute
	silentMax   = 256
	// What the second address still gets once the app's own has given up, however long its lookup takes.
	silentLast = 3 * time.Second
)

type dialFunc func(context.Context, net.Destination) (stat.Connection, error)

var errNoOtherHome = errors.New("no other home address")

// otherHome is the destination to try beside target, a site's home address: the same port at the first home address
// the resolver gives for the site's name. None for anything but a TCP connection with a sniffed name to a public home
// address, and none when the answer holds target's own address.
func otherHome(ctx context.Context, home func(net.IP) bool, resolver dns.Client, ob *session.Outbound, target net.Destination) (net.Destination, bool) {
	name, ok := siteAtHome(ctx, home, resolver, ob, target)
	if !ok {
		return net.Destination{}, false
	}
	ips, _, err := resolver.LookupIP(name, dns.IPOption{IPv4Enable: true})
	if err != nil {
		return net.Destination{}, false
	}
	var other net.IP
	for _, ip := range ips {
		ip4 := ip.To4()
		if ip4 == nil || !public(ip4) || !home(ip4) {
			continue
		}
		if ip4.Equal(target.Address.IP()) {
			return net.Destination{}, false
		}
		if other == nil {
			other = ip4
		}
	}
	if other == nil {
		return net.Destination{}, false
	}
	return net.Destination{Network: target.Network, Address: net.IPAddress(other), Port: target.Port}, true
}

// siteAtHome is the sniffed name of a TCP connection to a public home address, without a lookup.
func siteAtHome(ctx context.Context, home func(net.IP) bool, resolver dns.Client, ob *session.Outbound, target net.Destination) (string, bool) {
	if home == nil || resolver == nil || target.Network != net.Network_TCP || target.Address == nil || !target.Address.Family().IsIPv4() {
		return "", false
	}
	if ip := target.Address.IP().To4(); ip == nil || !public(ip) || !home(ip) {
		return "", false
	}
	return sniffedName(ctx, ob, target.Network)
}

type dialed struct {
	conn stat.Connection
	dest net.Destination
	err  error
}

// dialBeside dials target, and what other gives as well once target did not answer or has been silent for after. It returns
// the first connection and where it went; target's error when neither came about. The dial that lost is ended, and a
// connection it still made is closed.
func dialBeside(ctx context.Context, dial dialFunc, target net.Destination, other func() (net.Destination, bool), after time.Duration) (stat.Connection, net.Destination, error) {
	targetCtx, endTarget := context.WithCancel(ctx)
	defer endTarget()
	otherCtx, endOther := context.WithCancel(ctx)
	defer endOther()

	result := make(chan dialed, 1)
	dialOther := func() {
		dest, ok := other()
		if !ok || otherCtx.Err() != nil {
			result <- dialed{err: errNoOtherHome}
			return
		}
		conn, err := dial(otherCtx, dest)
		result <- dialed{conn: conn, dest: dest, err: err}
		if err == nil {
			endTarget()
		}
	}
	timer := time.AfterFunc(after, dialOther)

	conn, err := dial(targetCtx, target)
	if err == nil {
		if !timer.Stop() { // the other dial has begun
			go closeLate(result)
		}
		return conn, target, nil
	}
	if timer.Stop() { // target failed before its time was up
		if ctx.Err() != nil || !internet.NotAnswered(err) { // the app gave up, or no network, say: another address would not help
			return nil, target, err
		}
		go dialOther()
	}
	last := time.NewTimer(silentLast)
	defer last.Stop()
	select {
	case r := <-result:
		if r.err == nil {
			return r.conn, r.dest, nil
		}
	case <-ctx.Done():
		go closeLate(result)
	case <-last.C:
		go closeLate(result)
	}
	return nil, target, err
}

// closeLate closes a connection that came about after its dial had lost.
func closeLate(result <-chan dialed) {
	if r := <-result; r.err == nil {
		r.conn.Close()
	}
}

// silentHomes remembers home addresses that another address of the same site was faster than, for silentHold. Only in
// memory.
type silentHomes struct {
	mu    sync.Mutex
	until map[netip.Addr]time.Time
}

func (s *silentHomes) mark(address net.Address, now time.Time) {
	addr, ok := netip.AddrFromSlice(address.IP())
	if !ok {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.until == nil {
		s.until = map[netip.Addr]time.Time{}
	}
	if len(s.until) >= silentMax {
		for a, t := range s.until {
			if !now.Before(t) {
				delete(s.until, a)
			}
		}
		if len(s.until) >= silentMax {
			return
		}
	}
	s.until[addr.Unmap()] = now.Add(silentHold)
}

func (s *silentHomes) marked(address net.Address, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.until) == 0 {
		return false
	}
	addr, ok := netip.AddrFromSlice(address.IP())
	if !ok {
		return false
	}
	t, ok := s.until[addr.Unmap()]
	if ok && !now.Before(t) {
		delete(s.until, addr.Unmap())
		return false
	}
	return ok
}

func (s *silentHomes) forget(address net.Address) {
	if addr, ok := netip.AddrFromSlice(address.IP()); ok {
		s.mu.Lock()
		delete(s.until, addr.Unmap())
		s.mu.Unlock()
	}
}

// dialHome dials destination, a site's home address, with the site's other home address as its spare (see above), and
// returns where the connection went.
func (h *Handler) dialHome(ctx context.Context, dial dialFunc, ob *session.Outbound, destination net.Destination) (stat.Connection, net.Destination, error) {
	other := func() (net.Destination, bool) { return otherHome(ctx, h.home, h.homeResolver, ob, destination) }
	if h.silent.marked(destination.Address, time.Now()) {
		if dest, ok := other(); ok {
			conn, err := dial(ctx, dest)
			if err == nil {
				return conn, dest, nil
			}
			h.silent.forget(destination.Address) // the next try dials both
			return nil, destination, err
		}
	}
	conn, went, err := dialBeside(ctx, dial, destination, other, silentAfter)
	if err == nil && went != destination {
		h.silent.mark(destination.Address, time.Now())
		errors.LogInfo(ctx, "connecting at home ", went.Address, " instead of ", destination.Address, ", which did not answer")
	}
	return conn, went, err
}
