package tun

import (
	"context"
	"net/netip"
	"sync/atomic"
)

type ipv6RefusalKey struct{}
type deferredStartupKey struct{}
type tcpRefusalKey struct{}
type maxFlowsKey struct{}

// WithDeferredStartup keeps TUN packet reads paused until Handler.Activate is
// called after the core instance and its outbounds have started. The TUN is
// opened, as always, when the inbound starts.
func WithDeferredStartup(ctx context.Context) context.Context {
	return context.WithValue(ctx, deferredStartupKey{}, true)
}

// WithIPv6Refusal asks this TUN instance to refuse IPv6 TCP/UDP before accepting
// traffic. Clients without IPv6 egress can request IPv4 fallback; other users
// retain the normal IPv6 forwarding behavior. The setting is instance-local.
func WithIPv6Refusal(ctx context.Context) context.Context {
	return context.WithValue(ctx, ipv6RefusalKey{}, true)
}

// WithTCPRefusal asks this TUN instance to reset every TCP connection to address at once. A client whose own
// connections to its server stay out of the TUN by a route only needs it: when that route goes (the Wi-Fi was turned
// off) and those of the TUN stay, each of its connections would come in here as one of an app and be given
// a connection to the server, which comes in here in turn. The setting is instance-local.
func WithTCPRefusal(ctx context.Context, address netip.AddrPort) context.Context {
	return context.WithValue(ctx, tcpRefusalKey{}, address)
}

var selfRefusals atomic.Int64

// SelfRefusals counts the connections that WithTCPRefusal turned away, for this process. While it grows, a client that
// cannot reach its server is told so by its own TUN: the way to the server is missing, not the server.
func SelfRefusals() int64 { return selfRefusals.Load() }

// WithMaxFlows bounds how many TCP connections, and how many UDP flows, of this TUN instance are open at once
// (StackOptions.MaxFlows). The setting is instance-local.
func WithMaxFlows(ctx context.Context, n int) context.Context {
	return context.WithValue(ctx, maxFlowsKey{}, n)
}
