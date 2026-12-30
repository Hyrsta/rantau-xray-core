# Xray-core as built into Rantau VPN

This is the source of Xray-core [v26.10.31](https://github.com/XTLS/Xray-core/tree/v26.10.31) (commit
`a4a3dff5b20c2faae567b742c172c7b95e75c083`, Go module version
`v1.260327.1-0.20261031132019-a4a3dff5b20c`) used by Rantau VPN. Tag `v26.10.31-rantau.18` supplies the
source built into Android, macOS and Windows 2.2.70 and the releases after them that name it, until a newer tag.
It differs from `.17` only in the changes marked "since `.18`" below.
`v26.10.31-rantau.17` supplies Android, macOS and Windows 2.2.66 up to the first releases naming `.18`.
It differs from `.16` only in the changes marked "since `.17`" below.
`v26.10.31-rantau.16` supplies Android, macOS and Windows 2.2.65 up to the first releases naming `.17`.
It differs from `.15` only in the changes marked "since `.16`" below.
`v26.10.31-rantau.15` supplies Android, macOS and Windows 2.2.57 up to 2.2.64.
It differs from `.14` only in the lighter start, fewer wake-ups and smaller memory described below.
`v26.10.31-rantau.14` supplies the exact source built into Android, macOS and Windows 2.2.55 and 2.2.56 (their
licence notices name `.13`, which lacks these changes). It differs from `.13` only in the faster Smart mode
start and the reconnects after a network change or sleep, described below.
`v26.10.31-rantau.13` supplies Android, macOS and Windows 2.2.29 up to 2.2.54. It differs from `.12` only in the
Chinese sites at home option now also taking QUIC (HTTP/3), described below.
`v26.10.31-rantau.12` supplies Android and macOS 2.2.27 and Windows 2.2.27 and 2.2.28, up to the first releases
naming `.13`. It differs from `.11` only in the Chinese sites at home option described below.
`v26.10.31-rantau.11` supplies Android, macOS and Windows 2.2.18 up to the first releases naming `.12`.
It differs from `.10` only in the fewer wake-ups described below.
`v26.10.31-rantau.10` supplies the releases from 13 November 2026 that name it, up to the first ones naming
`.11`. It differs from `.9` only in the parts left out unless asked for, described below.
`v26.10.31-rantau.9` supplies the releases after Android 0.1.83, macOS 0.2.70 and Windows 1.0.77 that name
it, up to the first ones naming `.10`. It differs from `.8` only in the kept interface answer described below.
`v26.10.31-rantau.8` (the site names option described below) was built into no release.
`v26.10.31-rantau.7` supplies the releases after Android 0.1.81, macOS 0.2.69 and Windows 1.0.76, up to and
including Android 0.1.83, macOS 0.2.70 and Windows 1.0.77. It differs from `.6` in the raced lookups and the
sniffer option described below. `v26.10.31-rantau.6` supplies the releases after Android 0.1.78, macOS 0.2.67 and
Windows 1.0.73, up to and including Android 0.1.81, macOS 0.2.69 and Windows 1.0.76. It differs from `.5`
only in the dial outcomes described below.
`v26.10.31-rantau.5` supplies the releases after Android 0.1.61, macOS 0.2.50 and Windows 1.0.54, up to
and including Android 0.1.78, macOS 0.2.67 and Windows 1.0.73. It differs from `v26.10.31-rantau.4` only in one comment in
`proxy/vless/outbound/preconnect_policy.go`, which no longer names app versions. `v26.10.31-rantau.4`
supplies Android 0.1.61, macOS 0.2.50 and Windows 1.0.54 (its comment names Android 0.1.60 and Mac 0.2.49
as the first releases of the 20 to 40 second reserve; the versions here are the right ones).
`v26.10.31-rantau.3` (the DNS answer fix with the earlier two-second reserve) was built into Android
0.1.60 and macOS 0.2.49, GitHub-only builds that were never offered to users. Android 0.1.59 and macOS
0.2.48, the first releases with Xray v26.10.31, use `v26.10.31-rantau.2` (their licence notices name
`v26.10.31-rantau.1`, which lacks that release's pre-connect trial build switch). Earlier Android, macOS
and Windows releases retain their respective source tags (`v26.3.27-rantau`, `.2` and `.3`). This source
is published under Xray-core's own licence, the Mozilla Public License 2.0 ([LICENSE](LICENSE)).

## What differs from the original

The whole change is [xray-core.patch](xray-core.patch), applied with `patch -p1` to the original release.
Nothing is left out: since v26.9.30 Xray no longer uses the GPL-licensed
[sing](https://github.com/SagerNet/sing) library, so Shadowsocks 2022 and the rest of the original are
included as they are.

- **A home address that does not answer** (since `.18`, `proxy/freedom/silent_home.go`, `transport/internet/connect_watch.go`). With
  `WithMainlandSites`, a TCP connection with a sniffed name to a home address that is refused, or silent for 1 second, is also dialed at the
  first home address the instance's resolver gives for the name, and the first to connect is used. DNS abroad can give a site's front for
  visitors abroad, at an address that is itself at home and takes no connection from there.
- **A call or a game keeps the server's port** (since `.17`, `common/xudp/xudp.go`, `proxy/tun/handler.go`). A UDP flow from the
  tunnel is named after itself and the account (`ContextWithFlow`, `GetGlobalID`), so the server hands its socket to the
  connection that follows a broken one, and two flows of one program no longer ask for the same socket.
- **Room for a long download makes way for a call** (since `.17`, `proxy/vless/outbound/receive_room*.go`, `common/calls`,
  `proxy/tun`). While a call or a game goes through the tunnel (small packets both ways, counted by the TUN), a download gets the 4 MB
  only on a line that loses packets, and one that has them gives them back when the call has to wait. The window is set once for a
  connection and never while much of the buffer is unread: on Linux 5.15 to 6.1.67 and 6.6.6 the connection could otherwise stand still.
- **How long a dial took** (since `.17`, `transport/internet/connect_watch.go`). `ConnectWatch.Connected` and `Refused` give an embedder the
  time of a completed handshake and of a refusal, which Windows holds back for about 2 seconds.
- **Switches for an embedder** (since `.17`): `xudp.SetFlowNames`, `outbound.SetReceiveRoom` and `outbound.SetPreconnectAhead` turn the above, and the
  connections dialed ahead of their requests, off or down without a new build.
- **Whether sites answer** (since `.17`, `proxy/vless/outbound/answer_observer.go`). `outbound.SetAnswerObserver` hears of each connection
  whether the first of the answer came, or the server ended it before that. A server without internet of its own is noticed by it.
- **Chrome's hello on a processor without AES instructions** (since `.17`, `transport/internet/tls/chrome_no_aes.go`). `tls.UChrome` offers
  ChaCha20 first there, as Chrome does, for REALITY and for DNS over HTTPS. All other processors send the hello they always sent.
- **Steadier connections** (since `.16`). A request takes whichever connection to the server is ready first, its own or
  a reserve one, and a dial that was replaced, or that its request left behind, finishes its handshake instead of
  breaking off; nothing is dialed after a stop (`proxy/vless/outbound/preconnect.go`, `dial_observer.go`).
  `internet.CloseGoneAddresses` (`transport/internet/gone_address.go`, called by the embedder) ends the connections
  dialed from an address the computer no longer has, on macOS and Windows. `internet.ConnectWatch`
  (`connect_watch.go`) tells the embedder whether a server took a TCP connection at all, and
  `outbound.LargeTransferBytes` (`large_transfers.go`) whether anything larger than 20 KB moves through it.
  A read that fails is reported as an error instead of being waited on (`common/buf/readv_*.go`), so a download whose
  connection breaks ends instead of hanging.
- **A connection starts with its lookup** (since `.16`, `proxy/vless/outbound/preconnect.go`, `app/dns/question_observer.go`).
  A question to a resolver behind the server starts the dial for the request that follows it, at most 8 at a time; that
  request waits for the dial for a limited time instead of making its own. Names answered from the cache, blocked or sent
  directly start nothing.
- **A failed lookup is not served past its lifetime** (since `.16`, `app/dns/nameserver_cached.go`). With stale answers on,
  only addresses are given while the name is asked again.
- **A direct UDP flow has a port of its own on macOS** (since `.16`, `transport/internet/system_dialer.go`). macOS can give a
  socket for IPv6 and IPv4 together the port of another program's IPv4 socket, which then gets the answers. An IPv4 socket
  now finds the port and holds it until that socket has it.
- **A silent TCP connection is kept for the whole `connIdle`; a UDP flow for at most 300 seconds** (since `.16`,
  `features/policy/policy.go`), so that a long `connIdle` does not keep UDP flows, whose end nothing announces.
- **A tunnel that cannot loop** (since `.16`, `proxy/tun`, opt-in per instance with `WithTCPRefusal` and `WithMaxFlows`).
  A TCP connection from inside the tunnel to the engine's own server is answered with a reset, and there is a
  ceiling on the connections and UDP flows the handler has at once.
- **Room for long downloads on Android** (since `.16`, `proxy/vless/outbound/receive_room*.go`). A connection that has
  brought 4 MB may hold 4 MB on the way to the phone, or what the phone allows; at most four at a time.
- **Less work and memory** (since `.16`). DNS clients with the same rules share them and a live cached answer is given
  without a race (`app/dns`); log lines build their arguments only when the log takes them; released buffers and the
  TUN stack's packet headers need no allocation (`common/bytespool`, `common/buf`, `proxy/tun`). The TCP listener is a
  package of its own (`transport/internet/tcp/listen`), the CA bundle of the TLS security is linked only with
  `-tags xray_tls_bundle`, and macOS no longer links `encoding/gob`.
- **Lighter start, fewer wake-ups, less memory** (since `.15`).
  `core.WithBuiltApps` (`core/built_apps.go`, opt-in per instance): an instance takes App settings already built
  in the same process as they are, instead of encoding them and decoding them again; a caller that does not use it
  builds as before. A closed subscriber leaves its pubsub service at once (`common/signal/pubsub/pubsub.go`)
  instead of at a sweep every 30 seconds, and the VLESS and freedom outbounds (`proxy/vless/outbound/outbound.go`,
  `proxy/freedom/freedom.go`) end a connection's idle timer when it returns, so no timer is left to wake an idle
  device. A DNS lookup's flow (`proxy/dns/dns.go`) no longer starts an answers reader or takes a buffer it never
  uses; a verified REALITY client connection (`transport/internet/reality/reality.go`) lets go of its handshake
  state (key shares and both hellos; the fallback path keeps its connection as it is); the resolver
  (`app/dns/dns.go`) keeps each domain rule's client as one number in a list, and the rule's text only when it has
  one, instead of a struct and a pointer per rule.
- **Faster Smart mode start, reconnects after a network change or sleep** (since `.14`).
  `geodata.SetFixedLists` (`common/geodata/fixed_lists.go`, opt-in per process): lists that are never reloaded
  are built once and shared (the China list was built four times), without the forced garbage collections at
  peak memory (`common/geodata/strmatcher/peak_gc.go`), without rule copies kept for a reload and without the
  text form of each DNS rule; a process that does not call it builds its lists as before. `DNS.NetworkChanged`
  (`app/dns`) makes the resolvers' UDP links and DNS-over-HTTPS connections reconnect, and `DropPreconnects`
  (`proxy/vless/outbound/preconnect.go`) drops the reserve connections, when the app reports a network change.
  Reserve connections, UDP DNS links (`transport/internet/udp/dispatcher.go`) and DNS-over-HTTPS connections are
  also judged by the wall clock, because Go's monotonic clock stops while Android and macOS sleep.
- **Chinese sites at home** (`proxy/freedom/mainland_sites.go`, opt-in per instance with
  `freedom.WithMainlandSites`). A TCP connection that freedom carries with a sniffed name (TLS or HTTP), or
  (since `.13`) a UDP flow with a sniffed QUIC name, to a public IPv4 address outside the instance's home list
  is connected at the first home IPv4 address the instance's own resolver gives for that name, on the same
  port. A moved QUIC flow's datagrams for the app's address go to the home address (`homePacketWriter`, that
  address only), and its replies are given back as from the app's address (`PacketReader`), so the app's QUIC
  connection keeps its peer. Rantau's Smart mode routes Chinese sites directly by name; an app or browser that
  looked the name up itself through the tunnel got the site's servers abroad, and the direct connection then
  crossed the border. Other UDP, IPv6, local and reserved addresses, home addresses, connections without a
  name and names whose answer has no home address are dialed as before. Instances that do not opt in are
  unchanged.
- **Fewer wake-ups** (same work, less waking while a tunnel is up). The two reserve connections of one
  refill share one random lifetime, so they close together (`proxy/vless/outbound/preconnect.go`). A TCP
  window the system keeps closed is probed after one second, then twice as seldom up to every eight seconds,
  instead of ten times a second, and a connection whose data all arrived stops its timer
  (`proxy/tun/tcp_lightweight.go`). `ReadMultiBufferTimeout` (`common/buf/io.go`) waits on a timer that is
  stopped when the data comes first, instead of a goroutine that sleeps out the whole wait.
- **Left out unless asked for** (build tags). Parts Rantau never configures are built only with a tag, so
  the apps carry less code; a configuration that asks for one of them fails with an error instead of
  running without it. Lua scripts (the `script` of `app/dns`, `app/router` and the `noise` mask, and the Lua
  modules of `common/log` and `common/geodata`): `-tags xray_lua`, with `script_off.go` standing in. DNS over
  QUIC (`quic+local://` servers of `app/dns`): `-tags xray_doq`, with `nameserver_quic_off.go` standing in;
  `app/proxyman/inbound` now hands a Hysteria inbound its listen context through an interface
  (`ListenContext`, implemented by `proxy/hysteria`) instead of importing Hysteria, which changes nothing
  where Hysteria is built in. ECH configs looked up over DNS (`dnsQuery` of `transport/internet/tls`, moved
  unchanged to `ech_dns.go`): `-tags xray_ech_dns`, with `ech_dns_off.go` failing the lookup as any failed
  lookup does; a base64 `echConfigList` works as before. `common.GetGOBIN` and `GetGOPATH`, which nothing
  calls, are removed, and with them `go/build`.
- **The interface answer is kept** (`transport/internet/interface_cache.go`). A dial bound to a network interface
  looked the interface up by name every time; on Windows that lists every adapter of the computer and took tens to
  hundreds of milliseconds per connection. The answer is now kept: used as it is for 10 s, then used at once while
  it is looked up again behind the dial, and looked up first again after 60 s without a bound dial. A failed lookup
  or a refused socket option drops it. Only `sockopt_windows.go` uses it.
- **Site names to the server** (opt-in, per instance: `outbound.WithSiteNames`). The VLESS client asks its
  server for the name a TLS connection carries (the SNI that `routeOnly` sniffing read) instead of the IP
  address the application connected to, so a server with IPv6 exits can reach the site over IPv6, with IPv4
  as its fallback. Only TCP connections whose sniffed protocol is TLS change; everything else, and every
  instance that does not opt in, is sent as in the original.
- **Lookups raced within a group, groups in order.** With `enableParallelQuery` the DNS app races the
  servers of one group (equal `PolicyID`, next to each other) and asks the groups in order, a later one
  only when the one before it has failed; the original asks every server of every group at once. The
  first server with addresses wins, and one DNS answer without usable addresses (no such name, an empty
  answer, an answer `expectedIPs` set aside) decides for its group at once, while a timeout or a failed
  connection waits for the others.
- **Only the sniffers an inbound asks for** (opt-in, per instance: `dispatcher.WithOverrideSniffersOnly`).
  The dispatcher runs only the content sniffers of the protocols the inbound names in `destOverride`.
  The original runs all of them, and a first datagram or payload under 20 bytes waited up to 200 ms
  for the BitTorrent sniffers to tell. Metadata sniffers (FakeDNS) are kept.
- **Dial outcomes.** The VLESS outbound tells one process-wide observer (`outbound.SetDialObserver`)
  the outcome of each dial to the server (TCP and REALITY), for the Rantau engine's early health check.
  No destinations or payloads are passed.
- **UDP/443 refusal.** The VLESS client rejects unsupported Vision UDP/443 after routing but before
  dialing, and the TUN inbound answers the application with an IPv4 ICMP port-unreachable that quotes
  only the original IP and UDP headers. Chinese/LAN direct UDP and explicitly enabled UDP443 remain
  supported. Aggregate counters record only association and refusal totals.
- **UDP destination isolation.** Each UDP source/destination pair has its own TUN association and
  routing decision, while reply source metadata (full cone) is preserved. Refusing one unsupported
  destination does not close another flow from the same application socket.
- **IPv6 refusal and deferred startup** (both opt-in, per instance). IPv6 TCP is answered with a reset
  and IPv6 UDP with ICMPv6 port unreachable, so applications fall back to IPv4. Packet reads can wait
  until the embedder has started the core and its outbounds (`Handler.Activate`). The handler's `Close`
  runs once. On Android a descriptor that cannot be set non-blocking is left to the application.
- **Demand-driven connection reserve** in place of the original `testpre` workers: at most two
  idle/in-flight sockets, three-second reserve dial timeout, immediate normal dialing when empty, and
  demand-driven cooldown after failures. Each idle socket lives a random 20 to 40 seconds
  (`preconnect_policy.go`), inside the server's 60-second wait for a first request, and is read through
  TLS for 2 ms just before use, so one the server has already closed is discarded and the request dials
  normally instead of failing. Idle expiry never replenishes connections; handler shutdown cancels and
  drains owned work. Speculative REALITY authentication failures close the raw socket without detached
  camouflage requests, and unused TLS reserves close through the raw socket. (Until `.3` the lifetime was
  two seconds without the check, and a `preconnect_trial` build tag selected the 20 to 40 second policy.)
- **Instance shutdown.** Closing an instance ends the TUN stack's UDP flows (a packet still on its
  way opens none) and closes the DNS app's nameservers (UDP link and request timer, DoH idle
  connections), so a stopped instance is released at once instead of after their idle timeouts.
  The blackhole outbound's `Close` ends its blocked UDP flows, which otherwise waited 30 to 90 s of
  inactivity, and stops their inactivity timers.
- **Health-check reserve isolation.** A context marker lets health-check connections bypass
  application reserve lookup and refill; normal transport authentication is unchanged.
- **DNS answer when name servers disagree.** When the servers asked for a name fail differently (for
  example an answer that `expectedIPs` set aside, then "no such name" from the next server), the last
  server that answered decides the error, so the DNS outbound answers the client at once instead of
  sending nothing. When that server gave no DNS answer either, nothing is answered, as before.
- Regression tests for all of the above, next to the changed files.

These are correctness and resource-ownership changes; this source tag makes no application-speed or
network-performance claim. Other than these changes, the source matches the original release. The
original's `.github` folder (its build, Docker, Dependabot and issue settings) is not part of the apps
and is left out here.
