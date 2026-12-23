// Package dns is an implementation of core.DNS feature.
package dns

import (
	"context"
	go_errors "errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/utils"
	"github.com/xtls/xray-core/features/dns"
)

// DNS is a DNS rely server.
type DNS struct {
	sync.Mutex
	disableFallback        bool
	disableFallbackIfMatch bool
	enableParallelQuery    bool
	ipOption               *dns.IPOption
	hosts                  *StaticHosts
	clients                []*Client
	ctx                    context.Context
	domainMatcher          geodata.DomainMatcher
	matcherInfos           domainMatcherInfos
	checkSystem            bool
	script                 *scriptEngine
}

// domainMatcherInfos is what each index Server.domainMatcher returns names: its client, and its rule's text for the
// debug log, kept only when the rules have one (ruleText). Rantau, 2026-12-10: before, a struct and a pointer to it for
// each rule; the engine's China list in two resolvers made that 0.4 MB of a running core's 1.4 MB.
//
// twins[i] are the clients after client i given the very same rules (one slice), next to it: the matcher holds those
// rules once and a match names client i, then its twins, the order separate copies gave (Rantau, 2026-12-11: the
// engine gives the China list to both AliDNS addresses, and the matcher held it twice).
type domainMatcherInfos struct {
	clients []uint16
	rules   []string
	twins   map[uint16][]uint16
}

// sameRules reports whether a and b are one slice (not equal contents: comparing thousands of rules is the cost
// being saved).
func sameRules(a, b []*geodata.DomainRule) bool {
	return len(a) > 0 && len(a) == len(b) && &a[0] == &b[0]
}

func (m *domainMatcherInfos) add(clientIdx int, rule *geodata.DomainRule) {
	m.clients = append(m.clients, uint16(clientIdx))
	if !geodata.FixedLists() { // with fixed lists no rule has a text
		m.rules = append(m.rules, ruleText(rule))
	}
}

func (m *domainMatcherInfos) rule(index uint32) string {
	if int(index) < len(m.rules) {
		return m.rules[index]
	}
	return ""
}

// New creates a new DNS server with given configuration.
func New(ctx context.Context, config *Config) (*DNS, error) {
	var clientIP net.IP
	switch len(config.ClientIp) {
	case 0, net.IPv4len, net.IPv6len:
		clientIP = net.IP(config.ClientIp)
	default:
		return nil, errors.New("unexpected client IP length ", len(config.ClientIp))
	}

	var ipOption dns.IPOption
	checkSystem := false
	switch config.QueryStrategy {
	case QueryStrategy_USE_IP:
		ipOption = dns.IPOption{
			IPv4Enable: true,
			IPv6Enable: true,
			FakeEnable: false,
		}
	case QueryStrategy_USE_SYS:
		ipOption = dns.IPOption{
			IPv4Enable: true,
			IPv6Enable: true,
			FakeEnable: false,
		}
		checkSystem = true
	case QueryStrategy_USE_IP4:
		ipOption = dns.IPOption{
			IPv4Enable: true,
			IPv6Enable: false,
			FakeEnable: false,
		}
	case QueryStrategy_USE_IP6:
		ipOption = dns.IPOption{
			IPv4Enable: false,
			IPv6Enable: true,
			FakeEnable: false,
		}
	default:
		return nil, errors.New("unexpected query strategy ", config.QueryStrategy)
	}

	hosts, err := NewStaticHosts(config.StaticHosts)
	if err != nil {
		return nil, errors.New("failed to create hosts").Base(err)
	}

	defaultTag := config.Tag
	if len(config.Tag) == 0 {
		defaultTag = generateRandomTag()
	}

	clients := make([]*Client, 0, len(config.NameServer))
	var matcherInfos domainMatcherInfos
	effectiveRules := make([]*geodata.DomainRule, 0)
	// The last client whose rules were added alone (not after the local TLDs), and its first twin's owner.
	lastIdx, lastOwner := -1, -1
	var lastRules []*geodata.DomainRule

	for _, ns := range config.NameServer {
		clientIdx := len(clients)
		updateRules := func(isLocalNameServer bool) {
			if !isLocalNameServer && lastIdx == clientIdx-1 && sameRules(ns.Domain, lastRules) {
				if matcherInfos.twins == nil {
					matcherInfos.twins = map[uint16][]uint16{}
				}
				matcherInfos.twins[uint16(lastOwner)] = append(matcherInfos.twins[uint16(lastOwner)], uint16(clientIdx))
				lastIdx = clientIdx
				return
			}
			lastIdx, lastOwner, lastRules = -1, -1, nil
			if !isLocalNameServer && len(ns.Domain) > 0 {
				lastIdx, lastOwner, lastRules = clientIdx, clientIdx, ns.Domain
			}
			// Prioritize local domains with specific TLDs or those without any dot for the local DNS
			if isLocalNameServer {
				effectiveRules = append(effectiveRules, localTLDsAndDotlessDomainsRules...)
				for _, rule := range localTLDsAndDotlessDomainsRules {
					matcherInfos.add(clientIdx, rule)
				}
			}

			effectiveRules = append(effectiveRules, ns.Domain...)
			for _, rule := range ns.Domain {
				matcherInfos.add(clientIdx, rule)
			}
		}

		myClientIP := clientIP
		switch len(ns.ClientIp) {
		case net.IPv4len, net.IPv6len:
			myClientIP = net.IP(ns.ClientIp)
		}

		disableCache := config.DisableCache
		if ns.DisableCache != nil {
			disableCache = *ns.DisableCache
		}

		serveStale := config.ServeStale
		if ns.ServeStale != nil {
			serveStale = *ns.ServeStale
		}

		serveExpiredTTL := config.ServeExpiredTTL
		if ns.ServeExpiredTTL != nil {
			serveExpiredTTL = *ns.ServeExpiredTTL
		}

		tag := defaultTag
		if len(ns.Tag) > 0 {
			tag = ns.Tag
		}

		clientIPOption := ResolveIpOptionOverride(ns.QueryStrategy, ipOption)
		if !clientIPOption.IPv4Enable && !clientIPOption.IPv6Enable {
			return nil, errors.New("no QueryStrategy available for ", ns.Address)
		}

		client, err := NewClient(ctx, ns, myClientIP, disableCache, serveStale, serveExpiredTTL, tag, clientIPOption, updateRules)
		if err != nil {
			return nil, errors.New("failed to create client").Base(err)
		}
		clients = append(clients, client)
	}

	var domainMatcher geodata.DomainMatcher
	if len(effectiveRules) > 0 {
		domainMatcher, err = geodata.DomainReg.BuildDomainMatcher(effectiveRules)
		if err != nil {
			return nil, err
		}
	}

	// If there is no DNS client in config, add a `localhost` DNS client
	if len(clients) == 0 {
		clients = append(clients, NewLocalDNSClient(ipOption))
	}

	var script *scriptEngine
	if config.Script != "" {
		if script, err = newScriptEngine(config.Script); err != nil {
			return nil, errors.New("failed to prepare DNS script").Base(err)
		}
	}

	return &DNS{
		hosts:                  hosts,
		ipOption:               &ipOption,
		clients:                clients,
		ctx:                    ctx,
		domainMatcher:          domainMatcher,
		matcherInfos:           matcherInfos,
		disableFallback:        config.DisableFallback,
		disableFallbackIfMatch: config.DisableFallbackIfMatch,
		enableParallelQuery:    config.EnableParallelQuery,
		checkSystem:            checkSystem,
		script:                 script,
	}, nil
}

// Type implements common.HasType.
func (*DNS) Type() interface{} {
	return dns.ClientType()
}

// Start implements common.Runnable.
func (s *DNS) Start() error {
	if s.script != nil {
		if err := s.script.start(s); err != nil {
			return errors.New("failed to initialize DNS script").Base(err)
		}
	}
	return nil
}

// Close implements common.Closable.
func (s *DNS) Close() error {
	if s.script != nil {
		s.script.close()
	}
	// A nameserver's open link, request timer and idle connections keep the dispatcher, and with it the closed
	// instance, until they time out (a minute or more); an app that restarts the instance would collect them
	for _, client := range s.clients {
		common.Close(client.server)
	}
	return nil
}

// networkChanger is a name server that keeps a connection open between lookups.
type networkChanger interface{ networkChanged() }

// NetworkChanged makes the name servers open new connections for their next lookups (Rantau: the engine calls it
// when the device's network changed). A connection made through the old network may wait on a path that is gone,
// where nothing closes it: lookups of new names then waited out each resolver's timeout until the link idled out
// about a minute later. Cached answers are kept.
func (s *DNS) NetworkChanged() {
	for _, client := range s.clients {
		if server, ok := client.server.(networkChanger); ok {
			server.networkChanged()
		}
	}
}

// IsOwnLink implements proxy.dns.ownLinkVerifier
func (s *DNS) IsOwnLink(ctx context.Context) bool {
	inbound := session.InboundFromContext(ctx)
	if inbound == nil {
		return false
	}
	for _, client := range s.clients {
		if client.tag == inbound.Tag {
			return true
		}
	}
	return false
}

// MayUseSystemResolver reports whether any name server configured here could
// still resolve through the system resolver. That is what happens when no name
// server is configured at all, and it is also what a name server pointed at
// "localhost" does. Callers that are about to redirect the system resolver need
// to know, because a resolution path that reaches it would then loop back to
// them.
//
// Any such server is enough: name servers can be selected per domain, so a
// single local one makes some query reach the system resolver even when
// independent upstreams are configured alongside it.
func (s *DNS) MayUseSystemResolver() bool {
	if len(s.clients) == 0 {
		return true
	}
	for _, client := range s.clients {
		if _, isLocal := client.server.(*LocalNameServer); isLocal {
			return true
		}
	}
	return false
}

// LookupIP implements dns.Client.
func (s *DNS) LookupIP(domain string, option dns.IPOption) ([]net.IP, uint32, error) {
	// Normalize the FQDN form query
	domain = strings.TrimSuffix(domain, ".")
	if domain == "" {
		return nil, 0, errors.New("empty domain name")
	}

	if s.checkSystem {
		supportIPv4, supportIPv6 := utils.CheckRoutes()
		option.IPv4Enable = option.IPv4Enable && supportIPv4
		option.IPv6Enable = option.IPv6Enable && supportIPv6
	} else {
		option.IPv4Enable = option.IPv4Enable && s.ipOption.IPv4Enable
		option.IPv6Enable = option.IPv6Enable && s.ipOption.IPv6Enable
	}

	if !option.IPv4Enable && !option.IPv6Enable {
		return nil, 0, dns.ErrEmptyResponse
	}

	// Static host lookup
	switch addrs, err := s.hosts.Lookup(domain, option); {
	case err != nil:
		if go_errors.Is(err, dns.ErrEmptyResponse) {
			return nil, 0, dns.ErrEmptyResponse
		}
		return nil, 0, errors.New("returning nil for domain ", domain).Base(err)
	case addrs == nil: // Domain not recorded in static host
		break
	case len(addrs) == 0: // Domain recorded, but no valid IP returned (e.g. IPv4 address with only IPv6 enabled)
		return nil, 0, dns.ErrEmptyResponse
	case len(addrs) == 1 && addrs[0].Family().IsDomain(): // Domain replacement
		errors.LogInfo(s.ctx, "domain replaced: ", domain, " -> ", addrs[0].Domain())
		domain = addrs[0].Domain()
	default: // Successfully found ip records in static host
		errors.LogInfo(s.ctx, "returning ", len(addrs), " IP(s) for domain ", domain, " -> ", addrs)
		ips, err := toNetIP(addrs)
		if err != nil {
			return nil, 0, err
		}
		return ips, 10, nil // Hosts ttl is 10
	}

	// Name servers lookup
	if s.script != nil {
		return s.script.query(domain, option)
	}
	if s.enableParallelQuery {
		return s.parallelQuery(domain, option)
	} else {
		return s.serialQuery(domain, option)
	}
}

func (s *DNS) sortClients(domain string) []*Client {
	clients := make([]*Client, 0, len(s.clients))
	clientUsed := make([]bool, len(s.clients))
	// The rule texts and client names only feed debug lines: built only when the log takes them (Rantau,
	// 2026-12-11; before, a Sprintf per matched rule and the names at every lookup, at the engine's warning level).
	debug := log.GetSeverity() >= log.Severity_Debug
	var clientNames, domainRules []string

	// Priority domain matching
	hasMatch := false
	if s.domainMatcher != nil {
		matchSlice := s.domainMatcher.Match(strings.ToLower(domain))
		sort.Slice(matchSlice, func(i, j int) bool {
			return matchSlice[i] < matchSlice[j]
		})
		for _, match := range matchSlice {
			owner := s.matcherInfos.clients[match]
			twins := s.matcherInfos.twins[owner]
			for t := -1; t < len(twins); t++ {
				clientIdx := owner
				if t >= 0 {
					clientIdx = twins[t]
				}
				client := s.clients[clientIdx]
				if debug {
					domainRules = append(domainRules, fmt.Sprintf("%s(DNS idx:%d)", s.matcherInfos.rule(match), clientIdx))
				}
				if clientUsed[clientIdx] {
					continue
				}
				clientUsed[clientIdx] = true
				clients = append(clients, client)
				if debug {
					clientNames = append(clientNames, client.Name())
				}
				hasMatch = true
				if client.finalQuery {
					logDecision(s.ctx, domain, domainRules, clientNames)
					return clients
				}
			}
		}
	}

	if !(s.disableFallback || s.disableFallbackIfMatch && hasMatch) {
		// Default round-robin query
		for idx, client := range s.clients {
			if clientUsed[idx] || client.skipFallback {
				continue
			}
			clientUsed[idx] = true
			clients = append(clients, client)
			if debug {
				clientNames = append(clientNames, client.Name())
			}
			if client.finalQuery {
				logDecision(s.ctx, domain, domainRules, clientNames)
				return clients
			}
		}
	}

	logDecision(s.ctx, domain, domainRules, clientNames)

	if len(clients) == 0 {
		if len(s.clients) > 0 {
			clients = append(clients, s.clients[0])
			errors.LogWarning(s.ctx, "domain ", domain, " will use the first DNS: ", []string{s.clients[0].Name()})
		} else {
			errors.LogError(s.ctx, "no DNS clients available for domain ", domain, " and no default clients configured")
		}
	}

	return clients
}

// ruleText is a rule as the debug log names it. With fixed lists (geodata.SetFixedLists) it is empty: the text of
// each of thousands of rules took a protobuf text encoding at every start, and was kept, for a debug line only.
func ruleText(rule *geodata.DomainRule) string {
	if geodata.FixedLists() {
		return ""
	}
	return rule.String()
}

func logDecision(ctx context.Context, domain string, domainRules []string, clientNames []string) {
	if log.GetSeverity() < log.Severity_Debug {
		return
	}
	if len(domainRules) > 0 {
		errors.LogDebug(ctx, "domain ", domain, " matches following rules: ", domainRules)
	}
	if len(clientNames) > 0 {
		errors.LogDebug(ctx, "domain ", domain, " will use DNS in order: ", clientNames)
	}
}

func mergeQueryErrors(domain string, errs []error) error {
	if len(errs) == 0 {
		return dns.ErrEmptyResponse
	}

	var noRNF, last error
	disagree := false
	for _, err := range errs {
		if go_errors.Is(err, errRecordNotFound) {
			continue // server no response, ignore
		}
		last = err
		if noRNF == nil {
			noRNF = err
		} else if !go_errors.Is(err, noRNF) {
			disagree = true
		}
	}
	if disagree {
		// The servers disagree, for example an answer that expectedIPs set aside (empty) and "no such name" from the
		// next server. Combined, the errors carry no DNS code, so the DNS outbound would answer nothing and the client
		// would wait out its timeout on every try. The last server that answered decides; when it gave no DNS
		// answer either, nothing is answered, as before.
		if dns.RCodeFromError(last) == 0 && !go_errors.Is(last, dns.ErrEmptyResponse) {
			return errors.New("returning nil for domain ", domain).Base(errors.Combine(errs...))
		}
		noRNF = last
	}
	if go_errors.Is(noRNF, dns.ErrEmptyResponse) {
		return dns.ErrEmptyResponse
	}
	if noRNF == nil {
		noRNF = errRecordNotFound
	}
	return errors.New("returning nil for domain ", domain).Base(noRNF)
}

func (s *DNS) serialQuery(domain string, option dns.IPOption) ([]net.IP, uint32, error) {
	var errs []error
	for _, client := range s.sortClients(domain) {
		if !option.FakeEnable && strings.EqualFold(client.Name(), "FakeDNS") {
			errors.LogDebug(s.ctx, "skip DNS resolution for domain ", domain, " at server ", client.Name())
			continue
		}

		ips, ttl, err := client.QueryIP(s.ctx, domain, option)

		if len(ips) > 0 {
			return ips, ttl, nil
		}

		errors.LogInfoInner(s.ctx, err, "failed to lookup ip for domain ", domain, " at server ", client.Name(), " in serial query mode")
		if err == nil {
			err = dns.ErrEmptyResponse
		}
		errs = append(errs, err)
	}
	return nil, 0, mergeQueryErrors(domain, errs)
}

// parallelQuery races the servers of one group (equal PolicyID, next to each other) and takes the groups in
// order, as serialQuery takes single servers. Xray asks every server of every group at once; here a later
// group is asked only when the one before it has failed, so a name is not sent to servers that are only a
// fallback for it. Within a group the first server with addresses wins. The servers of a group stand for the
// same resolver, so one DNS answer without usable addresses (no such name, an empty answer, an answer
// expectedIPs set aside) decides for the group at once: a second connection to the same resolver answers a
// lookup the first one is stuck on, and a stuck one never holds back a name the other has already answered.
func (s *DNS) parallelQuery(domain string, option dns.IPOption) ([]net.IP, uint32, error) {
	var errs []error
	clients := s.sortClients(domain)
	groups, _ := makeGroups( /*s.ctx,*/ clients)
	for _, g := range groups {
		ips, ttl, groupErrs := s.raceGroup(domain, option, clients[g.start:g.end+1])
		if len(ips) > 0 {
			return ips, ttl, nil
		}
		errs = append(errs, groupErrs...)
	}
	return nil, 0, mergeQueryErrors(domain, errs)
}

// raceGroup asks every server of a group at once. It returns the first addresses, or the errors so far once
// one server gave a DNS answer without addresses or all have failed. The decisive error comes last, where
// mergeQueryErrors looks for the server that answered. Lookups still under way finish for the cache.
func (s *DNS) raceGroup(domain string, option dns.IPOption, members []*Client) ([]net.IP, uint32, []error) {
	var errs []error
	failed := func(client *Client, err error) error {
		if err == nil {
			err = dns.ErrEmptyResponse
		}
		errors.LogInfoInner(s.ctx, err, "failed to lookup ip for domain ", domain, " at server ", client.Name(), " in parallel query mode")
		errs = append(errs, err)
		return err
	}
	if len(members) == 1 {
		client := members[0]
		if !option.FakeEnable && strings.EqualFold(client.Name(), "FakeDNS") {
			errors.LogDebug(s.ctx, "skip DNS resolution for domain ", domain, " at server ", client.Name())
			return nil, 0, nil
		}
		ips, ttl, err := client.QueryIP(s.ctx, domain, option)
		if len(ips) > 0 {
			return ips, ttl, nil
		}
		failed(client, err)
		return nil, 0, errs
	}
	// A member whose cache holds a live answer gives it at once, as its racer would: the race would start a
	// goroutine and a timer for each member, for an answer already here (Rantau, 2026-12-11). Stale answers,
	// misses and cached failures race as before. FakeDNS keeps no cache, so it never answers here.
	for _, client := range members {
		if ips, ttl, ok := client.cachedIP(domain, option); ok {
			return ips, ttl, nil
		}
	}
	results := asyncQueryAll(domain, option, members, s.ctx)
	for range members {
		result := <-results
		if result.err == nil && len(result.ips) > 0 {
			return result.ips, result.ttl, nil
		}
		if err := failed(members[result.index], result.err); answered(err) {
			break
		}
	}
	return nil, 0, errs
}

// answered reports whether a failed lookup still carried a DNS answer: a response code, or a response
// without usable addresses. A timeout or a failed connection did not.
func answered(err error) bool {
	return go_errors.Is(err, dns.ErrEmptyResponse) || dns.RCodeFromError(err) != 0
}

type queryResult struct {
	ips   []net.IP
	ttl   uint32
	err   error
	index int
}

func asyncQueryAll(domain string, option dns.IPOption, clients []*Client, ctx context.Context) chan queryResult {
	if len(clients) == 0 {
		ch := make(chan queryResult)
		close(ch)
		return ch
	}

	ch := make(chan queryResult, len(clients))
	for i, client := range clients {
		if !option.FakeEnable && strings.EqualFold(client.Name(), "FakeDNS") {
			errors.LogDebug(ctx, "skip DNS resolution for domain ", domain, " at server ", client.Name())
			ch <- queryResult{err: dns.ErrEmptyResponse, index: i}
			continue
		}

		go func(i int, c *Client) {
			qctx := ctx
			if !c.server.IsDisableCache() {
				nctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.timeoutMs*2)
				qctx = nctx
				defer cancel()
			}
			ips, ttl, err := c.QueryIP(qctx, domain, option)
			ch <- queryResult{ips: ips, ttl: ttl, err: err, index: i}
		}(i, client)
	}
	return ch
}

type group struct{ start, end int }

// merge only adjacent and rule-equivalent Client into a single group
func makeGroups( /*ctx context.Context,*/ clients []*Client) ([]group, []int) {
	n := len(clients)
	if n == 0 {
		return nil, nil
	}
	groups := make([]group, 0, n)
	groupOf := make([]int, n)

	s, e := 0, 0
	for i := 1; i < n; i++ {
		if clients[i-1].policyID == clients[i].policyID {
			e = i
		} else {
			for k := s; k <= e; k++ {
				groupOf[k] = len(groups)
			}
			groups = append(groups, group{start: s, end: e})
			s, e = i, i
		}
	}
	for k := s; k <= e; k++ {
		groupOf[k] = len(groups)
	}
	groups = append(groups, group{start: s, end: e})

	// var b strings.Builder
	// b.WriteString("dns grouping: total clients=")
	// b.WriteString(strconv.Itoa(n))
	// b.WriteString(", groups=")
	// b.WriteString(strconv.Itoa(len(groups)))

	// for gi, g := range groups {
	// 	b.WriteString("\n  [")
	// 	b.WriteString(strconv.Itoa(g.start))
	// 	b.WriteString("..")
	// 	b.WriteString(strconv.Itoa(g.end))
	// 	b.WriteString("] gid=")
	// 	b.WriteString(strconv.Itoa(gi))
	// 	b.WriteString(" pid=")
	// 	b.WriteString(strconv.FormatUint(uint64(clients[g.start].policyID), 10))
	// 	b.WriteString(" members: ")

	// 	for i := g.start; i <= g.end; i++ {
	// 		if i > g.start {
	// 			b.WriteString(", ")
	// 		}
	// 		b.WriteString(strconv.Itoa(i))
	// 		b.WriteByte(':')
	// 		b.WriteString(clients[i].Name())
	// 	}
	// }
	// errors.LogDebug(ctx, b.String())

	return groups, groupOf
}

func init() {
	common.Must(common.RegisterConfig((*Config)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return New(ctx, config.(*Config))
	}))
}
