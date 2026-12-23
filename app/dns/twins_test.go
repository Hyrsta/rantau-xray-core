package dns

import (
	"context"
	"fmt"
	"math/rand"
	"slices"
	"testing"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	feature_dns "github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/proxy/freedom"
	"google.golang.org/protobuf/proto"
)

// twinsDNS starts an instance whose resolver has the engine's Smart mode layout: three VPN servers given one list
// (the first two skip the fallback, the last is final), two China servers given another, three servers without
// rules. shared gives each list to its servers as one slice (twins); else each server gets a copy, as before.
func twinsDNS(t *testing.T, vpn, china []*geodata.DomainRule, shared bool) *DNS {
	t.Helper()
	list := func(rules []*geodata.DomainRule) []*geodata.DomainRule {
		if shared {
			return rules
		}
		return slices.Clone(rules)
	}
	server := func(port uint32, policy uint32, rules []*geodata.DomainRule) *NameServer {
		return &NameServer{Address: &net.Endpoint{Network: net.Network_UDP, Address: net.NewIPOrDomain(net.IPAddress([]byte{127, 0, 0, 1})), Port: port},
			PolicyID: policy, Domain: rules, Tag: fmt.Sprint("ns", port)}
	}
	config := &Config{QueryStrategy: QueryStrategy_USE_IP4, EnableParallelQuery: true}
	for i := uint32(0); i < 3; i++ {
		ns := server(9001+i, 1+i, list(vpn))
		ns.SkipFallback, ns.FinalQuery = true, i == 2
		config.NameServer = append(config.NameServer, ns)
	}
	for i := uint32(0); i < 2; i++ {
		config.NameServer = append(config.NameServer, server(9101+i, 4, list(china)))
	}
	for i := uint32(0); i < 3; i++ {
		config.NameServer = append(config.NameServer, server(9201+i, 5+i, nil))
	}
	apps := []proto.Message{&dispatcher.Config{}, &proxyman.OutboundConfig{}, &policy.Config{}, config} // the dispatcher first, as the engine orders them
	built := map[*serial.TypedMessage]proto.Message{}
	c := &core.Config{Outbound: []*core.OutboundHandlerConfig{{ProxySettings: serial.ToTypedMessage(&freedom.Config{})}}}
	for _, app := range apps {
		entry := &serial.TypedMessage{Type: serial.GetMessageType(app)}
		c.App = append(c.App, entry)
		built[entry] = app
	}
	instance, err := core.NewWithContext(core.WithBuiltApps(context.Background(), built), c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { instance.Close() })
	return instance.GetFeature(feature_dns.ClientType()).(*DNS)
}

// The resolver given each list as one slice holds it once (twins) and picks, for every name, the same servers in
// the same order as with a copy per server: a differential test over random rules of every kind and names that
// hit them, their subdomains, keywords and nothing (Rantau, 2026-12-11).
func TestTwinsChooseAsCopies(t *testing.T) {
	random := rand.New(rand.NewSource(7))
	word := func() string {
		b := make([]byte, 3+random.Intn(6))
		for i := range b {
			b[i] = byte('a' + random.Intn(26))
		}
		return string(b)
	}
	kinds := []geodata.Domain_Type{geodata.Domain_Domain, geodata.Domain_Full, geodata.Domain_Substr, geodata.Domain_Domain, geodata.Domain_Regex}
	rule := func(kind geodata.Domain_Type, value string) *geodata.DomainRule {
		return &geodata.DomainRule{Value: &geodata.DomainRule_Custom{Custom: &geodata.Domain{Type: kind, Value: value}}}
	}
	var names []string
	list := func(n int) []*geodata.DomainRule {
		rules := make([]*geodata.DomainRule, 0, n)
		for range n {
			kind := kinds[random.Intn(len(kinds))]
			value := word() + "." + []string{"com", "cn", "net"}[random.Intn(3)]
			if kind == geodata.Domain_Substr {
				value = word()
			}
			if kind == geodata.Domain_Regex {
				value = "^" + word() + `[0-9]+\.example\.org$`
				names = append(names, value[1:len(value)-23]+"42.example.org")
			} else {
				names = append(names, value, word()+"."+value, "x"+value+".io")
			}
			rules = append(rules, rule(kind, value))
		}
		return rules
	}
	vpn, china := list(300), list(3000)
	china = append(china, vpn[:40]...) // names in both lists
	for range 2000 {
		names = append(names, word()+"."+word()+".com")
	}
	sharedDNS, copiedDNS := twinsDNS(t, vpn, china, true), twinsDNS(t, vpn, china, false)
	if len(sharedDNS.matcherInfos.clients) != len(vpn)+len(china) || len(copiedDNS.matcherInfos.clients) != 3*len(vpn)+2*len(china) {
		t.Fatalf("rules held: shared %d, copied %d", len(sharedDNS.matcherInfos.clients), len(copiedDNS.matcherInfos.clients))
	}
	tags := func(clients []*Client) (s []string) {
		for _, c := range clients {
			s = append(s, c.tag)
		}
		return s
	}
	matched := 0
	for _, name := range names {
		got, want := tags(sharedDNS.sortClients(name)), tags(copiedDNS.sortClients(name))
		if !slices.Equal(got, want) {
			t.Fatalf("%s: shared %v, copied %v", name, got, want)
		}
		if len(copiedDNS.domainMatcher.Match(name)) > 0 {
			matched++
		}
	}
	if matched < len(names)/2 || matched == len(names) {
		t.Fatalf("only %d of %d names matched a rule", matched, len(names))
	}
	t.Logf("%d names, %d matched a rule", len(names), matched)
}
