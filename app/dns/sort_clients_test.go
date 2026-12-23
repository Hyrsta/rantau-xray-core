package dns

import (
	"testing"

	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
)

type warningOnly struct{}

func (warningOnly) Handle(log.Message)     {}
func (warningOnly) Severity() log.Severity { return log.Severity_Warning }

// Below debug level, choosing a lookup's servers builds no debug text: only the list of clients and what is
// used (Rantau, 2026-12-11; before, the client names and a Sprintf per matched rule at every lookup).
func TestSortClientsBuildsNoDebugTextBelowDebug(t *testing.T) {
	log.RegisterHandler(warningOnly{})
	server := raceDNS(raceClient(&raceServer{name: "a"}, 1), raceClient(&raceServer{name: "b"}, 2), raceClient(&raceServer{name: "c"}, 3))
	if got := len(server.sortClients("a.example")); got != 3 {
		t.Fatalf("%d clients", got)
	}
	if allocs := testing.AllocsPerRun(100, func() { server.sortClients("a.example") }); allocs > 2 {
		t.Errorf("%v allocations per choice", allocs)
	}
}

// Below debug level, the expected-address filter's debug line costs nothing (Rantau, 2026-12-11).
func TestFilterIPsBuildsNoDebugLineBelowDebug(t *testing.T) {
	log.RegisterHandler(warningOnly{})
	rules, err := geodata.ParseIPRules([]string{"1.2.3.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	matcher, err := geodata.IPReg.BuildIPMatcher(rules)
	if err != nil {
		t.Fatal(err)
	}
	client := raceClient(&raceServer{name: "a"}, 1)
	client.expectedIPs = matcher
	ips := []net.IP{{1, 2, 3, 4}, {5, 6, 7, 8}}
	if got, _, err := client.filterIPs("a.example", ips, 60); err != nil || len(got) != 1 {
		t.Fatalf("got %v, %v", got, err)
	}
	filter := testing.AllocsPerRun(100, func() { _, _ = matcher.FilterIPs(ips) })
	if allocs := testing.AllocsPerRun(100, func() { _, _, _ = client.filterIPs("a.example", ips, 60) }); allocs > filter {
		t.Errorf("%v allocations per filter, the matcher's own %v", allocs, filter)
	}
}
