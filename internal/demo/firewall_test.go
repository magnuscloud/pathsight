package demo

import (
	"strings"
	"testing"

	"github.com/magnuscloud/pathsight/internal/fwrules"
	"github.com/magnuscloud/pathsight/internal/trace"
)

// The demo firewall rules decide port checks: an opening allows, a port
// nobody opened falls to the implicit drop, and a TLS name outside the
// allow list is dropped by the catch-all.
func TestDemoFirewallRules(t *testing.T) {
	e := Combined()
	for _, c := range []struct {
		from, to, host string
		p              trace.Port
		want, rule     string
	}{
		{AppIP, DBIP, "", trace.Port{Proto: "tcp", Port: 5432}, trace.Reachable, "prod app to prod data"},
		{AppIP, DBIP, "", trace.Port{Proto: "tcp", Port: 22}, trace.NotReachable, "aws:drop_established"},
		{AppIP, "198.51.100.7", "updates.example.org", trace.Port{Proto: "tcp", Port: 443}, trace.Reachable, "package mirrors"},
		{AppIP, "198.51.100.7", "metrics.example.com", trace.Port{Proto: "tcp", Port: 443}, trace.NotReachable, "block other TLS egress"},
		{AzWebIP, "198.51.100.7", "x.example.org", trace.Port{Proto: "tcp", Port: 443}, trace.Reachable, "package-mirrors"},
	} {
		from, err := trace.ParseEndpoint(e, c.from, "", "")
		if err != nil {
			t.Fatal(err)
		}
		to, err := trace.ParseEndpoint(e, c.to, "", "")
		if err != nil {
			t.Fatal(err)
		}
		p := c.p
		p.Host = c.host
		r := trace.TracePort(e, from, to, &p)
		if r.Verdict != c.want || r.Ports == nil || len(r.Ports.Firewalls) == 0 || !strings.Contains(r.Ports.Firewalls[len(r.Ports.Firewalls)-1].Summary, c.rule) {
			t.Errorf("%s -> %s %s %s: %s %+v", c.from, c.to, p.String(), c.host, r.Summary, r.Ports)
		}
	}
	// the shadowed rules are found
	n := 0
	for i := range e.Firewalls {
		n += len(fwrules.Shadowed(e, &e.Firewalls[i]))
	}
	if n < 2 {
		t.Errorf("shadowed rules: %d", n)
	}
}
