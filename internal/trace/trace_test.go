package trace

import (
	"strings"
	"testing"

	"github.com/magnuscloud/pathsight/internal/demo"
	"github.com/magnuscloud/pathsight/internal/model"
)

func run(t *testing.T, e *model.Estate, fromIP, fromSite, toIP, toSite string) Result {
	t.Helper()
	from, err := ParseEndpoint(e, fromIP, "", fromSite)
	if err != nil {
		t.Fatalf("from %s: %v", fromIP, err)
	}
	to, err := ParseEndpoint(e, toIP, "", toSite)
	if err != nil {
		t.Fatalf("to %s: %v", toIP, err)
	}
	return Trace(e, from, to)
}

func notes(r Result) string { return strings.Join(r.Notes, " | ") }

func hops(p Path) string {
	var out []string
	for _, h := range p.Hops {
		out = append(out, h.Title+" @ "+h.Where+" ["+h.Status+"]")
	}
	return strings.Join(out, "\n")
}

func TestAWSDemoPaths(t *testing.T) {
	e := demo.Estate()

	// Prod to the data centre: static VPN beats propagated DX on the way out,
	// the DC answers over DX.
	r := run(t, e, "10.20.0.10", "", "10.1.4.20", "Data centre")
	if r.Verdict != Reachable || !r.Asymmetric {
		t.Fatalf("prod → DC: %s asym=%v\n%s", r.Verdict, r.Asymmetric, hops(r.Forward))
	}
	if !has(r.Forward.Firewalls, "inspection-fw") && len(r.Forward.Firewalls) == 0 {
		t.Errorf("prod → DC should go through the inspection firewall:\n%s", hops(r.Forward))
	}
	if same(r.Forward.Links, r.Return.Links) {
		t.Errorf("prod → DC links should differ: %v vs %v", r.Forward.Links, r.Return.Links)
	}
	if r.Flow != "Cloud → on-prem" {
		t.Errorf("flow = %q", r.Flow)
	}

	// Prod to HQ: the sandbox VPC overlaps HQ and wins.
	r = run(t, e, "10.20.0.10", "", "10.0.4.20", "HQ")
	if r.Verdict != NotReachable || !strings.Contains(hops(r.Forward), "sandbox") {
		t.Fatalf("prod → HQ: %s %s\n%s", r.Verdict, r.Summary, hops(r.Forward))
	}

	// Prod to non-prod: TGW blackhole.
	r = run(t, e, "10.20.0.10", "", "10.30.0.10", "")
	if r.Verdict != NotReachable || !strings.Contains(strings.ToLower(r.Forward.Reason), "blackhole") {
		t.Fatalf("prod → nonprod: %s %s", r.Verdict, r.Forward.Reason)
	}

	// Prod to shared: through the firewall both ways.
	r = run(t, e, "10.20.0.10", "", "10.50.0.10", "")
	if r.Verdict != Reachable || r.Bypass != "" || len(r.Forward.Firewalls) == 0 || len(r.Return.Firewalls) == 0 {
		t.Fatalf("prod → shared: %s bypass=%q fw=%v/%v", r.Verdict, r.Bypass, r.Forward.Firewalls, r.Return.Firewalls)
	}
	if r.Flow != "Cross-account" {
		t.Errorf("flow = %q", r.Flow)
	}

	// Prod to the DR region: TGW peering whose far side was not read.
	r = run(t, e, "10.20.0.10", "", "10.60.0.10", "")
	if r.Verdict != Unknown {
		t.Fatalf("prod → DR: %s %s", r.Verdict, r.Summary)
	}

	// Prod to the internet: inspection, NAT, IGW; no return path computed.
	r = run(t, e, "10.20.0.10", "", "8.8.8.8", "")
	if r.Verdict != Reachable || r.Return.Verdict != NotComputed || r.To.Kind != KindInternet {
		t.Fatalf("prod → internet: %s return=%s", r.Verdict, r.Return.Verdict)
	}
	if !strings.Contains(hops(r.Forward), "NAT") {
		t.Errorf("prod → internet should use a NAT gateway:\n%s", hops(r.Forward))
	}
}

func TestAzureDemoPaths(t *testing.T) {
	e := demo.AzureEstate()

	// Prod to HQ: out through the firewall and ExpressRoute, back past it.
	r := run(t, e, "10.201.10.5", "", "10.0.4.20", "HQ")
	if r.Verdict != Reachable || r.Bypass != "azfw-hub" {
		t.Fatalf("prod → HQ: %s bypass=%q\n%s\n--\n%s", r.Verdict, r.Bypass, hops(r.Forward), hops(r.Return))
	}
	var bgp bool
	for _, h := range r.Forward.Hops {
		bgp = bgp || strings.Contains(h.Note, "POST")
	}
	if !bgp {
		t.Errorf("ExpressRoute BGP should be flagged as not read: %s", notes(r))
	}

	// Dev to HQ: 10/8 is a blackhole UDR.
	r = run(t, e, "10.202.10.5", "", "10.0.4.20", "HQ")
	if r.Verdict != NotReachable {
		t.Fatalf("dev → HQ: %s %s", r.Verdict, r.Summary)
	}

	// Hub to the finance VNet: its subscription was not scanned.
	r = run(t, e, "10.200.1.10", "", "10.204.0.10", "")
	if r.Verdict != Unknown || !strings.Contains(r.Summary+notes(r), "finance") {
		t.Fatalf("hub → finance: %s %s %s", r.Verdict, r.Summary, notes(r))
	}

	// North Europe apps to Paris over the virtual hub.
	r = run(t, e, "10.203.10.5", "", "192.168.60.20", "")
	if r.Verdict != Reachable {
		t.Fatalf("apps-neu → Paris: %s %s\n%s", r.Verdict, r.Summary, hops(r.Forward))
	}
}

func TestCombinedDemoPaths(t *testing.T) {
	e := demo.Combined()
	r := run(t, e, "10.201.10.5", "", "10.20.0.10", "")
	if r.Flow != "Cross-cloud (Azure → AWS)" {
		t.Errorf("flow = %q", r.Flow)
	}
	if r.Verdict != Reachable || !r.Asymmetric || r.Bypass != "azfw-hub" {
		t.Fatalf("Azure prod → AWS prod: %s asym=%v bypass=%q\n%s\n--\n%s", r.Verdict, r.Asymmetric, r.Bypass, hops(r.Forward), hops(r.Return))
	}
	providers := map[string]bool{}
	for _, h := range append(r.Forward.Hops, r.Return.Hops...) {
		providers[h.Provider] = true
	}
	if !providers[model.ProviderAWS] || !providers[model.ProviderAzure] {
		t.Errorf("hops should span both clouds: %v", providers)
	}
}

func TestParseEndpoint(t *testing.T) {
	e := demo.Estate()
	for _, c := range []struct{ ip, site, kind string }{
		{"10.20.0.10", "", KindCloud},
		{"10.0.4.20", "HQ", KindOnPrem},
		{"10.0.4.20", "", KindCloud}, // the sandbox VPC wins without a site
		{"8.8.8.8", "", KindInternet},
	} {
		ep, err := ParseEndpoint(e, c.ip, "", c.site)
		if err != nil || ep.Kind != c.kind {
			t.Errorf("%s/%s: %v %v, want %s", c.ip, c.site, ep.Kind, err, c.kind)
		}
	}
	if _, err := ParseEndpoint(e, "not-an-ip", "", ""); err == nil {
		t.Error("bad IP should fail")
	}
}

func TestOptionsPresetsRun(t *testing.T) {
	for name, e := range map[string]*model.Estate{"aws": demo.Estate(), "azure": demo.AzureEstate(), "both": demo.Combined()} {
		c := Options(e)
		if len(c.Clouds) == 0 || len(c.Sites) == 0 || len(c.Presets) < 3 {
			t.Fatalf("%s: %d clouds, %d sites, %d presets", name, len(c.Clouds), len(c.Sites), len(c.Presets))
		}
		cross := false
		for _, p := range c.Presets {
			from, err := ParseEndpoint(e, p.From, p.FromVPC, p.FromSite)
			if err != nil {
				t.Fatalf("%s %q: %v", name, p.Label, err)
			}
			to, err := ParseEndpoint(e, p.To, p.ToVPC, p.ToSite)
			if err != nil {
				t.Fatalf("%s %q: %v", name, p.Label, err)
			}
			r := Trace(e, from, to)
			t.Logf("%s: %-45s %s", name, p.Label, r.Verdict)
			if r.Verdict == "" || len(r.Forward.Hops) == 0 {
				t.Errorf("%s %q: empty result", name, p.Label)
			}
			cross = cross || strings.HasPrefix(r.Flow, "Cross-cloud")
		}
		if name == "both" && !cross {
			t.Errorf("combined demo should offer a cross-cloud preset")
		}
	}
}
