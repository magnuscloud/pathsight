package topology

import (
	"fmt"
	"strings"
	"testing"

	"github.com/magnuscloud/pathsight/internal/demo"
	"github.com/magnuscloud/pathsight/internal/model"
	"github.com/magnuscloud/pathsight/internal/trace"
)

func names(g Graph) map[string]string {
	m := map[string]string{}
	for _, n := range g.Nodes {
		m[n.ID] = n.Label
	}
	return m
}

func edge(g Graph, a, b string) *Edge {
	nm := names(g)
	for i, e := range g.Edges {
		if (nm[e.From] == a && nm[e.To] == b) || (nm[e.From] == b && nm[e.To] == a) {
			return &g.Edges[i]
		}
	}
	return nil
}

func nodeNamed(g Graph, label string) *Node {
	for i, n := range g.Nodes {
		if n.Label == label {
			return &g.Nodes[i]
		}
	}
	return nil
}

func TestAWSDemoMap(t *testing.T) {
	g := Build(demo.Estate())
	want := map[string][2]any{
		"prod-app":   {KindNetwork, ColNetworks},
		"hub-tgw":    {KindHub, ColHubs},
		"inspection": {KindFirewall, ColInspection},
		"egress":     {KindEgress, ColInspection},
		"hub-dxgw":   {KindGateway, ColGateways},
		"hq-lag":     {KindLink, ColLinks},
		"HQ":         {KindSite, ColOutside},
		"Internet":   {KindInternet, ColOutside},
		"audit":      {KindUnscanned, ColNetworks},
	}
	for label, w := range want {
		n := nodeNamed(g, label)
		if n == nil {
			t.Fatalf("no node %q", label)
		}
		if n.Kind != w[0] || n.Column != w[1] {
			t.Errorf("%s: kind %s column %d, want %v", label, n.Kind, n.Column, w)
		}
	}
	checks := []struct{ a, b, kind string }{
		{"prod-app", "hub-tgw", EdgeRouted},
		{"inspection", "hub-tgw", EdgeFirewall},
		{"hub-dxgw", "dc-link-1", EdgeDown},
		{"hub-dxgw", "hq-lag", EdgeRouted},
		{"dr-tgw", "hub-dxgw", EdgeDown},
		{"hq-lag", "HQ", EdgeRouted},
		{"hq-vpn-backup", "HQ", EdgeRouted},
		{"egress", "Internet", EdgeRouted},
	}
	for _, c := range checks {
		e := edge(g, c.a, c.b)
		if e == nil {
			t.Errorf("no edge %s — %s", c.a, c.b)
			continue
		}
		if e.Kind != c.kind {
			t.Errorf("%s — %s is %s, want %s", c.a, c.b, e.Kind, c.kind)
		}
	}
	if n := nodeNamed(g, "hq-vpn-backup"); n.Status != StatusWarn {
		t.Errorf("VPN with one tunnel down is %s, want warn", n.Status)
	}
	if n := nodeNamed(g, "dc-link-1"); n.Status != StatusDown {
		t.Errorf("link with BGP down is %s, want down", n.Status)
	}
	if g.Counts.Accounts != 7 || g.Counts.Scanned != 6 {
		t.Errorf("counts %+v", g.Counts)
	}
}

func TestAzureDemoMap(t *testing.T) {
	g := Build(demo.AzureEstate())
	for label, kind := range map[string]string{"vnet-hub": KindHub, "vhub-neu": KindHub, "azfw-hub": KindFirewall, "ergw-hub": KindGateway, "er-fabrikam-ams": KindLink, "vnet-finance": KindUnscanned} {
		if n := nodeNamed(g, label); n == nil || n.Kind != kind {
			t.Errorf("%s: %+v, want kind %s", label, n, kind)
		}
	}
	if e := edge(g, "ergw-hub", "er-fabrikam-ams"); e == nil || e.Kind != EdgeUnknown {
		t.Errorf("ExpressRoute peering with unread BGP should be unknown: %+v", e)
	}
	if e := edge(g, "vnet-hub", "vnet-finance"); e == nil || e.Kind != EdgeUnknown {
		t.Errorf("peering to an unscanned VNet should be unknown: %+v", e)
	}
	if e := edge(g, "cn-dublin", "lng-dublin"); e == nil || e.Kind != EdgeDown {
		t.Errorf("VPN with no tunnel up should be down: %+v", e)
	}
	// Peerings read from both sides are drawn once.
	n := 0
	for _, e := range g.Edges {
		if e.Label == "peering" {
			n++
		}
	}
	if n != 3 {
		t.Errorf("%d peering edges, want 3", n)
	}
	// The local network gateway lng-hq has HQ's range, so its VPN lands at HQ.
	if edge(g, "cn-hq", "HQ") == nil {
		t.Error("cn-hq should land at HQ")
	}
}

func TestEdgesJoinNodes(t *testing.T) {
	for name, e := range map[string]*model.Estate{"aws": demo.Estate(), "azure": demo.AzureEstate(), "both": demo.Combined(), "empty": model.NewEstate("x")} {
		g := Build(e)
		ids := map[string]bool{}
		for _, n := range g.Nodes {
			if ids[n.ID] {
				t.Errorf("%s: duplicate node %s", name, n.ID)
			}
			ids[n.ID] = true
			if n.Column < 0 || n.Column >= len(g.Columns) {
				t.Errorf("%s: %s in column %d", name, n.Label, n.Column)
			}
		}
		for _, ed := range g.Edges {
			if !ids[ed.From] || !ids[ed.To] {
				t.Errorf("%s: edge %+v joins a missing node", name, ed)
			}
		}
	}
}

func place(t *testing.T, e *model.Estate, p trace.Preset) Map {
	t.Helper()
	from, err := trace.ParseEndpoint(e, p.From, p.FromVPC, p.FromSite)
	if err != nil {
		t.Fatal(err)
	}
	to, err := trace.ParseEndpoint(e, p.To, p.ToVPC, p.ToSite)
	if err != nil {
		t.Fatal(err)
	}
	return Place(Build(e), p.Label, trace.Trace(e, from, to))
}

func labels(m Map, ids []string) string {
	nm := names(m.Graph)
	var out []string
	for _, id := range ids {
		out = append(out, nm[id])
	}
	return strings.Join(out, " > ")
}

func TestOverlayCrossCloud(t *testing.T) {
	e := demo.Combined()
	var cross trace.Preset
	for _, p := range trace.Options(e).Presets {
		if strings.Contains(p.Label, "cross-cloud") && strings.HasPrefix(p.Label, "vnet-prod") {
			cross = p
		}
	}
	m := place(t, e, cross)
	fwd := labels(m, m.Overlay.Forward.Nodes)
	for _, want := range []string{"vnet-prod", "azfw-hub", "cn-hq", "HQ", "hub-dxgw", "hub-tgw", "inspection", "prod-app"} {
		if !strings.Contains(fwd, want) {
			t.Errorf("forward %q misses %s", fwd, want)
		}
	}
	ret := labels(m, m.Overlay.Return.Nodes)
	if strings.Contains(ret, "azfw-hub") {
		t.Errorf("return %q should skip the Azure firewall (bypass)", ret)
	}
	if !m.Overlay.Asymmetric || m.Overlay.Bypass == "" {
		t.Errorf("overlay %+v should be asymmetric with a bypass", m.Overlay)
	}
	if len(m.Overlay.Forward.Edges) < len(m.Overlay.Forward.Nodes)-1 {
		t.Errorf("forward edges %v for nodes %s", m.Overlay.Forward.Edges, fwd)
	}
	// The DX leg goes over the link that is up, not the one with BGP down.
	if strings.Contains(ret, "dc-link-1") {
		t.Errorf("return %q uses the link with BGP down", ret)
	}
}

func TestOverlayEveryPreset(t *testing.T) {
	for name, e := range map[string]*model.Estate{"aws": demo.Estate(), "azure": demo.AzureEstate(), "both": demo.Combined()} {
		for _, p := range trace.Options(e).Presets {
			m := place(t, e, p)
			if len(m.Overlay.Forward.Nodes) == 0 {
				t.Errorf("%s %s: nothing placed", name, p.Label)
			}
			ids := map[string]bool{}
			for _, ed := range m.Edges {
				ids[ed.ID] = true
			}
			for _, id := range append(m.Overlay.Forward.Edges, m.Overlay.Return.Edges...) {
				if !ids[id] {
					t.Errorf("%s %s: unknown edge %q", name, p.Label, id)
				}
			}
			if testing.Verbose() {
				fmt.Printf("%s | %s\n  fwd %s\n  ret %s\n", name, p.Label, labels(m, m.Overlay.Forward.Nodes), labels(m, m.Overlay.Return.Nodes))
			}
		}
	}
}

func TestFilteredNetworksAreNotUnscanned(t *testing.T) {
	e := demo.AzureEstate()
	// Drop vnet-dev from the view, as the stage filter does; its account
	// was scanned, so the peering to it is not unknown.
	var keep []model.VPC
	for _, v := range e.VPCs {
		if v.Name != "vnet-dev" {
			keep = append(keep, v)
		}
	}
	e.VPCs = keep
	g := Build(e)
	n := nodeNamed(g, "vnet-dev")
	if n == nil || n.Kind != KindHidden || n.Status != StatusOK {
		t.Fatalf("vnet-dev: %+v", n)
	}
	if ed := edge(g, "vnet-hub", "vnet-dev"); ed == nil || ed.Kind != EdgeRouted {
		t.Errorf("peering to a filtered VNet: %+v", ed)
	}
}
