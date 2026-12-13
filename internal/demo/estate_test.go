package demo

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/magnuscloud/pathsight/internal/model"
)

func TestDemoRolesAndSkips(t *testing.T) {
	e := Estate()
	roles := map[string]string{}
	for _, a := range e.Accounts {
		roles[a.ID] = a.Role
	}
	want := map[string]string{Hub: model.RoleHub, Prod: model.RoleSpoke, Data: model.RoleSpoke, NonProd: model.RoleSpoke, Sandbox: model.RoleSpoke, Shared: model.RoleSharedServices}
	for id, r := range want {
		if roles[id] != r {
			t.Errorf("account %s: role %q, want %q", id, roles[id], r)
		}
	}
	for _, a := range e.Accounts {
		if a.ID == Audit && a.Scanned {
			t.Error("the audit account has no role and must show as not scanned")
		}
	}
	if len(e.Skipped) == 0 {
		t.Error("the demo must include skipped checks")
	}
}

// Every reference in the demo must point at something that exists, so the
// tracer and the findings can rely on the same demo estate.
func TestDemoReferentialIntegrity(t *testing.T) {
	e := Estate()
	has := map[string]bool{}
	add := func(kind string, ids ...string) {
		for _, id := range ids {
			has[kind+":"+id] = true
		}
	}
	for _, v := range e.VPCs {
		add("vpc", v.ID)
	}
	for _, s := range e.Subnets {
		add("subnet", s.ID)
		if !has["vpc:"+s.VPCID] {
			t.Errorf("subnet %s: unknown VPC %s", s.ID, s.VPCID)
		}
	}
	for _, t := range e.TGWs {
		add("tgw", t.ID)
	}
	for _, rt := range e.TGWRouteTables {
		add("tgwrt", rt.ID)
	}
	for _, a := range e.TGWAttachments {
		add("att", a.ID)
	}
	for _, g := range e.DXGateways {
		add("dxgw", g.ID)
	}
	for _, f := range e.Firewalls {
		for _, ep := range f.Endpoints {
			add("vpce", ep.EndpointID)
		}
	}
	for _, n := range e.NATs {
		add("nat", n.ID)
	}
	for _, g := range e.IGWs {
		add("igw", g.ID)
	}
	for _, r := range e.ResolverEndpoints {
		add("rslvr", r.ID)
	}
	for _, r := range e.ResolverRules {
		add("rule", r.ID)
	}
	need := func(what, kind, id string) {
		if id != "" && !has[kind+":"+id] {
			t.Errorf("%s: unknown %s %q", what, kind, id)
		}
	}
	for _, a := range e.TGWAttachments {
		need("attachment "+a.ID, "tgw", a.TGWID)
		need("attachment "+a.ID+" association", "tgwrt", a.Association)
		for _, p := range a.Propagations {
			need("attachment "+a.ID+" propagation", "tgwrt", p)
		}
		if a.Type == model.AttVPC {
			need("attachment "+a.ID, "vpc", a.ResourceID)
			for _, s := range a.SubnetIDs {
				need("attachment "+a.ID, "subnet", s)
			}
			if len(a.AZs) == 0 {
				t.Errorf("attachment %s has no AZs after Finalize", a.ID)
			}
		}
		if a.Type == model.AttDXGW {
			need("attachment "+a.ID, "dxgw", a.ResourceID)
		}
	}
	for _, rt := range e.TGWRouteTables {
		need("route table "+rt.ID, "tgw", rt.TGWID)
		for _, r := range rt.Routes {
			if r.TargetKind == "attachment" {
				need("route "+r.Destination+" in "+rt.ID, "att", r.TargetID)
			}
		}
	}
	for _, rt := range e.RouteTables {
		need("route table "+rt.ID, "vpc", rt.VPCID)
		for _, s := range rt.Subnets {
			need("route table "+rt.ID, "subnet", s)
		}
		for _, r := range rt.Routes {
			switch r.TargetKind {
			case "tgw":
				need("route table "+rt.ID, "tgw", r.TargetID)
			case "nat":
				need("route table "+rt.ID, "nat", r.TargetID)
			case "igw":
				need("route table "+rt.ID, "igw", r.TargetID)
			case "endpoint":
				need("route table "+rt.ID, "vpce", r.TargetID)
			}
		}
	}
	for _, a := range e.RuleAssocs {
		need("rule association", "rule", a.RuleID)
		need("rule association", "vpc", a.VPCID)
	}
	for _, r := range e.ResolverRules {
		need("rule "+r.ID, "rslvr", r.EndpointID)
	}
	for _, f := range e.Firewalls {
		need("firewall "+f.Name, "vpc", f.VPCID)
	}
}

func TestDemoOnPremDerivedFromBGP(t *testing.T) {
	e := Estate()
	var bgp bool
	for _, s := range e.OnPrem {
		if s.Source == "bgp" && len(s.CIDRs) > 0 {
			bgp = true
		}
	}
	if !bgp {
		t.Error("on-prem prefixes learned over DX and VPN should be derived from TGW routes")
	}
}

func TestDemoRoundTripsThroughJSON(t *testing.T) {
	e := Estate()
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	var back model.Estate
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if len(back.TGWRouteTables) != len(e.TGWRouteTables) || back.Schema != model.SchemaVersion || back.Provider != model.ProviderAWS {
		t.Errorf("round trip lost data: %d route tables, schema %d", len(back.TGWRouteTables), back.Schema)
	}
}

func TestDemoShowsPerAccountScanStatus(t *testing.T) {
	e := Estate()
	got := map[string]string{}
	for _, a := range e.Accounts {
		got[a.ID] = a.Status + "/" + a.Source
	}
	if got[Hub] != "ok/live" || got[Data] != "ok/cache" || got[NonProd] != "partial/live" || got[Audit] != "failed/live" {
		t.Errorf("per-account status: %v", got)
	}
}

func TestAzureEstateIsSaneAndFlawed(t *testing.T) {
	e := AzureEstate()
	if e.Provider != "azure" || len(e.Accounts) != 4 || len(e.Peerings) != 5 || len(e.Firewalls) != 1 {
		t.Fatalf("shape: %s %d %d %d", e.Provider, len(e.Accounts), len(e.Peerings), len(e.Firewalls))
	}
	for _, v := range e.VPCs {
		if v.Provider != "azure" {
			t.Errorf("VNet with provider %q", v.Provider)
		}
	}
	// the dev spoke has no default route; prod has one through the firewall
	def := map[string]bool{}
	for _, rt := range e.RouteTables {
		for _, r := range rt.Routes {
			if r.Destination == "0.0.0.0/0" {
				def[rt.Account] = true
			}
		}
	}
	if !def[AzProd] || def[AzNonProd] {
		t.Errorf("default routes: %v", def)
	}
	for _, a := range e.Accounts {
		if a.ID == AzLocked && (a.Scanned || a.Status != "failed") {
			t.Errorf("locked subscription must show as failed: %+v", a)
		}
	}
}

// The hub subscription owns the VNet both spokes peer with, so the summary
// lists it as the hub and the peered subscriptions as spokes, including the
// one that could not be read (seen only through the hub's peering).
func TestAzureDemoHubAndSpokes(t *testing.T) {
	e := AzureEstate()
	roles := map[string]string{}
	for _, a := range e.Accounts {
		roles[a.ID] = a.Role
	}
	want := map[string]string{AzHub: model.RoleHub, AzProd: model.RoleSpoke, AzNonProd: model.RoleSpoke, AzLocked: model.RoleSpoke}
	for id, r := range want {
		if roles[id] != r {
			t.Errorf("subscription %s: role %q, want %q", id, roles[id], r)
		}
	}
	if s := model.Summarize(e); len(s.Hubs) != 1 || s.Hubs[0] != AzHub {
		t.Errorf("summary hubs %v, want [%s]", s.Hubs, AzHub)
	}
}

func TestSummaryListsAreNeverNull(t *testing.T) {
	b, _ := json.Marshal(model.Summarize(AzureEstate()))
	for _, k := range []string{`"hubs":null`, `"onPrem":null`, `"regions":null`, `"accounts":null`} {
		if strings.Contains(string(b), k) {
			t.Errorf("summary has %s", k)
		}
	}
}
