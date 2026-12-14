package azure_test

import (
	"strings"
	"testing"

	"github.com/magnuscloud/pathsight/internal/azure"
	"github.com/magnuscloud/pathsight/internal/demo"
)

// In the Azure demo the prod spoke sends the internet to the hub firewall's IP,
// and the dev spoke (the deliberate flaw) goes straight out.
func TestDemoEffectiveRoutes(t *testing.T) {
	e := demo.AzureEstate()
	fwIP := e.Firewalls[0].Endpoints[0].IP
	for _, sn := range e.Subnets {
		if !strings.HasSuffix(sn.ID, "/snet-a") {
			continue
		}
		r, ok := azure.Lookup(azure.EffectiveRoutes(e, sn.ID), "8.8.8.8")
		switch {
		case strings.Contains(sn.VPCID, "vnet-prod"):
			if !ok || r.TargetKind != "appliance" || r.TargetID != fwIP {
				t.Errorf("prod internet route: %+v (firewall %s)", r, fwIP)
			}
		case strings.Contains(sn.VPCID, "vnet-dev"):
			if !ok || r.TargetKind != "igw" {
				t.Errorf("dev internet route: %+v", r)
			}
		}
		if r, ok := azure.Lookup(azure.EffectiveRoutes(e, sn.ID), fwIP); strings.Contains(sn.VPCID, "vnet-prod") && (!ok || r.TargetKind != "peering") {
			t.Errorf("hub from spoke: %+v", r)
		}
	}
}

// Finalize stores the calculated effective routes on each Azure subnet, so the
// saved scan and the API carry them, and the hub's reason names Azure Firewall.
func TestDemoStoresEffectiveRoutes(t *testing.T) {
	e := demo.AzureEstate()
	fwIP := e.Firewalls[0].Endpoints[0].IP
	checked := 0
	for _, sn := range e.Subnets {
		if len(sn.EffectiveRoutes) == 0 {
			t.Fatalf("subnet %s has no effective routes", sn.Name)
		}
		if !strings.HasSuffix(sn.ID, "/snet-a") {
			continue
		}
		r, ok := azure.Lookup(sn.EffectiveRoutes, "8.8.8.8")
		if !ok {
			t.Fatalf("%s: no internet route", sn.ID)
		}
		switch {
		case strings.Contains(sn.VPCID, "vnet-prod"):
			if r.TargetID != fwIP || r.Origin != azure.OriginUser {
				t.Errorf("prod: got %+v, want firewall %s from a route table", r, fwIP)
			}
		case strings.Contains(sn.VPCID, "vnet-dev"):
			if r.TargetKind != "igw" || r.Origin != azure.OriginSystem {
				t.Errorf("dev: got %+v, want the internet system route", r)
			}
		}
		checked++
	}
	if checked != 4 {
		t.Fatalf("checked %d snet-a subnets, want 4", checked)
	}
	found := false
	for _, a := range e.Accounts {
		for _, why := range a.Reasons {
			if strings.Contains(why, "Network Firewall") {
				t.Errorf("Azure reason uses the AWS name: %q", why)
			}
			if strings.Contains(why, "owns Azure Firewall") {
				found = true
			}
		}
	}
	if !found {
		t.Error("no account reason names the Azure Firewall")
	}
}

// The demo's gateways show up in the calculated routes: prod uses the hub's
// gateways (HQ over the VPN, the data centre over ExpressRoute, assumed from
// the client file), dev does not use remote gateways, and the Virtual WAN
// VNet reaches the Paris site through its hub.
func TestDemoGatewayRoutes(t *testing.T) {
	e := demo.AzureEstate()
	routes := map[string][]string{}
	for _, sn := range e.Subnets {
		if !strings.HasSuffix(sn.ID, "/snet-a") {
			continue
		}
		for _, r := range sn.EffectiveRoutes {
			if r.State == "active" && (r.TargetKind == "vgw" || r.TargetKind == "tgw") {
				routes[sn.VPCID[strings.LastIndex(sn.VPCID, "/")+1:]] = append(routes[sn.VPCID[strings.LastIndex(sn.VPCID, "/")+1:]], r.Destination+" "+r.TargetKind+" "+r.Origin)
			}
		}
	}
	has := func(vnet, want string) bool {
		for _, r := range routes[vnet] {
			if r == want {
				return true
			}
		}
		return false
	}
	for _, c := range []struct{ vnet, want string }{
		{"vnet-hub", "10.0.0.0/16 vgw gateway"},
		{"vnet-hub", "10.1.0.0/16 vgw assumed"},
		{"vnet-hub", "192.168.50.0/24 vgw gateway"},
		{"vnet-apps-neu", "192.168.60.0/24 tgw hub"},
	} {
		if !has(c.vnet, c.want) {
			t.Errorf("%s: missing %q in %v", c.vnet, c.want, routes[c.vnet])
		}
	}
	if len(routes["vnet-dev"]) != 0 {
		t.Errorf("dev does not use remote gateways but got %v", routes["vnet-dev"])
	}
	// Prod's route table turns gateway propagation off: its traffic goes to the firewall.
	if len(routes["vnet-prod"]) != 0 {
		t.Errorf("prod propagates no gateway routes but got %v", routes["vnet-prod"])
	}
	// The on-prem ranges the VPN connections reach become on-prem sites.
	var sites []string
	for _, s := range e.OnPrem {
		sites = append(sites, s.Name)
	}
	if !strings.Contains(strings.Join(sites, ","), "On-prem via Azure VPN (site-paris)") {
		t.Errorf("on-prem sites: %v", sites)
	}
	for _, v := range e.VIFs {
		if len(v.Gateways) != 1 || !strings.HasSuffix(v.Gateways[0], "/ergw-hub") {
			t.Errorf("circuit peering gateways: %v", v.Gateways)
		}
	}
}
