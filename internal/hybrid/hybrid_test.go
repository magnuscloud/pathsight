package hybrid

import (
	"testing"

	"github.com/magnuscloud/pathsight/internal/demo"
	"github.com/magnuscloud/pathsight/internal/model"
	"github.com/magnuscloud/pathsight/internal/redact"
)

func TestAWSDemo(t *testing.T) {
	v := Build(demo.Estate())
	if len(v.Resilience) != 1 {
		t.Fatalf("resilience: %+v", v.Resilience)
	}
	r := v.Resilience[0]
	// HQ LAG: two links at EqDB3; data centre: one link at CSDub1.
	if r.Tier != TierHigh || r.Links != 3 || len(r.Locations) != 2 || r.Target != "99.9%" || r.Next != "add a second link at CSDub1" {
		t.Errorf("AWS tier: %+v", r)
	}
	bgp := map[string]string{}
	for _, x := range v.VIFs {
		bgp[x.Name] = x.BGP
		if len(x.Prefixes) == 0 {
			t.Errorf("%s: no allowed prefixes", x.Name)
		}
	}
	if bgp["hq-transit"] != "up" || bgp["dc-transit"] != "down" {
		t.Errorf("BGP: %v", bgp)
	}
	if len(v.VPNs) != 1 || v.VPNs[0].Tunnels[1].Status != "DOWN" {
		t.Errorf("VPNs: %+v", v.VPNs)
	}
}

func TestAzureDemo(t *testing.T) {
	v := Build(demo.AzureEstate())
	if len(v.Resilience) != 1 || v.Resilience[0].Tier != TierSingle || v.Resilience[0].Links != 2 || v.Resilience[0].Name != "ergw-hub" {
		t.Fatalf("Azure tier: %+v", v.Resilience)
	}
	if len(v.VIFs) != 1 || v.VIFs[0].BGP != "unknown" || v.VIFs[0].Gateway != "ergw-hub" {
		t.Errorf("circuit peering: %+v", v.VIFs)
	}
	state := map[string]string{}
	for _, x := range v.VPNs {
		state[x.Name] = x.Routing + "/" + x.Tunnels[0].Status + "/" + x.Gateway
	}
	if state["cn-hq"] != "BGP/UP/vpngw-hub" || state["cn-dublin"] != "static/DOWN/vpngw-hub" || state["conn-paris"] != "BGP/UP/vhub-neu" {
		t.Errorf("VPNs: %v", state)
	}
	if len(v.Hubs) != 1 || v.Hubs[0].VNets != 1 || v.Hubs[0].VPNs != 1 || v.Hubs[0].WAN != "vwan-fabrikam" {
		t.Errorf("hubs: %+v", v.Hubs)
	}
	if len(v.Gateways) != 3 {
		t.Errorf("gateways: %+v", v.Gateways)
	}
}

// Built from a redacted estate, the view carries no names or addresses.
func TestRedacted(t *testing.T) {
	v := Build(redact.Estate(demo.AzureEstate()))
	for _, x := range v.VPNs {
		if x.Gateway == "vpngw-hub" || x.PeerIP == "203.0.113.10" {
			t.Errorf("leak: %+v", x)
		}
	}
	if v.Resilience[0].Name == "ergw-hub" || v.Resilience[0].Provider != model.ProviderAzure {
		t.Errorf("leak: %+v", v.Resilience[0])
	}
}
