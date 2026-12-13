package azure

import (
	"testing"

	"github.com/magnuscloud/pathsight/internal/model"
)

func effEstate() *model.Estate {
	hub := "/subscriptions/s1/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet-hub"
	spoke := "/subscriptions/s2/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet-spoke"
	e := model.NewEstate("eff")
	e.VPCs = []model.VPC{{Ref: model.Ref{ID: hub}, CIDRs: []string{"10.0.0.0/16"}}, {Ref: model.Ref{ID: spoke}, CIDRs: []string{"10.1.0.0/16"}}}
	e.Subnets = []model.Subnet{{Ref: model.Ref{ID: spoke + "/subnets/app"}, VPCID: spoke, CIDR: "10.1.1.0/24"}, {Ref: model.Ref{ID: hub + "/subnets/x"}, VPCID: hub}}
	// Only the hub side of the peering was read (the spoke's side was denied);
	// the spoke still learns the hub's prefix from it. IDs differ in case.
	e.Peerings = []model.Peering{{RequesterVPC: hub, RequesterCIDRs: []string{"10.0.0.0/16"}, AccepterVPC: "/SUBSCRIPTIONS/s2/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/VNET-SPOKE", State: "connected"}}
	e.RouteTables = []model.RouteTable{{Ref: model.Ref{ID: "rt"}, Subnets: []string{spoke + "/subnets/APP"},
		Routes: []model.Route{{Destination: "0.0.0.0/0", TargetKind: "appliance", TargetID: "10.0.1.4", State: "active"}}}}
	return e
}

func TestEffectiveRoutesOfASpokeSubnet(t *testing.T) {
	e := effEstate()
	rs := EffectiveRoutes(e, e.Subnets[0].ID)
	if len(rs) == 0 {
		t.Fatal("no routes")
	}
	cases := map[string]string{
		"10.1.5.5": "local",     // own VNet
		"10.0.1.4": "peering",   // the hub, over the peering
		"8.8.8.8":  "appliance", // the UDR sends the internet to the firewall
		"10.9.9.9": "blackhole", // reserved range not in any VNet
	}
	for ip, want := range cases {
		r, ok := Lookup(rs, ip)
		if !ok || r.TargetKind != want {
			t.Errorf("%s: got %+v, want %s", ip, r, want)
		}
	}
	// the system default route is kept, but marked invalid, as Azure shows it
	var sysDefault *model.Route
	for i, r := range rs {
		if r.Destination == "0.0.0.0/0" && r.Origin == OriginSystem {
			sysDefault = &rs[i]
		}
	}
	if sysDefault == nil || sysDefault.State != "invalid" {
		t.Errorf("system default route: %+v", sysDefault)
	}
}

func TestEffectiveRoutesWithoutUDRGoToInternet(t *testing.T) {
	e := effEstate()
	rs := EffectiveRoutes(e, e.Subnets[1].ID) // a hub subnet with no route table
	if r, ok := Lookup(rs, "8.8.8.8"); !ok || r.TargetKind != "igw" {
		t.Errorf("internet: %+v", r)
	}
	if r, ok := Lookup(rs, "10.1.1.1"); !ok || r.TargetKind != "peering" {
		t.Errorf("spoke from hub: %+v", r)
	}
	// 10.0.0.0/8 contains the VNet but is not inside it, so it is still None
	if r, ok := Lookup(rs, "10.200.0.1"); !ok || r.TargetKind != "blackhole" {
		t.Errorf("reserved: %+v", r)
	}
	if EffectiveRoutes(e, "/nope") != nil {
		t.Error("unknown subnet must give no routes")
	}
}
