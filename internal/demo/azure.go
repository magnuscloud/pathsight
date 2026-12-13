package demo

import (
	"time"

	"github.com/magnuscloud/pathsight/internal/collect"
	"github.com/magnuscloud/pathsight/internal/model"
)

// Azure demo subscriptions (made-up GUIDs).
const (
	AzRegion  = "westeurope"
	AzHub     = "a1b2c3d4-0000-4000-8000-000000000001"
	AzProd    = "a1b2c3d4-0000-4000-8000-000000000002"
	AzNonProd = "a1b2c3d4-0000-4000-8000-000000000003"
	AzLocked  = "a1b2c3d4-0000-4000-8000-000000000004"
)

func azref(sub, region, id, name string) model.Ref {
	return model.Ref{Provider: model.ProviderAzure, Account: sub, Region: region, ID: id, Name: name}
}

// AzureEstate returns a small Azure hub-and-spoke estate: a hub VNet with an
// Azure Firewall, two spokes peered to it, and a subscription that could not be
// read. One spoke deliberately has no route to the firewall. VNets are stored
// as VPCs on the shared graph, in the shape the Azure collectors produce.
func AzureEstate() *model.Estate {
	e := model.NewEstate("Fabrikam (Azure demo)")
	e.Provider, e.Demo, e.Client = model.ProviderAzure, true, "fabrikam-demo"
	e.ScannedAt = time.Now().UTC()
	e.Regions = []string{AzRegion}
	for _, a := range []struct{ id, name string }{{AzHub, "net-hub-sub"}, {AzProd, "prod-spoke"}, {AzNonProd, "dev-spoke"}} {
		e.Accounts = append(e.Accounts, model.Account{ID: a.id, Name: a.name, Scanned: true, Status: model.StatusOK, Source: model.SourceLive, ScannedAt: e.ScannedAt})
	}
	e.Accounts = append(e.Accounts, model.Account{ID: AzLocked, Name: "finance-sub", Status: model.StatusFailed, Skips: 1, ScannedAt: e.ScannedAt,
		LastError: "AuthorizationFailed: no Reader role on this subscription"})
	e.Skipped = append(e.Skipped, model.Skip{Account: AzLocked, Service: "arm", Call: "list virtual networks",
		Error: "AuthorizationFailed: no Reader role on this subscription", Denied: true})

	vnet := func(sub, name, cidr string, nSub int, firewall bool) {
		id := "/subscriptions/" + sub + "/resourceGroups/rg-net/providers/Microsoft.Network/virtualNetworks/" + name
		e.VPCs = append(e.VPCs, model.VPC{Ref: azref(sub, AzRegion, id, name), CIDRs: []string{cidr}, DNSSupport: true})
		rt := model.RouteTable{Ref: azref(sub, AzRegion, id+"/rt", "rt-"+name), VPCID: id, Main: true,
			Routes: []model.Route{{Destination: cidr, TargetKind: "local", TargetID: "VnetLocal", State: "active", Origin: "create-route-table"}}}
		if firewall {
			rt.Routes = append(rt.Routes, model.Route{Destination: "0.0.0.0/0", TargetKind: "appliance", TargetID: "10.0.1.4", State: "active", Origin: "static"})
		}
		for i := 0; i < nSub; i++ {
			sid := id + "/subnets/snet-" + string(rune('a'+i))
			e.Subnets = append(e.Subnets, model.Subnet{Ref: azref(sub, AzRegion, sid, "snet-"+string(rune('a'+i))), VPCID: id, CIDR: cidr[:len(cidr)-4] + string(rune('0'+i)) + ".0/24"})
			rt.Subnets = append(rt.Subnets, sid)
		}
		e.RouteTables = append(e.RouteTables, rt)
	}
	vnet(AzHub, "vnet-hub", "10.0.0.0/16", 2, false)
	vnet(AzProd, "vnet-prod", "10.1.0.0/16", 2, true)
	vnet(AzNonProd, "vnet-dev", "10.2.0.0/16", 2, false) // flaw: no default route through the firewall

	hubID := "/subscriptions/" + AzHub + "/resourceGroups/rg-net/providers/Microsoft.Network/virtualNetworks/vnet-hub"
	for _, s := range []struct{ sub, name, cidr string }{{AzProd, "vnet-prod", "10.1.0.0/16"}, {AzNonProd, "vnet-dev", "10.2.0.0/16"}} {
		sp := "/subscriptions/" + s.sub + "/resourceGroups/rg-net/providers/Microsoft.Network/virtualNetworks/" + s.name
		e.Peerings = append(e.Peerings, model.Peering{Ref: azref(AzHub, AzRegion, hubID+"/virtualNetworkPeerings/to-"+s.name, "hub-to-"+s.name),
			RequesterVPC: hubID, RequesterAccount: AzHub, RequesterRegion: AzRegion, RequesterCIDRs: []string{"10.0.0.0/16"},
			AccepterVPC: sp, AccepterAccount: s.sub, AccepterRegion: AzRegion, AccepterCIDRs: []string{s.cidr}, State: "connected",
			AllowForwardedTraffic: true, AllowGatewayTransit: true})
	}
	fwID := "/subscriptions/" + AzHub + "/resourceGroups/rg-net/providers/Microsoft.Network/azureFirewalls/azfw-hub"
	fwSubnet := hubID + "/subnets/AzureFirewallSubnet"
	e.Subnets = append(e.Subnets, model.Subnet{Ref: azref(AzHub, AzRegion, fwSubnet, "AzureFirewallSubnet"), VPCID: hubID, CIDR: "10.0.1.0/26"})
	e.Firewalls = append(e.Firewalls, model.Firewall{Ref: azref(AzHub, AzRegion, fwID, "azfw-hub"), VPCID: hubID, Status: "Succeeded", SKU: "Standard",
		Endpoints: []model.FirewallEndpoint{{AZ: "1,2,3", SubnetID: fwSubnet, EndpointID: fwID + "/azureFirewallIpConfigurations/ipconfig", Status: "Succeeded", IP: "10.0.1.4"}},
		Policy:    model.FirewallPolicySummary{Name: "fwpolicy-hub", StatefulRuleGroups: []string{"allow-web", "deny-all"}}})

	collect.Finalize(e, nil)
	return e
}
