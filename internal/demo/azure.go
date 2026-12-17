package demo

import (
	"fmt"
	"time"

	"github.com/magnuscloud/pathsight/internal/collect"
	"github.com/magnuscloud/pathsight/internal/model"
)

// Azure demo subscriptions (made-up GUIDs).
const (
	AzRegion  = "westeurope"
	AzRegion2 = "northeurope"
	AzHub     = "a1b2c3d4-0000-4000-8000-000000000001"
	AzProd    = "a1b2c3d4-0000-4000-8000-000000000002"
	AzNonProd = "a1b2c3d4-0000-4000-8000-000000000003"
	AzLocked  = "a1b2c3d4-0000-4000-8000-000000000004"
)

// AzFirewallIP is the private address of the demo hub's Azure Firewall.
const AzFirewallIP = "10.200.1.4"

func azref(sub, region, id, name string) model.Ref {
	return model.Ref{Provider: model.ProviderAzure, Account: sub, Region: region, ID: id, Name: name}
}

func azID(sub, typ, name string) string {
	return "/subscriptions/" + sub + "/resourceGroups/rg-net/providers/Microsoft.Network/" + typ + "/" + name
}

// AzureEstate returns a small Azure estate in the shape the Azure collectors
// produce (VNets as VPCs, gateways as VGWs, circuits as DX connections, the
// Virtual WAN hub as a transit gateway):
//   - a hub VNet with an Azure Firewall, a VPN gateway to HQ and the Dublin
//     branch, and an ExpressRoute gateway on one circuit in Amsterdam;
//   - two spokes peered to it, and a subscription that could not be read;
//   - a Virtual WAN hub in North Europe with one VNet and a VPN site in Paris.
//
// Deliberate flaws: the dev spoke has no route to the firewall and does not
// use the hub's gateways, the Dublin VPN is down, the only circuit is in one
// peering location, and traffic from on-prem into prod comes back through
// the gateway subnet straight to prod, skipping the firewall that prod's own
// route table sends its traffic through.
func AzureEstate() *model.Estate { return azureEstate(nil) }

// azureEstate builds the Azure demo estate; extra, when set, changes it
// before Finalize.
func azureEstate(extra func(*model.Estate)) *model.Estate {
	e := model.NewEstate("Fabrikam (Azure demo)")
	e.Provider, e.Demo, e.Client = model.ProviderAzure, true, "fabrikam-demo"
	e.ScannedAt = time.Now().UTC()
	e.Regions = []string{AzRegion, AzRegion2}
	for _, a := range []struct{ id, name string }{{AzHub, "net-hub-sub"}, {AzProd, "prod-spoke"}, {AzNonProd, "dev-spoke"}} {
		e.Accounts = append(e.Accounts, model.Account{ID: a.id, Name: a.name, Scanned: true, Status: model.StatusOK, Source: model.SourceLive, ScannedAt: e.ScannedAt})
	}
	e.Accounts = append(e.Accounts, model.Account{ID: AzLocked, Name: "finance-sub", Status: model.StatusFailed, Skips: 1, ScannedAt: e.ScannedAt,
		LastError: "AuthorizationFailed: no Reader role on this subscription"})
	e.Skipped = append(e.Skipped, model.Skip{Account: AzLocked, Service: "arm", Call: "list virtual networks",
		Error: "AuthorizationFailed: no Reader role on this subscription", Denied: true})

	// VNets: two workload subnets each, sharing one route table.
	vnet := func(sub, region, name string, second int, routes ...model.Route) string {
		id := azID(sub, "virtualNetworks", name)
		cidr := fmt.Sprintf("10.%d.0.0/16", second)
		e.VPCs = append(e.VPCs, model.VPC{Ref: azref(sub, region, id, name), CIDRs: []string{cidr}, DNSSupport: true})
		rt := model.RouteTable{Ref: azref(sub, region, azID(sub, "routeTables", "rt-"+name), "rt-"+name), VPCID: id, Main: true,
			Routes: append([]model.Route{{Destination: cidr, TargetKind: "local", TargetID: "VnetLocal", State: "active", Origin: "create-route-table"}}, routes...)}
		for i := 0; i < 2; i++ {
			n := "snet-" + string(rune('a'+i))
			sid := id + "/subnets/" + n
			e.Subnets = append(e.Subnets, model.Subnet{Ref: azref(sub, region, sid, n), VPCID: id, CIDR: fmt.Sprintf("10.%d.%d.0/24", second, 10+i)})
			rt.Subnets = append(rt.Subnets, sid)
		}
		e.RouteTables = append(e.RouteTables, rt)
		return id
	}
	toFirewall := model.Route{Destination: "0.0.0.0/0", TargetKind: "appliance", TargetID: AzFirewallIP, State: "active", Origin: "static"}
	hubID := vnet(AzHub, AzRegion, "vnet-hub", 200)
	// Prod sends private and internet traffic to the firewall and turns off
	// gateway route propagation, the usual way to force inspection.
	privToFirewall := toFirewall
	privToFirewall.Destination = "10.0.0.0/8"
	prodID := vnet(AzProd, AzRegion, "vnet-prod", 201, toFirewall, privToFirewall)
	e.RouteTables[len(e.RouteTables)-1].NoGatewayRoutes = true
	devID := vnet(AzNonProd, AzRegion, "vnet-dev", 202) // flaw: no default route through the firewall
	appsID := vnet(AzProd, AzRegion2, "vnet-apps-neu", 203)

	// Peerings, one per side as Azure has them. The hub offers its gateways;
	// prod uses them, dev does not (flaw: dev gets no on-prem routes).
	for _, s := range []struct {
		sub, id, name, cidr string
		useGW               bool
	}{{AzProd, prodID, "vnet-prod", "10.201.0.0/16", true}, {AzNonProd, devID, "vnet-dev", "10.202.0.0/16", false}} {
		e.Peerings = append(e.Peerings,
			model.Peering{Ref: azref(AzHub, AzRegion, hubID+"/virtualNetworkPeerings/to-"+s.name, "hub-to-"+s.name),
				RequesterVPC: hubID, RequesterAccount: AzHub, RequesterRegion: AzRegion, RequesterCIDRs: []string{"10.200.0.0/16"},
				AccepterVPC: s.id, AccepterAccount: s.sub, AccepterRegion: AzRegion, AccepterCIDRs: []string{s.cidr}, State: "connected",
				AllowForwardedTraffic: true, AllowGatewayTransit: true},
			model.Peering{Ref: azref(s.sub, AzRegion, s.id+"/virtualNetworkPeerings/to-hub", s.name+"-to-hub"),
				RequesterVPC: s.id, RequesterAccount: s.sub, RequesterRegion: AzRegion, RequesterCIDRs: []string{s.cidr},
				AccepterVPC: hubID, AccepterAccount: AzHub, AccepterRegion: AzRegion, AccepterCIDRs: []string{"10.200.0.0/16"}, State: "connected",
				AllowForwardedTraffic: true, UseRemoteGateways: s.useGW})
	}

	// The hub is also peered with a VNet in the subscription PathSight cannot
	// read: the peering is visible from the hub side only.
	e.Peerings = append(e.Peerings, model.Peering{Ref: azref(AzHub, AzRegion, hubID+"/virtualNetworkPeerings/to-vnet-finance", "hub-to-vnet-finance"),
		RequesterVPC: hubID, RequesterAccount: AzHub, RequesterRegion: AzRegion, RequesterCIDRs: []string{"10.200.0.0/16"},
		AccepterVPC: azID(AzLocked, "virtualNetworks", "vnet-finance"), AccepterAccount: AzLocked, AccepterRegion: AzRegion,
		AccepterCIDRs: []string{"10.204.0.0/16"}, State: "connected", AllowForwardedTraffic: true, AllowGatewayTransit: true})

	fwID := azID(AzHub, "azureFirewalls", "azfw-hub")
	fwSubnet := hubID + "/subnets/AzureFirewallSubnet"
	gwSubnet := hubID + "/subnets/GatewaySubnet"
	e.Subnets = append(e.Subnets,
		model.Subnet{Ref: azref(AzHub, AzRegion, fwSubnet, "AzureFirewallSubnet"), VPCID: hubID, CIDR: "10.200.1.0/26"},
		model.Subnet{Ref: azref(AzHub, AzRegion, gwSubnet, "GatewaySubnet"), VPCID: hubID, CIDR: "10.200.2.0/27"})
	e.Firewalls = append(e.Firewalls, model.Firewall{Ref: azref(AzHub, AzRegion, fwID, "azfw-hub"), VPCID: hubID, Status: "Succeeded", SKU: "Standard",
		Endpoints: []model.FirewallEndpoint{{AZ: "1,2,3", SubnetID: fwSubnet, EndpointID: fwID + "/azureFirewallIpConfigurations/ipconfig", Status: "Succeeded", IP: AzFirewallIP}},
		Policy:    model.FirewallPolicySummary{Name: "fwpolicy-hub", StatefulRuleGroups: []string{"deny-admin", "allow-web"}}})

	// On-prem, from the client file: the same HQ and data centre as the AWS demo.
	e.OnPrem = append(e.OnPrem,
		model.OnPremSite{Name: "HQ", CIDRs: []string{"10.0.0.0/16"}, DNSServers: []string{"10.0.0.53", "10.0.0.54"}, DNSDomains: []string{"corp.example.com"}, Source: "client-file"},
		model.OnPremSite{Name: "Data centre", CIDRs: []string{"10.1.0.0/16"}, DNSServers: []string{"10.1.0.53"}, DNSDomains: []string{"dc.example.com"}, Source: "client-file"})

	// Hub VNet gateways: VPN to HQ (BGP) and Dublin (static, down), and
	// ExpressRoute on one circuit.
	vpnGW := azID(AzHub, "virtualNetworkGateways", "vpngw-hub")
	erGW := azID(AzHub, "virtualNetworkGateways", "ergw-hub")
	circuit := azID(AzHub, "expressRouteCircuits", "er-fabrikam-ams")
	e.VGWs = append(e.VGWs,
		model.VGW{Ref: azref(AzHub, AzRegion, vpnGW, "vpngw-hub"), VPCID: hubID, ASN: 65515, State: "succeeded", Kind: model.GatewayVPN,
			SKU: "VpnGw1AZ", BGP: true, SubnetID: gwSubnet, PublicIPs: []string{"20.50.10.1"}},
		model.VGW{Ref: azref(AzHub, AzRegion, erGW, "ergw-hub"), VPCID: hubID, ASN: 65515, State: "succeeded", Kind: model.GatewayExpressRoute,
			SKU: "ErGw1AZ", SubnetID: gwSubnet, Circuits: []string{circuit}})
	lngHQ := azID(AzHub, "localNetworkGateways", "lng-hq")
	lngDub := azID(AzHub, "localNetworkGateways", "lng-dublin")
	e.CGWs = append(e.CGWs,
		model.CustomerGateway{Ref: azref(AzHub, AzRegion, lngHQ, "lng-hq"), IP: "203.0.113.10", ASN: 65010, CIDRs: []string{"10.0.0.0/16"}, Site: "lng-hq"},
		model.CustomerGateway{Ref: azref(AzHub, AzRegion, lngDub, "lng-dublin"), IP: "198.51.100.20", CIDRs: []string{"192.168.50.0/24"}, Site: "lng-dublin"})
	e.VPNs = append(e.VPNs,
		model.VPNConnection{Ref: azref(AzHub, AzRegion, azID(AzHub, "connections", "cn-hq"), "cn-hq"), VGWID: vpnGW, CustomerGatewayID: lngHQ,
			State: "connected", Tunnels: []model.VPNTunnel{{OutsideIP: "203.0.113.10", Status: "UP"}}},
		model.VPNConnection{Ref: azref(AzHub, AzRegion, azID(AzHub, "connections", "cn-dublin"), "cn-dublin"), VGWID: vpnGW, CustomerGatewayID: lngDub,
			StaticRoutesOnly: true, State: "notconnected", Tunnels: []model.VPNTunnel{{OutsideIP: "198.51.100.20", Status: "DOWN"}}})
	e.DXConnections = append(e.DXConnections, model.DXConnection{Ref: azref(AzHub, AzRegion, circuit, "er-fabrikam-ams"),
		ServiceProvider: "Equinix", SKU: "Standard_MeteredData", Location: "Amsterdam", Bandwidth: "1000Mbps", State: "provisioned",
		OwnerAccount: AzHub, Site: "Data centre"})
	e.VIFs = append(e.VIFs, model.VIF{Ref: azref(AzHub, AzRegion, circuit+"/peerings/AzurePrivatePeering", "AzurePrivatePeering"),
		Type: "private", ConnectionID: circuit, VLAN: 200, OwnerAccount: AzHub, State: "enabled", CustomerASN: 65010,
		Peers: []model.BGPPeer{
			{ASN: 65010, AddressFamily: "ipv4", AmazonAddress: "172.16.0.2/30", CustomerAddress: "172.16.0.1/30", BGPStatus: "unknown", State: "primary"},
			{ASN: 65010, AddressFamily: "ipv4", AmazonAddress: "172.16.0.6/30", CustomerAddress: "172.16.0.5/30", BGPStatus: "unknown", State: "secondary"}}})

	// Virtual WAN hub in North Europe with one VNet and a VPN site in Paris.
	vhub := azID(AzHub, "virtualHubs", "vhub-neu")
	defRT := vhub + "/hubRouteTables/defaultRouteTable"
	e.TGWs = append(e.TGWs, model.TransitGateway{Ref: azref(AzHub, AzRegion2, vhub, "vhub-neu"), Owner: AzHub, ASN: 65515,
		DefaultAssociationTable: defRT, DefaultPropagationTable: defRT, CIDRBlocks: []string{"10.210.0.0/23"}, State: "succeeded",
		Kind: model.TGWKindVirtualHub, WAN: azID(AzHub, "virtualWans", "vwan-fabrikam")})
	e.TGWRouteTables = append(e.TGWRouteTables, model.TGWRouteTable{Ref: azref(AzHub, AzRegion2, defRT, "defaultRouteTable"), TGWID: vhub, IsDefaultAssoc: true, IsDefaultProp: true})
	appsConn := vhub + "/hubVirtualNetworkConnections/conn-apps-neu"
	vhubVPN := azID(AzHub, "vpnGateways", "vpngw-vhub-neu")
	site := azID(AzHub, "vpnSites", "site-paris")
	parisConn := vhubVPN + "/vpnConnections/conn-paris"
	e.TGWAttachments = append(e.TGWAttachments,
		model.TGWAttachment{Ref: azref(AzProd, AzRegion2, appsConn, "conn-apps-neu"), TGWID: vhub, Type: model.AttVPC, ResourceID: appsID,
			ResourceOwner: AzProd, State: "succeeded", Association: defRT, Propagations: []string{defRT}},
		model.TGWAttachment{Ref: azref(AzHub, AzRegion2, parisConn, "conn-paris"), TGWID: vhub, Type: model.AttVPN, ResourceID: parisConn,
			ResourceOwner: AzHub, State: "succeeded", Association: defRT, Propagations: []string{defRT}})
	e.VGWs = append(e.VGWs, model.VGW{Ref: azref(AzHub, AzRegion2, vhubVPN, "vpngw-vhub-neu"), VPCID: vhub, ASN: 65515, State: "succeeded",
		Kind: model.GatewayVPN, BGP: true, PublicIPs: []string{"20.60.10.1", "20.60.10.2"}, ActiveActive: true})
	e.CGWs = append(e.CGWs, model.CustomerGateway{Ref: azref(AzHub, AzRegion2, site, "site-paris"), IP: "192.0.2.30", ASN: 65030,
		CIDRs: []string{"192.168.60.0/24"}, Site: "site-paris"})
	e.VPNs = append(e.VPNs, model.VPNConnection{Ref: azref(AzHub, AzRegion2, parisConn, "conn-paris"), TGWID: vhub, VGWID: vhubVPN,
		CustomerGatewayID: site, State: "connected",
		Tunnels: []model.VPNTunnel{{OutsideIP: "20.60.10.1", Status: "UP"}, {OutsideIP: "20.60.10.2", Status: "UP"}}})

	azureDNS(e, hubID, prodID, devID, appsID)
	azureWorkloads(e)
	azureFirewallRules(e)
	if extra != nil {
		extra(e)
	}
	collect.Finalize(e, nil)
	return e
}

// azureDNS adds a Private DNS zone and a DNS Private Resolver in the hub with
// a forwarding ruleset for the on-prem domains. Deliberate gaps: the dev spoke
// is not linked to the ruleset, and the Virtual WAN VNet sends DNS to the
// inbound endpoint, which it has no route to.
func azureDNS(e *model.Estate, hubID, prodID, devID, appsID string) {
	inSubnet, outSubnet := hubID+"/subnets/snet-dns-in", hubID+"/subnets/snet-dns-out"
	e.Subnets = append(e.Subnets,
		model.Subnet{Ref: azref(AzHub, AzRegion, inSubnet, "snet-dns-in"), VPCID: hubID, CIDR: "10.200.3.0/28"},
		model.Subnet{Ref: azref(AzHub, AzRegion, outSubnet, "snet-dns-out"), VPCID: hubID, CIDR: "10.200.4.0/28"})
	resolver := azID(AzHub, "dnsResolvers", "dnsr-hub")
	outEP := resolver + "/outboundEndpoints/out-hub"
	e.ResolverEndpoints = append(e.ResolverEndpoints,
		model.ResolverEndpoint{Ref: azref(AzHub, AzRegion, resolver+"/inboundEndpoints/in-hub", "in-hub"), Direction: "inbound", VPCID: hubID,
			IPs: []string{"10.200.3.4"}, SubnetIDs: []string{inSubnet}, Status: "Succeeded"},
		model.ResolverEndpoint{Ref: azref(AzHub, AzRegion, outEP, "out-hub"), Direction: "outbound", VPCID: hubID,
			SubnetIDs: []string{outSubnet}, Status: "Succeeded"})
	ruleset := azID(AzHub, "dnsForwardingRulesets", "rs-onprem")
	for _, r := range []struct {
		name, domain string
		targets      []string
	}{{"corp", "corp.example.com", []string{"10.0.0.53", "10.0.0.54"}}, {"dc", "dc.example.com", []string{"10.1.0.53"}}} {
		id := ruleset + "/forwardingRules/" + r.name
		e.ResolverRules = append(e.ResolverRules, model.ResolverRule{Ref: azref(AzHub, AzRegion, id, r.name), Domain: r.domain, Type: "forward",
			Targets: r.targets, EndpointID: outEP, Owner: AzHub})
		for _, v := range []struct{ sub, id string }{{AzHub, hubID}, {AzProd, prodID}} { // not dev
			e.RuleAssocs = append(e.RuleAssocs, model.ResolverRuleAssociation{Ref: azref(AzHub, AzRegion, ruleset+"/virtualNetworkLinks/"+lastPart(v.id)+"|"+r.name, ""),
				RuleID: id, VPCID: v.id, Status: "COMPLETE"})
		}
	}
	zone := azID(AzHub, "privateDnsZones", "fabrikam.internal")
	e.HostedZones = append(e.HostedZones, model.HostedZone{Ref: azref(AzHub, "global", zone, "fabrikam.internal"), Domain: "fabrikam.internal", Private: true, Records: 4,
		VPCs:             []model.ZoneVPC{{VPCID: hubID, Account: AzHub}, {VPCID: prodID, Account: AzProd}, {VPCID: devID, Account: AzNonProd}},
		AutoRegistration: []string{prodID},
		Names:            []string{"app.fabrikam.internal", "db.fabrikam.internal", "www.fabrikam.internal"},
		RecordSets: []model.DNSRecord{
			{Name: "app.fabrikam.internal", Type: "A", Values: []string{"10.201.10.5"}},
			{Name: "db.fabrikam.internal", Type: "A", Values: []string{"10.201.11.7"}},
			{Name: "www.fabrikam.internal", Type: "CNAME", Values: []string{"app.fabrikam.internal"}}}})
	// The Virtual WAN VNet uses the hub's inbound endpoint as its DNS server.
	for i := range e.VPCs {
		if e.VPCs[i].ID == appsID {
			e.VPCs[i].DHCPOptionsID = appsID + "/dhcpOptions"
		}
	}
	e.DHCP = append(e.DHCP, model.DHCPOptions{Ref: azref(AzProd, AzRegion2, appsID+"/dhcpOptions", ""), DNSServers: []string{"10.200.3.4"}, CustomDNS: true})
}

func lastPart(id string) string {
	for i := len(id) - 1; i >= 0; i-- {
		if id[i] == '/' {
			return id[i+1:]
		}
	}
	return id
}
