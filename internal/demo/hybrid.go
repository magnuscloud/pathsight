package demo

import "github.com/magnuscloud/pathsight/internal/model"

func (b *builder) hybrid() {
	e := b.e
	// Two 10G links in one LAG at one location: a single point of failure for
	// the HQ path. A second, single 1G link to the data centre has BGP down.
	e.DXConnections = append(e.DXConnections,
		model.DXConnection{Ref: ref(Hub, Region, "dxcon-a1", "hq-link-1"), Location: "EqDB3", Bandwidth: "10Gbps", State: "available", LagID: "dxlag-hq", OwnerAccount: Hub, Site: "HQ"},
		model.DXConnection{Ref: ref(Hub, Region, "dxcon-a2", "hq-link-2"), Location: "EqDB3", Bandwidth: "10Gbps", State: "available", LagID: "dxlag-hq", OwnerAccount: Hub, Site: "HQ"},
		model.DXConnection{Ref: ref(Hub, Region, "dxcon-b1", "dc-link-1"), Location: "CSDub1", Bandwidth: "1Gbps", State: "available", OwnerAccount: Hub, Site: "Data centre"})
	e.DXLags = append(e.DXLags, model.DXLag{Ref: ref(Hub, Region, "dxlag-hq", "hq-lag"), Location: "EqDB3", Bandwidth: "10Gbps", State: "available",
		MinimumLinks: 1, ConnectionIDs: []string{"dxcon-a1", "dxcon-a2"}, ConnectionsUp: 2})
	e.VIFs = append(e.VIFs,
		model.VIF{Ref: ref(Hub, Region, "dxvif-hq", "hq-transit"), Type: "transit", ConnectionID: "dxlag-hq", VLAN: 101, OwnerAccount: Hub, State: "available",
			DXGatewayID: "dxgw-0001", CustomerASN: 65010,
			Peers: []model.BGPPeer{{ASN: 65010, AddressFamily: "ipv4", AmazonAddress: "169.254.10.1/30", CustomerAddress: "169.254.10.2/30", BGPStatus: "up", State: "available"}}},
		model.VIF{Ref: ref(Hub, Region, "dxvif-dc", "dc-transit"), Type: "transit", ConnectionID: "dxcon-b1", VLAN: 102, OwnerAccount: Hub, State: "available",
			DXGatewayID: "dxgw-0001", CustomerASN: 65011,
			Peers: []model.BGPPeer{{ASN: 65011, AddressFamily: "ipv4", AmazonAddress: "169.254.11.1/30", CustomerAddress: "169.254.11.2/30", BGPStatus: "down", State: "available"}}})
	e.DXGateways = append(e.DXGateways, model.DXGateway{Ref: ref(Hub, Region, "dxgw-0001", "hub-dxgw"), ASN: 64514, Owner: Hub, State: "available"})
	// 10.50.0.0/16 (shared services) is missing from the allowed prefixes, so
	// on-prem never learns the route to the shared-services VPC.
	e.DXAssocs = append(e.DXAssocs,
		model.DXAssociation{Ref: ref(Hub, Region, "dxassoc-hub", ""), DXGatewayID: "dxgw-0001", AssociatedID: tgwHub, AssociatedKind: "tgw", AssociatedOwner: Hub,
			AllowedPrefixes: []string{"10.20.0.0/16", "10.21.0.0/16", "10.30.0.0/16", "10.100.0.0/16"}, State: "associated"},
		model.DXAssociation{Ref: ref(Hub, DRRegion, "dxprop-dr", ""), DXGatewayID: "dxgw-0001", AssociatedID: "tgw-0dr0000000000001", AssociatedKind: "tgw", AssociatedOwner: Hub,
			AllowedPrefixes: []string{"10.60.0.0/16"}, State: "proposed", Pending: true})

	e.CGWs = append(e.CGWs, model.CustomerGateway{Ref: ref(Hub, Region, "cgw-hq", "hq-router"), IP: "203.0.113.10", ASN: 65010})
	e.VPNs = append(e.VPNs, model.VPNConnection{Ref: ref(Hub, Region, "vpn-0001", "hq-vpn-backup"), CustomerGatewayID: "cgw-hq", TGWID: tgwHub, State: "available",
		Tunnels: []model.VPNTunnel{{OutsideIP: "52.0.0.1", Status: "UP", BGPRoutes: 2}, {OutsideIP: "52.0.0.2", Status: "DOWN"}}})

	// On-prem is a boundary: the CIDRs and DNS servers come from the client file.
	e.OnPrem = append(e.OnPrem,
		model.OnPremSite{Name: "HQ", CIDRs: []string{"10.0.0.0/16"}, DNSServers: []string{"10.0.0.53", "10.0.0.54"}, DNSDomains: []string{"corp.example.com"}, Source: "client-file"},
		model.OnPremSite{Name: "Data centre", CIDRs: []string{"10.1.0.0/16"}, DNSServers: []string{"10.1.0.53"}, DNSDomains: []string{"dc.example.com"}, Source: "client-file"})
}
