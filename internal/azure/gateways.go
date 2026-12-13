package azure

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/magnuscloud/pathsight/internal/model"
)

// Milestone 3: Virtual WAN hubs and their connections and route tables, VPN
// and ExpressRoute gateways (in a hub VNet or in a Virtual WAN hub), local
// network gateways, VPN sites and ExpressRoute circuits. Everything is read
// with GET. What Azure only returns through a POST action is not read:
//
//   - routes a gateway or a hub learnt over BGP (getLearnedRoutes,
//     getBgpPeerStatus, virtualHubs/effectiveRoutes,
//     expressRouteCircuits/peerings/routeTables) and the BGP session state.
//
// So a BGP session's state is "unknown", and the on-prem ranges behind a
// gateway are the ones configured on local network gateways and VPN sites,
// plus the sites in the client file for ExpressRoute.

const apiResources = "2021-04-01"

// resourcesOfType lists the IDs of every resource of one type in the
// subscription. Virtual network gateways, connections and local network
// gateways can only be listed per resource group; the generic resource list
// (Microsoft.Resources/subscriptions/resources/read, part of Reader) finds
// them in one GET.
func (k *Collector) resourcesOfType(ctx context.Context, typ string) ([]string, error) {
	filter := strings.ReplaceAll(url.QueryEscape("resourceType eq '"+typ+"'"), "+", "%20")
	var ids []string
	err := k.list(ctx, "/subscriptions/"+k.Subscription+"/resources?$filter="+filter+"&api-version="+apiResources, func(v map[string]any) error {
		if id, _ := v["id"].(string); strings.HasPrefix(strings.ToLower(id), "/subscriptions/") {
			ids = append(ids, id)
		}
		return nil
	})
	return ids, err
}

// getByID reads one resource by its ARM ID.
func (k *Collector) getByID(ctx context.Context, id string) (map[string]any, error) {
	var v map[string]any
	if !strings.HasPrefix(strings.ToLower(id), "/subscriptions/") || strings.ContainsAny(id, "?#") {
		return nil, fmt.Errorf("not an Azure resource ID: %q", id)
	}
	err := k.C.Get(ctx, k.Tenant, id+"?api-version="+apiNet, &v)
	return v, err
}

func idOf(m map[string]any, keys ...string) string {
	return str(m, append(keys, "id")...)
}

func boolOf(m map[string]any, key string) bool { b, _ := m[key].(bool); return b }

func int64Of(m map[string]any, keys ...string) int64 {
	cur := m
	for i, k := range keys {
		if i == len(keys)-1 {
			f, _ := cur[k].(float64)
			return int64(f)
		}
		next, ok := cur[k].(map[string]any)
		if !ok {
			return 0
		}
		cur = next
	}
	return 0
}

func maps(v any) []map[string]any {
	var out []map[string]any
	if l, ok := v.([]any); ok {
		for _, x := range l {
			if m, ok := x.(map[string]any); ok {
				out = append(out, m)
			}
		}
	}
	return out
}

// tunnelStatus maps Azure's connection status onto the UP / DOWN of the shared graph.
func tunnelStatus(s string) string {
	switch strings.ToLower(s) {
	case "connected":
		return "UP"
	case "notconnected", "connecting":
		return "DOWN"
	}
	return "UNKNOWN"
}

// routing reads a connection's routing configuration: the hub route table it
// is associated with and the tables it propagates into.
func routing(p map[string]any) (assoc string, props []string) {
	rc, _ := p["routingConfiguration"].(map[string]any)
	if rc == nil {
		return "", nil
	}
	assoc = idOf(rc, "associatedRouteTable")
	if pr, ok := rc["propagatedRouteTables"].(map[string]any); ok {
		for _, m := range maps(pr["ids"]) {
			if id, _ := m["id"].(string); id != "" {
				props = append(props, id)
			}
		}
	}
	return assoc, props
}

// gateways reads milestone 3's resources into e.
func (k *Collector) gateways(ctx context.Context, e *model.Estate, skip func(string, error)) {
	sub := "/subscriptions/" + k.Subscription + "/providers/Microsoft.Network/"
	lower := strings.ToLower

	publicIP := map[string]string{}
	if err := k.list(ctx, sub+"publicIPAddresses?api-version="+apiNet, func(v map[string]any) error {
		id, _ := v["id"].(string)
		if ip := str(props(v), "ipAddress"); ip != "" {
			publicIP[lower(id)] = ip
		}
		return nil
	}); err != nil {
		skip("list public IP addresses", err)
	}

	// Virtual WAN hubs, with their VNet connections, route tables and routing intent.
	if err := k.list(ctx, sub+"virtualHubs?api-version="+apiNet, func(v map[string]any) error {
		id, _ := v["id"].(string)
		loc, _ := v["location"].(string)
		name, _ := v["name"].(string)
		p := props(v)
		hub := model.TransitGateway{Ref: k.ref(id, name, loc), Kind: model.TGWKindVirtualHub, Owner: k.Subscription,
			WAN: idOf(p, "virtualWan"), ASN: int64Of(p, "virtualRouterAsn"), State: lower(str(p, "provisioningState")),
			Firewall: idOf(p, "azureFirewall"), DefaultAssociationTable: id + "/hubRouteTables/defaultRouteTable",
			DefaultPropagationTable: id + "/hubRouteTables/defaultRouteTable"}
		if pre := str(p, "addressPrefix"); pre != "" {
			hub.CIDRBlocks = []string{pre}
		}
		if err := k.list(ctx, id+"/routingIntent?api-version="+apiNet, func(ri map[string]any) error {
			for _, pol := range maps(props(ri)["routingPolicies"]) {
				for _, d := range strs(pol["destinations"]) {
					t := lower(d)
					if t == "privatetraffic" {
						t = "private"
					}
					hub.RoutingIntent = append(hub.RoutingIntent, model.RoutingPolicy{Traffic: t, NextHop: str(pol, "nextHop")})
				}
			}
			return nil
		}); err != nil {
			skip("read routing intent of "+name, err)
		}
		e.TGWs = append(e.TGWs, hub)

		if err := k.list(ctx, id+"/hubVirtualNetworkConnections?api-version="+apiNet, func(c map[string]any) error {
			cid, _ := c["id"].(string)
			cp := props(c)
			remote := idOf(cp, "remoteVirtualNetwork")
			assoc, pr := routing(cp)
			e.TGWAttachments = append(e.TGWAttachments, model.TGWAttachment{Ref: k.ref(cid, str(c, "name"), loc), TGWID: id, Type: model.AttVPC,
				ResourceID: remote, ResourceOwner: subscriptionOf(remote), State: lower(str(cp, "provisioningState")), Association: assoc, Propagations: pr})
			return nil
		}); err != nil {
			skip("list VNet connections of hub "+name, err)
		}

		if err := k.list(ctx, id+"/hubRouteTables?api-version="+apiNet, func(t map[string]any) error {
			tid, _ := t["id"].(string)
			tname, _ := t["name"].(string)
			rt := model.TGWRouteTable{Ref: k.ref(tid, tname, loc), TGWID: id, Segment: tname,
				IsDefaultAssoc: strings.EqualFold(tname, "defaultRouteTable"), IsDefaultProp: strings.EqualFold(tname, "defaultRouteTable")}
			for _, r := range maps(props(t)["routes"]) {
				next := str(r, "nextHop")
				kind, att := "attachment", model.AttVPC
				if strings.Contains(lower(next), "/azurefirewalls/") {
					kind, att = "appliance", ""
				}
				for _, d := range strs(r["destinations"]) {
					rt.Routes = append(rt.Routes, model.Route{Destination: d, TargetKind: kind, TargetID: next, AttachmentType: att, State: "active", Origin: "static"})
				}
			}
			e.TGWRouteTables = append(e.TGWRouteTables, rt)
			return nil
		}); err != nil {
			skip("list route tables of hub "+name, err)
		}
		return nil
	}); err != nil {
		skip("list Virtual WAN hubs", err)
	}

	// VPN sites are the on-prem ends of Virtual WAN VPNs.
	if err := k.list(ctx, sub+"vpnSites?api-version="+apiNet, func(v map[string]any) error {
		id, _ := v["id"].(string)
		loc, _ := v["location"].(string)
		name, _ := v["name"].(string)
		p := props(v)
		cg := model.CustomerGateway{Ref: k.ref(id, name, loc), IP: str(p, "ipAddress"), ASN: int64Of(p, "bgpProperties", "asn"), Site: name}
		if as, ok := p["addressSpace"].(map[string]any); ok {
			cg.CIDRs = strs(as["addressPrefixes"])
		}
		for _, l := range maps(p["vpnSiteLinks"]) {
			lp := props(l)
			if cg.IP == "" {
				cg.IP = str(lp, "ipAddress")
			}
			if cg.ASN == 0 {
				cg.ASN = int64Of(lp, "bgpProperties", "asn")
			}
		}
		e.CGWs = append(e.CGWs, cg)
		return nil
	}); err != nil {
		skip("list VPN sites", err)
	}

	// Virtual WAN VPN gateways and their site connections.
	if err := k.list(ctx, sub+"vpnGateways?api-version="+apiNet, func(v map[string]any) error {
		id, _ := v["id"].(string)
		loc, _ := v["location"].(string)
		name, _ := v["name"].(string)
		p := props(v)
		hub := idOf(p, "virtualHub")
		gw := model.VGW{Ref: k.ref(id, name, loc), VPCID: hub, ASN: int64Of(p, "bgpSettings", "asn"), State: lower(str(p, "provisioningState")),
			Kind: model.GatewayVPN, BGP: true, ActiveActive: true}
		for _, ic := range maps(p["ipConfigurations"]) {
			if ip := str(ic, "publicIpAddress"); ip != "" {
				gw.PublicIPs = append(gw.PublicIPs, ip)
			}
		}
		e.VGWs = append(e.VGWs, gw)
		if err := k.list(ctx, id+"/vpnConnections?api-version="+apiNet, func(c map[string]any) error {
			cid, _ := c["id"].(string)
			cp := props(c)
			site := idOf(cp, "remoteVpnSite")
			conn := model.VPNConnection{Ref: k.ref(cid, str(c, "name"), loc), CustomerGatewayID: site, TGWID: hub, VGWID: id,
				StaticRoutesOnly: !boolOf(cp, "enableBgp"), State: lower(str(cp, "connectionStatus"))}
			for _, l := range maps(cp["vpnLinkConnections"]) {
				lp := props(l)
				conn.Tunnels = append(conn.Tunnels, model.VPNTunnel{OutsideIP: str(l, "name"), Status: tunnelStatus(str(lp, "connectionStatus"))})
			}
			if len(conn.Tunnels) == 0 {
				conn.Tunnels = []model.VPNTunnel{{Status: tunnelStatus(str(cp, "connectionStatus"))}}
			}
			if conn.State == "" {
				conn.State = lower(str(cp, "provisioningState"))
			}
			e.VPNs = append(e.VPNs, conn)
			assoc, pr := routing(cp)
			e.TGWAttachments = append(e.TGWAttachments, model.TGWAttachment{Ref: k.ref(cid, str(c, "name"), loc), TGWID: hub, Type: model.AttVPN,
				ResourceID: cid, ResourceOwner: k.Subscription, State: lower(str(cp, "provisioningState")), Association: assoc, Propagations: pr})
			return nil
		}); err != nil {
			skip("list connections of VPN gateway "+name, err)
		}
		return nil
	}); err != nil {
		skip("list Virtual WAN VPN gateways", err)
	}

	// Virtual WAN ExpressRoute gateways and their circuit connections.
	if err := k.list(ctx, sub+"expressRouteGateways?api-version="+apiNet, func(v map[string]any) error {
		id, _ := v["id"].(string)
		loc, _ := v["location"].(string)
		name, _ := v["name"].(string)
		p := props(v)
		hub := idOf(p, "virtualHub")
		gw := model.VGW{Ref: k.ref(id, name, loc), VPCID: hub, ASN: 65515, State: lower(str(p, "provisioningState")), Kind: model.GatewayExpressRoute, BGP: true}
		if err := k.list(ctx, id+"/expressRouteConnections?api-version="+apiNet, func(c map[string]any) error {
			cid, _ := c["id"].(string)
			cp := props(c)
			circuit := circuitOf(idOf(cp, "expressRouteCircuitPeering"))
			if circuit != "" {
				gw.Circuits = append(gw.Circuits, circuit)
			}
			assoc, pr := routing(cp)
			e.TGWAttachments = append(e.TGWAttachments, model.TGWAttachment{Ref: k.ref(cid, str(c, "name"), loc), TGWID: hub, Type: model.AttDXGW,
				ResourceID: circuit, ResourceOwner: subscriptionOf(circuit), State: lower(str(cp, "provisioningState")), Association: assoc, Propagations: pr})
			return nil
		}); err != nil {
			skip("list connections of ExpressRoute gateway "+name, err)
		}
		e.VGWs = append(e.VGWs, gw)
		return nil
	}); err != nil {
		skip("list Virtual WAN ExpressRoute gateways", err)
	}

	// ExpressRoute circuits and their peerings. BGP state needs a POST, so it is unknown.
	if err := k.list(ctx, sub+"expressRouteCircuits?api-version="+apiNet, func(v map[string]any) error {
		id, _ := v["id"].(string)
		loc, _ := v["location"].(string)
		name, _ := v["name"].(string)
		p := props(v)
		sp, _ := p["serviceProviderProperties"].(map[string]any)
		bw := int64Of(p, "serviceProviderProperties", "bandwidthInMbps")
		if bw == 0 {
			bw = int64(1000 * func() float64 { f, _ := p["bandwidthInGbps"].(float64); return f }())
		}
		sku, _ := v["sku"].(map[string]any)
		c := model.DXConnection{Ref: k.ref(id, name, loc), ServiceProvider: str(sp, "serviceProviderName"), Location: str(sp, "peeringLocation"),
			Bandwidth: fmt.Sprintf("%dMbps", bw), State: lower(str(p, "serviceProviderProvisioningState")), Hosted: true, OwnerAccount: k.Subscription,
			SKU: strings.Trim(str(sku, "tier")+" "+str(sku, "family"), " ")}
		if c.Location == "" {
			c.Location = lastSegment(idOf(p, "expressRoutePort")) // ExpressRoute Direct
		}
		e.DXConnections = append(e.DXConnections, c)
		for _, pe := range maps(p["peerings"]) {
			pp := props(pe)
			typ := "private"
			switch str(pp, "peeringType") {
			case "MicrosoftPeering":
				typ = "microsoft"
			case "AzurePublicPeering":
				typ = "public"
			}
			state := lower(str(pp, "state"))
			vif := model.VIF{Ref: k.ref(str(pe, "id"), str(pe, "name"), loc), Type: typ, ConnectionID: id, VLAN: int32(int64Of(pp, "vlanId")),
				OwnerAccount: k.Subscription, State: state, CustomerASN: int64Of(pp, "peerASN")}
			for _, pre := range []string{str(pp, "primaryPeerAddressPrefix"), str(pp, "secondaryPeerAddressPrefix")} {
				if pre != "" {
					vif.Peers = append(vif.Peers, model.BGPPeer{ASN: vif.CustomerASN, AddressFamily: "ipv4", CustomerAddress: pre, BGPStatus: "unknown", State: state})
				}
			}
			if mc, ok := pp["microsoftPeeringConfig"].(map[string]any); ok {
				vif.RouteFilterPrefixes = strs(mc["advertisedPublicPrefixes"])
			}
			e.VIFs = append(e.VIFs, vif)
		}
		return nil
	}); err != nil {
		skip("list ExpressRoute circuits", err)
	}

	// Gateways in a hub VNet, their connections and the local network gateways.
	// These can only be listed per resource group, so the generic resource list finds them.
	read := func(typ, what string, fn func(id string, v map[string]any)) {
		ids, err := k.resourcesOfType(ctx, typ)
		if err != nil {
			skip("list "+what, err)
			return
		}
		for _, id := range ids {
			v, err := k.getByID(ctx, id)
			if err != nil {
				skip("read "+what+" "+lastSegment(id), err)
				continue
			}
			fn(id, v)
		}
	}
	read("Microsoft.Network/virtualNetworkGateways", "virtual network gateways", func(id string, v map[string]any) {
		loc, _ := v["location"].(string)
		p := props(v)
		kind := model.GatewayVPN
		if strings.EqualFold(str(p, "gatewayType"), "ExpressRoute") {
			kind = model.GatewayExpressRoute
		}
		sku, _ := p["sku"].(map[string]any)
		gw := model.VGW{Ref: k.ref(id, str(v, "name"), loc), ASN: int64Of(p, "bgpSettings", "asn"), State: lower(str(p, "provisioningState")),
			Kind: kind, SKU: str(sku, "name"), ActiveActive: boolOf(p, "activeActive"), BGP: boolOf(p, "enableBgp") || kind == model.GatewayExpressRoute}
		for _, ic := range maps(p["ipConfigurations"]) {
			icp := props(ic)
			if s := idOf(icp, "subnet"); s != "" && gw.SubnetID == "" {
				gw.SubnetID, gw.VPCID = s, vnetOf(s)
			}
			if ip := publicIP[lower(idOf(icp, "publicIPAddress"))]; ip != "" {
				gw.PublicIPs = append(gw.PublicIPs, ip)
			}
		}
		e.VGWs = append(e.VGWs, gw)
	})
	read("Microsoft.Network/localNetworkGateways", "local network gateways", func(id string, v map[string]any) {
		loc, _ := v["location"].(string)
		p := props(v)
		cg := model.CustomerGateway{Ref: k.ref(id, str(v, "name"), loc), IP: str(p, "gatewayIpAddress"), ASN: int64Of(p, "bgpSettings", "asn"), Site: str(v, "name")}
		if cg.IP == "" {
			cg.IP = str(p, "fqdn")
		}
		if as, ok := p["localNetworkAddressSpace"].(map[string]any); ok {
			cg.CIDRs = strs(as["addressPrefixes"])
		}
		e.CGWs = append(e.CGWs, cg)
	})
	read("Microsoft.Network/connections", "gateway connections", func(id string, v map[string]any) {
		loc, _ := v["location"].(string)
		p := props(v)
		gw := idOf(p, "virtualNetworkGateway1")
		switch str(p, "connectionType") {
		case "ExpressRoute":
			// The circuit link is kept on the gateway; Finalize joins it to the circuit's peering.
			if circuit := idOf(p, "peer"); circuit != "" {
				for i := range e.VGWs {
					if strings.EqualFold(e.VGWs[i].ID, gw) {
						e.VGWs[i].Circuits = append(e.VGWs[i].Circuits, circuit)
						return
					}
				}
				e.VGWs = append(e.VGWs, model.VGW{Ref: k.ref(gw, lastSegment(gw), loc), Kind: model.GatewayExpressRoute, State: "unknown", Circuits: []string{circuit}})
			}
		default: // IPsec, Vnet2Vnet
			peer := idOf(p, "localNetworkGateway2")
			if peer == "" {
				peer = idOf(p, "virtualNetworkGateway2")
			}
			conn := model.VPNConnection{Ref: k.ref(id, str(v, "name"), loc), VGWID: gw, CustomerGatewayID: peer,
				StaticRoutesOnly: !boolOf(p, "enableBgp"), State: lower(str(p, "connectionStatus"))}
			for _, t := range maps(p["tunnelConnectionStatus"]) {
				conn.Tunnels = append(conn.Tunnels, model.VPNTunnel{OutsideIP: str(t, "tunnel"), Status: tunnelStatus(str(t, "connectionStatus"))})
			}
			if len(conn.Tunnels) == 0 {
				conn.Tunnels = []model.VPNTunnel{{Status: tunnelStatus(str(p, "connectionStatus"))}}
			}
			if conn.State == "" {
				conn.State = "unknown"
			}
			e.VPNs = append(e.VPNs, conn)
		}
	})
}

// circuitOf returns the circuit ID of an ExpressRoute circuit peering ID.
func circuitOf(peering string) string {
	if i := strings.Index(strings.ToLower(peering), "/peerings/"); i >= 0 {
		return peering[:i]
	}
	return peering
}
