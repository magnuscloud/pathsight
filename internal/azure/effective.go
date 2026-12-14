package azure

import (
	"net/netip"
	"sort"
	"strings"

	"github.com/magnuscloud/pathsight/internal/model"
)

// Azure's "effective routes" of a network interface come from a POST action
// (networkInterfaces/effectiveRouteTable), which PathSight never calls: it only
// makes GET calls, and the Reader role does not allow that action. Instead the
// effective routes of a subnet are calculated from what the scan read, the way
// Azure builds them: system routes for the VNet's own address space, for
// connected peerings and for the internet, the reserved private ranges dropped,
// and the subnet's user-defined routes, which win over a system route with the
// same prefix. Routes from VPN and ExpressRoute gateways and from a Virtual
// WAN hub are added from what the scan read (see gatewayRoutes); what a
// gateway really learnt over BGP is only served by a POST action, so it is
// not read. The result is labelled calculated.

// Origins of calculated effective routes.
const (
	OriginSystem = "system"
	OriginUser   = "user" // a user-defined route (UDR)
)

// reserved are the ranges Azure adds as next hop None when they are not part
// of the VNet's address space.
var reserved = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"}

// EffectiveRoutes calculates the effective routes of a subnet. Routes that a
// user-defined route overrides are kept with State "invalid", as the Azure
// portal shows them. The result is sorted by prefix length, longest first, so
// the first matching active route is the one traffic takes.
func EffectiveRoutes(e *model.Estate, subnetID string) []model.Route {
	var sn *model.Subnet
	for i := range e.Subnets {
		if strings.EqualFold(e.Subnets[i].ID, subnetID) {
			sn = &e.Subnets[i]
		}
	}
	if sn == nil {
		return nil
	}
	var vnet *model.VPC
	for i := range e.VPCs {
		if strings.EqualFold(e.VPCs[i].ID, sn.VPCID) {
			vnet = &e.VPCs[i]
		}
	}
	if vnet == nil {
		return nil
	}

	var sys []model.Route
	add := func(dst, kind, target string) {
		sys = append(sys, model.Route{Destination: dst, TargetKind: kind, TargetID: target, State: "active", Origin: OriginSystem})
	}
	for _, c := range vnet.CIDRs {
		add(c, "local", "")
	}
	seen := map[string]bool{}
	for _, p := range e.Peerings {
		if p.State != "connected" {
			continue
		}
		var cidrs []string
		var remote string
		switch {
		case strings.EqualFold(p.RequesterVPC, vnet.ID):
			cidrs, remote = p.AccepterCIDRs, p.AccepterVPC
			if len(cidrs) == 0 {
				cidrs = vnetCIDRs(e, remote)
			}
		case strings.EqualFold(p.AccepterVPC, vnet.ID):
			cidrs, remote = p.RequesterCIDRs, p.RequesterVPC
		default:
			continue
		}
		for _, c := range cidrs {
			if k := strings.ToLower(remote) + "|" + c; !seen[k] {
				seen[k] = true
				add(c, "peering", remote)
			}
		}
	}
	add("0.0.0.0/0", "igw", "Internet")
	for _, r := range reserved {
		if !inside(r, vnet.CIDRs) {
			add(r, "blackhole", "")
		}
	}

	var udrs []model.Route
	noGateway := false
	for _, rt := range e.RouteTables {
		for _, s := range rt.Subnets {
			if strings.EqualFold(s, sn.ID) {
				noGateway = noGateway || rt.NoGatewayRoutes
				for _, r := range rt.Routes {
					r.Origin = OriginUser
					udrs = append(udrs, r)
				}
			}
		}
	}
	var learnt []model.Route
	if !noGateway {
		learnt = gatewayRoutes(e, vnet)
	}

	// Precedence for the same prefix: user-defined route, then routes from a
	// gateway or hub, then system routes. The losers stay, marked invalid.
	user, bgp := map[string]bool{}, map[string]bool{}
	for _, r := range udrs {
		user[r.Destination] = true
	}
	out := append([]model.Route(nil), udrs...)
	for _, r := range learnt {
		if user[r.Destination] {
			r.State = "invalid"
		} else {
			bgp[r.Destination] = true
		}
		out = append(out, r)
	}
	for _, r := range sys {
		if user[r.Destination] || bgp[r.Destination] {
			r.State = "invalid"
		}
		out = append(out, r)
	}
	sort.SliceStable(out, func(i, j int) bool { return bits(out[i].Destination) > bits(out[j].Destination) })
	return out
}

// Origins of routes learnt from gateways and Virtual WAN hubs. "gateway" and
// "hub" come from ranges the scan read (local network gateways, VPN sites, hub
// route tables, connected VNets); "assumed" routes are on-prem ranges from the
// client file that an ExpressRoute circuit is taken to advertise, because the
// routes a circuit really learnt are only served by a POST action.
const (
	OriginGateway = "gateway"
	OriginHub     = "hub"
	OriginAssumed = "assumed"
)

// GatewaysOf returns the gateways a VNet uses: its own, and those of a VNet it
// peers with "use remote gateways" on.
func GatewaysOf(e *model.Estate, vnetID string) []model.VGW {
	vnets := map[string]bool{strings.ToLower(vnetID): true}
	for _, p := range e.Peerings {
		if p.Provider == model.ProviderAzure && p.State == "connected" && p.UseRemoteGateways && strings.EqualFold(p.RequesterVPC, vnetID) {
			vnets[strings.ToLower(p.AccepterVPC)] = true
		}
	}
	var out []model.VGW
	for _, g := range e.VGWs {
		if g.Provider == model.ProviderAzure && vnets[strings.ToLower(g.VPCID)] {
			out = append(out, g)
		}
	}
	return out
}

// GatewayPrefixes returns the on-prem ranges a gateway reaches, and whether
// they are assumed (ExpressRoute, from the client file) rather than read.
func GatewayPrefixes(e *model.Estate, g model.VGW) (cidrs []string, assumed bool) {
	seen := map[string]bool{}
	add := func(c string) {
		if c != "" && !seen[c] {
			seen[c] = true
			cidrs = append(cidrs, c)
		}
	}
	for _, v := range e.VPNs {
		if strings.EqualFold(v.VGWID, g.ID) {
			for _, c := range v.StaticRoutes {
				add(c)
			}
		}
	}
	if len(g.Circuits) > 0 {
		for _, s := range e.OnPrem {
			if s.Source == "client-file" {
				for _, c := range s.CIDRs {
					if !seen[c] {
						assumed = true
					}
					add(c)
				}
			}
		}
	}
	return cidrs, assumed
}

// gatewayRoutes are the routes a VNet learns from its gateways and, when it is
// connected to a Virtual WAN hub, from the hub's route table.
func gatewayRoutes(e *model.Estate, vnet *model.VPC) []model.Route {
	var out []model.Route
	own := map[string]bool{}
	for _, c := range vnet.CIDRs {
		own[c] = true
	}
	seen := map[string]bool{}
	add := func(r model.Route) {
		k := r.Destination + "|" + strings.ToLower(r.TargetID)
		if own[r.Destination] || seen[k] {
			return
		}
		seen[k] = true
		out = append(out, r)
	}
	for _, g := range GatewaysOf(e, vnet.ID) {
		cidrs, assumed := GatewayPrefixes(e, g)
		read := map[string]bool{}
		for _, v := range e.VPNs {
			if strings.EqualFold(v.VGWID, g.ID) {
				for _, c := range v.StaticRoutes {
					read[c] = true
				}
			}
		}
		for _, c := range cidrs {
			origin := OriginGateway
			if assumed && !read[c] {
				origin = OriginAssumed
			}
			add(model.Route{Destination: c, TargetKind: "vgw", TargetID: g.ID, State: "active", Origin: origin})
		}
	}
	for _, a := range e.TGWAttachments {
		if a.Provider != model.ProviderAzure || a.Type != model.AttVPC || !strings.EqualFold(a.ResourceID, vnet.ID) {
			continue
		}
		var hub *model.TransitGateway
		for i := range e.TGWs {
			if strings.EqualFold(e.TGWs[i].ID, a.TGWID) {
				hub = &e.TGWs[i]
			}
		}
		for _, rt := range e.TGWRouteTables {
			if !strings.EqualFold(rt.ID, a.Association) {
				continue
			}
			for _, r := range rt.Routes {
				if r.State != "active" || (r.TargetKind == "attachment" && strings.EqualFold(r.TargetID, a.ID)) {
					continue
				}
				origin := OriginHub
				if r.Origin == OriginAssumed {
					origin = OriginAssumed
				}
				add(model.Route{Destination: r.Destination, TargetKind: "tgw", TargetID: a.TGWID, State: "active", Origin: origin})
			}
		}
		if hub != nil {
			for _, ri := range hub.RoutingIntent {
				dsts := []string{"0.0.0.0/0"}
				if ri.Traffic == "private" {
					dsts = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}
				}
				for _, d := range dsts {
					add(model.Route{Destination: d, TargetKind: "tgw", TargetID: hub.ID, State: "active", Origin: OriginHub})
				}
			}
		}
	}
	return out
}

// Lookup returns the active effective route that traffic to ip takes
// (longest prefix match), or false when nothing matches.
func Lookup(routes []model.Route, ip string) (model.Route, bool) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return model.Route{}, false
	}
	best, found := model.Route{}, false
	for _, r := range routes {
		p, err := netip.ParsePrefix(r.Destination)
		if err != nil || r.State != "active" || !p.Contains(a) {
			continue
		}
		if !found || p.Bits() > bits(best.Destination) {
			best, found = r, true
		}
	}
	return best, found
}

func vnetCIDRs(e *model.Estate, id string) []string {
	for _, v := range e.VPCs {
		if strings.EqualFold(v.ID, id) {
			return v.CIDRs
		}
	}
	return nil
}

func bits(cidr string) int {
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return -1
	}
	return p.Bits()
}

// inside reports whether cidr lies within one of the address spaces.
func inside(cidr string, spaces []string) bool {
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return false
	}
	for _, s := range spaces {
		q, err := netip.ParsePrefix(s)
		if err == nil && q.Bits() <= p.Bits() && q.Contains(p.Addr()) {
			return true
		}
	}
	return false
}
