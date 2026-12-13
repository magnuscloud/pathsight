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
// same prefix. Routes learnt over BGP from VPN or ExpressRoute gateways are not
// included yet (milestone 3). The result is labelled calculated.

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
	for _, rt := range e.RouteTables {
		for _, s := range rt.Subnets {
			if strings.EqualFold(s, sn.ID) {
				for _, r := range rt.Routes {
					r.Origin = OriginUser
					udrs = append(udrs, r)
				}
			}
		}
	}
	user := map[string]bool{}
	for _, r := range udrs {
		user[r.Destination] = true
	}
	out := append([]model.Route(nil), udrs...)
	for _, r := range sys {
		if user[r.Destination] {
			r.State = "invalid"
		}
		out = append(out, r)
	}
	sort.SliceStable(out, func(i, j int) bool { return bits(out[i].Destination) > bits(out[j].Destination) })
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
