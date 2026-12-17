package collect

import (
	"sort"

	"github.com/magnuscloud/pathsight/internal/model"
)

// absorb appends a fragment's resources and skips to est. Duplicates (a
// shared Transit Gateway seen from every spoke, a Direct Connect gateway seen
// from every region) are removed later by Finalize.
func absorb(est, f *model.Estate) {
	if f == nil {
		return
	}
	est.Skipped = append(est.Skipped, f.Skipped...)
	est.VPCs = append(est.VPCs, f.VPCs...)
	est.Subnets = append(est.Subnets, f.Subnets...)
	est.RouteTables = append(est.RouteTables, f.RouteTables...)
	est.IGWs = append(est.IGWs, f.IGWs...)
	est.NATs = append(est.NATs, f.NATs...)
	est.Endpoints = append(est.Endpoints, f.Endpoints...)
	est.Peerings = append(est.Peerings, f.Peerings...)
	est.DHCP = append(est.DHCP, f.DHCP...)
	est.PrefixLists = append(est.PrefixLists, f.PrefixLists...)
	est.TGWs = append(est.TGWs, f.TGWs...)
	est.TGWAttachments = append(est.TGWAttachments, f.TGWAttachments...)
	est.TGWRouteTables = append(est.TGWRouteTables, f.TGWRouteTables...)
	est.RAMShares = append(est.RAMShares, f.RAMShares...)
	est.DXConnections = append(est.DXConnections, f.DXConnections...)
	est.DXLags = append(est.DXLags, f.DXLags...)
	est.VIFs = append(est.VIFs, f.VIFs...)
	est.DXGateways = append(est.DXGateways, f.DXGateways...)
	est.DXAssocs = append(est.DXAssocs, f.DXAssocs...)
	est.VGWs = append(est.VGWs, f.VGWs...)
	est.CGWs = append(est.CGWs, f.CGWs...)
	est.VPNs = append(est.VPNs, f.VPNs...)
	est.LoadBalancers = append(est.LoadBalancers, f.LoadBalancers...)
	est.CloudFront = append(est.CloudFront, f.CloudFront...)
	est.Firewalls = append(est.Firewalls, f.Firewalls...)
	est.FirewallRuleGroups = append(est.FirewallRuleGroups, f.FirewallRuleGroups...)
	est.ResolverEndpoints = append(est.ResolverEndpoints, f.ResolverEndpoints...)
	est.ResolverRules = append(est.ResolverRules, f.ResolverRules...)
	est.RuleAssocs = append(est.RuleAssocs, f.RuleAssocs...)
	est.HostedZones = append(est.HostedZones, f.HostedZones...)
	est.DNSFirewall = append(est.DNSFirewall, f.DNSFirewall...)
	est.Instances = append(est.Instances, f.Instances...)
	est.SecurityGroups = append(est.SecurityGroups, f.SecurityGroups...)
	est.NetworkACLs = append(est.NetworkACLs, f.NetworkACLs...)
}

// dedupe keeps one item per key. The merge function chooses between two
// copies of the same thing seen from different accounts.
func dedupe[T any](in []T, key func(T) string, prefer func(a, b T) T) []T {
	idx := map[string]int{}
	var out []T
	for _, v := range in {
		k := key(v)
		if i, ok := idx[k]; ok {
			out[i] = prefer(out[i], v)
			continue
		}
		idx[k] = len(out)
		out = append(out, v)
	}
	return out
}

func first[T any](a, _ T) T { return a }

func rk(region, id string) string { return region + "/" + id }

// dedupeEstate removes resources seen more than once. Each resource keeps the
// copy from the account that owns it, which has the fullest detail.
func dedupeEstate(e *model.Estate) {
	e.TGWs = dedupe(e.TGWs, func(t model.TransitGateway) string { return rk(t.Region, t.ID) },
		func(a, b model.TransitGateway) model.TransitGateway {
			if b.Account == b.Owner && a.Account != a.Owner {
				return b
			}
			return a
		})
	e.TGWAttachments = dedupe(e.TGWAttachments, func(t model.TGWAttachment) string { return rk(t.Region, t.ID) },
		func(a, b model.TGWAttachment) model.TGWAttachment {
			// The hub sees association and propagation; the spoke sees subnets and appliance mode.
			if a.Association == "" && b.Association != "" {
				a.Association = b.Association
			}
			if len(a.Propagations) == 0 {
				a.Propagations = b.Propagations
			}
			if len(a.SubnetIDs) == 0 {
				a.SubnetIDs, a.ApplianceMode = b.SubnetIDs, b.ApplianceMode
			}
			if a.PeerTGW == "" {
				a.PeerTGW = b.PeerTGW
			}
			return a
		})
	e.TGWRouteTables = dedupe(e.TGWRouteTables, func(t model.TGWRouteTable) string { return rk(t.Region, t.ID) },
		func(a, b model.TGWRouteTable) model.TGWRouteTable {
			if len(b.Routes) > len(a.Routes) {
				return b
			}
			return a
		})
	e.RAMShares = dedupe(e.RAMShares, func(r model.RAMShare) string { return r.OwnerAccount + "/" + r.Region + "/" + r.ID }, first[model.RAMShare])
	e.DXConnections = dedupe(e.DXConnections, func(c model.DXConnection) string { return c.ID }, first[model.DXConnection])
	e.DXLags = dedupe(e.DXLags, func(c model.DXLag) string { return c.ID }, first[model.DXLag])
	e.VIFs = dedupe(e.VIFs, func(c model.VIF) string { return c.ID }, first[model.VIF])
	e.DXGateways = dedupe(e.DXGateways, func(c model.DXGateway) string { return c.ID }, first[model.DXGateway])
	e.DXAssocs = dedupe(e.DXAssocs, func(c model.DXAssociation) string { return c.DXGatewayID + "/" + c.AssociatedID + "/" + c.ID }, first[model.DXAssociation])
	e.ResolverRules = dedupe(e.ResolverRules, func(r model.ResolverRule) string { return rk(r.Region, r.ID) },
		func(a, b model.ResolverRule) model.ResolverRule {
			if b.Account == b.Owner && a.Account != a.Owner {
				return b
			}
			return a
		})
	e.PrefixLists = dedupe(e.PrefixLists, func(p model.PrefixList) string { return rk(p.Region, p.ID) }, first[model.PrefixList])
	e.HostedZones = dedupe(e.HostedZones, func(z model.HostedZone) string { return z.Account + "/" + z.ID }, first[model.HostedZone])
	e.Peerings = dedupe(e.Peerings, func(p model.Peering) string { return rk(p.Region, p.ID) }, first[model.Peering])
}

// sortEstate makes the output deterministic so snapshots diff cleanly.
func sortEstate(e *model.Estate) {
	sort.Strings(e.Regions)
	sort.Slice(e.Accounts, func(i, j int) bool { return e.Accounts[i].Name+e.Accounts[i].ID < e.Accounts[j].Name+e.Accounts[j].ID })
	sort.Slice(e.Skipped, func(i, j int) bool {
		a, b := e.Skipped[i], e.Skipped[j]
		return a.Account+a.Region+a.Service+a.Call < b.Account+b.Region+b.Service+b.Call
	})
	k := func(r model.Ref) string { return r.Account + "/" + r.Region + "/" + r.ID }
	sort.Slice(e.VPCs, func(i, j int) bool { return k(e.VPCs[i].Ref) < k(e.VPCs[j].Ref) })
	sort.Slice(e.Subnets, func(i, j int) bool { return k(e.Subnets[i].Ref) < k(e.Subnets[j].Ref) })
	sort.Slice(e.RouteTables, func(i, j int) bool { return k(e.RouteTables[i].Ref) < k(e.RouteTables[j].Ref) })
	sort.Slice(e.TGWs, func(i, j int) bool { return k(e.TGWs[i].Ref) < k(e.TGWs[j].Ref) })
	sort.Slice(e.TGWAttachments, func(i, j int) bool { return k(e.TGWAttachments[i].Ref) < k(e.TGWAttachments[j].Ref) })
	sort.Slice(e.TGWRouteTables, func(i, j int) bool { return k(e.TGWRouteTables[i].Ref) < k(e.TGWRouteTables[j].Ref) })
}
