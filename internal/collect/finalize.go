package collect

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/magnuscloud/pathsight/internal/model"
)

// Finalize turns the raw per-account fragments into one consistent estate:
// duplicates removed, cross-references resolved, prefix lists expanded, hub
// and spoke roles detected and on-prem boundaries derived. It is pure, so the
// demo estate and saved snapshots go through the same code.
func Finalize(e *model.Estate, pinned map[string]string) {
	dedupeEstate(e)
	resolveAZs(e)
	expandPrefixLists(e)
	for i := range e.TGWAttachments {
		a := &e.TGWAttachments[i]
		if a.Type == model.AttVPC && a.ResourceOwner != "" {
			a.Account = a.ResourceOwner // the account that owns the VPC owns the attachment
		}
	}
	e.OnPrem = append(e.OnPrem, deriveOnPrem(e)...)
	DetectRoles(e, pinned)
	model.AssignStages(e, nil)
	sortEstate(e)
}

// resolveAZs fills in AZs for VPC attachments, resolver endpoints and
// firewall endpoints from subnet IDs.
func resolveAZs(e *model.Estate) {
	az := map[string]string{}
	for _, s := range e.Subnets {
		az[s.Region+"/"+s.ID] = s.AZ
	}
	uniq := func(in []string) []string {
		seen := map[string]bool{}
		var out []string
		for _, v := range in {
			if v != "" && !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
		}
		sort.Strings(out)
		return out
	}
	for i := range e.TGWAttachments {
		a := &e.TGWAttachments[i]
		var azs []string
		for _, sn := range a.SubnetIDs {
			azs = append(azs, az[a.Region+"/"+sn])
		}
		a.AZs = uniq(azs)
	}
	for i := range e.ResolverEndpoints {
		r := &e.ResolverEndpoints[i]
		var azs []string
		for _, sn := range r.SubnetIDs {
			azs = append(azs, az[r.Region+"/"+sn])
		}
		r.AZs = uniq(azs)
	}
}

// expandPrefixLists fills Route.Expanded for routes that point at a prefix list
// so tracing uses the real CIDRs.
func expandPrefixLists(e *model.Estate) {
	pl := map[string][]string{}
	for _, p := range e.PrefixLists {
		pl[p.Region+"/"+p.ID] = p.Entries
	}
	fix := func(region string, routes []model.Route) {
		for i := range routes {
			if id := routes[i].DestinationPrefixList; id != "" {
				routes[i].Expanded = pl[region+"/"+id]
			}
		}
	}
	for i := range e.RouteTables {
		fix(e.RouteTables[i].Region, e.RouteTables[i].Routes)
	}
	for i := range e.TGWRouteTables {
		fix(e.TGWRouteTables[i].Region, e.TGWRouteTables[i].Routes)
	}
}

// deriveOnPrem treats on-prem as a boundary: AWS APIs cannot see on-prem
// routing, so the CIDRs reachable there are what BGP propagated or what was
// configured statically on Direct Connect gateway and VPN attachments.
func deriveOnPrem(e *model.Estate) []model.OnPremSite {
	att := map[string]model.TGWAttachment{}
	for _, a := range e.TGWAttachments {
		att[a.ID] = a
	}
	vpcCIDR := map[string]bool{}
	for _, v := range e.VPCs {
		for _, c := range v.CIDRs {
			vpcCIDR[c] = true
		}
	}
	byAtt := map[string]map[string]bool{}
	for _, rt := range e.TGWRouteTables {
		for _, r := range rt.Routes {
			a, ok := att[r.TargetID]
			if !ok || (a.Type != model.AttDXGW && a.Type != model.AttVPN) || r.State != "active" {
				continue
			}
			cidrs := r.Expanded
			if r.Destination != "" {
				cidrs = []string{r.Destination}
			}
			for _, c := range cidrs {
				if c == "0.0.0.0/0" || vpcCIDR[c] {
					continue
				}
				if byAtt[a.ID] == nil {
					byAtt[a.ID] = map[string]bool{}
				}
				byAtt[a.ID][c] = true
			}
		}
	}
	var ids []string
	for id := range byAtt {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var out []model.OnPremSite
	for _, id := range ids {
		a := att[id]
		var cidrs []string
		for c := range byAtt[id] {
			cidrs = append(cidrs, c)
		}
		sort.Strings(cidrs)
		kind := "Direct Connect"
		if a.Type == model.AttVPN {
			kind = "VPN"
		}
		out = append(out, model.OnPremSite{Name: fmt.Sprintf("On-prem via %s (%s)", kind, a.ResourceID), CIDRs: cidrs, Source: "bgp"})
	}
	return out
}

// DetectRoles marks each account hub, inspection, egress, shared-services or
// spoke, with the reasons, unless the client file pins a role.
func DetectRoles(e *model.Estate, pinned map[string]string) {
	hubTGW := map[string]bool{}
	reasons := map[string][]string{}
	roles := map[string]map[string]bool{}
	mark := func(acct, role, why string) {
		if roles[acct] == nil {
			roles[acct] = map[string]bool{}
		}
		roles[acct][role] = true
		reasons[acct] = append(reasons[acct], why)
	}
	for _, t := range e.TGWs {
		mark(t.Owner, model.RoleHub, "owns Transit Gateway "+t.ID)
		hubTGW[t.ID] = true
	}
	for _, g := range e.DXGateways {
		mark(g.Owner, model.RoleHub, "owns Direct Connect gateway "+g.ID)
	}
	for _, f := range e.Firewalls {
		mark(f.Account, model.RoleInspection, "owns Network Firewall "+f.Name)
	}
	natVPC := map[string]bool{}
	for _, n := range e.NATs {
		natVPC[n.Account+"/"+n.VPCID] = true
	}
	for _, a := range e.TGWAttachments {
		if a.Type == model.AttVPC && natVPC[a.ResourceOwner+"/"+a.ResourceID] && strings.Contains(strings.ToLower(a.Name), "egress") {
			mark(a.ResourceOwner, model.RoleEgress, "central egress VPC "+a.ResourceID+" with NAT gateways")
		}
		if hubTGW[a.TGWID] && a.Type == model.AttVPC && a.ResourceOwner != "" {
			mark(a.ResourceOwner, model.RoleSpoke, "VPC attached to Transit Gateway "+a.TGWID)
		}
	}
	for _, r := range e.ResolverRules {
		if r.Shared && r.Owner == r.Account {
			mark(r.Owner, model.RoleSharedServices, "shares Resolver rule "+r.ID)
		}
	}
	for i := range e.Accounts {
		a := &e.Accounts[i]
		if p := pinned[a.ID]; p != "" {
			a.Role, a.Pinned = p, true
			a.Reasons = []string{"set in the client file"}
			continue
		}
		a.Reasons = reasons[a.ID]
		for _, r := range []string{model.RoleHub, model.RoleInspection, model.RoleEgress, model.RoleSharedServices, model.RoleSpoke} {
			if roles[a.ID][r] {
				a.Role = r
				break
			}
		}
	}
}

// CIDROverlap reports whether two CIDRs share addresses.
func CIDROverlap(a, b string) bool {
	pa, err1 := netip.ParsePrefix(a)
	pb, err2 := netip.ParsePrefix(b)
	return err1 == nil && err2 == nil && pa.Overlaps(pb)
}
