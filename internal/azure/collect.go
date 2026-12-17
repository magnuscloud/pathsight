package azure

import (
	"context"
	"errors"
	"net/url"
	"sort"
	"strings"

	"github.com/magnuscloud/pathsight/internal/model"
)

// Collector reads one subscription's networking into the shared estate model.
// Every call is a GET. Failed calls are recorded as skips, never as passed.
type Collector struct {
	C *Client
	// Tenant is the subscription's tenant, used to get a token.
	Tenant string
	// Subscription is the subscription ID the resources belong to.
	Subscription string
}

const apiNet = "2023-09-01"

// list follows nextLink pages. A nextLink is only followed when it stays on
// the ARM host, so a token is never sent anywhere else.
func (k *Collector) list(ctx context.Context, path string, fn func(raw map[string]any) error) error {
	next := path
	for pages := 0; next != "" && pages < 500; pages++ {
		var page struct {
			Value    []map[string]any `json:"value"`
			NextLink string           `json:"nextLink"`
		}
		if err := k.C.Get(ctx, k.Tenant, next, &page); err != nil {
			return err
		}
		for _, v := range page.Value {
			if err := fn(v); err != nil {
				return err
			}
		}
		next = ""
		if page.NextLink != "" {
			next = pathOnly(k.C.EP.ARM, page.NextLink)
		}
	}
	return nil
}

// pathOnly turns a nextLink into a path on the ARM host, or "" when it points elsewhere.
func pathOnly(arm, link string) string {
	base, err1 := url.Parse(arm)
	u, err2 := url.Parse(link)
	if err1 != nil || err2 != nil || u.Host != base.Host {
		return ""
	}
	return u.RequestURI()
}

func str(m map[string]any, keys ...string) string {
	cur := m
	for i, k := range keys {
		if i == len(keys)-1 {
			s, _ := cur[k].(string)
			return s
		}
		next, ok := cur[k].(map[string]any)
		if !ok {
			return ""
		}
		cur = next
	}
	return ""
}

func strs(v any) []string {
	var out []string
	switch x := v.(type) {
	case []any:
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
	case string:
		if x != "" {
			out = append(out, x)
		}
	}
	return out
}

func props(m map[string]any) map[string]any {
	p, _ := m["properties"].(map[string]any)
	return p
}

func (k *Collector) ref(id, name, location string) model.Ref {
	if location == "" {
		location = "global"
	}
	return model.Ref{Provider: model.ProviderAzure, Account: k.Subscription, Region: location, ID: id, Name: name}
}

// Collect reads VNets (with subnets and peerings), route tables and Azure
// Firewalls (with the names of their policy's rule collection groups) for the
// subscription into e. It returns false when the subscription could not be
// read at all (no token, or the VNet list failed); a later failed call is
// recorded as a skip and the rest still runs.
func (k *Collector) Collect(ctx context.Context, e *model.Estate) bool {
	sub := "/subscriptions/" + k.Subscription
	skip := func(call string, err error) {
		var ae *APIError
		denied := errors.As(err, &ae) && ae.Denied()
		e.Skipped = append(e.Skipped, model.Skip{Account: k.Subscription, Service: "network", Call: call, Error: err.Error(), Denied: denied})
	}
	if _, err := k.C.Token(ctx, k.Tenant); err != nil {
		e.Skipped = append(e.Skipped, model.Skip{Account: k.Subscription, Service: "sign-in", Call: "token", Error: err.Error()})
		return false
	}

	first := len(e.VPCs)
	if err := k.list(ctx, sub+"/providers/Microsoft.Network/virtualNetworks?api-version="+apiNet, func(v map[string]any) error {
		id, _ := v["id"].(string)
		loc, _ := v["location"].(string)
		name, _ := v["name"].(string)
		p := props(v)
		var cidrs []string
		if ap, ok := p["addressSpace"].(map[string]any); ok {
			cidrs = strs(ap["addressPrefixes"])
		}
		vpc := model.VPC{Ref: k.ref(id, name, loc), CIDRs: cidrs, DNSSupport: true, Tags: tags(v)}
		if d, ok := p["dhcpOptions"].(map[string]any); ok && len(strs(d["dnsServers"])) > 0 {
			vpc.DHCPOptionsID = id + "/dhcpOptions"
			e.DHCP = append(e.DHCP, model.DHCPOptions{Ref: k.ref(vpc.DHCPOptionsID, "", loc), DNSServers: strs(d["dnsServers"]), CustomDNS: true})
		}
		e.VPCs = append(e.VPCs, vpc)
		if subs, ok := p["subnets"].([]any); ok {
			for _, s := range subs {
				sm, _ := s.(map[string]any)
				sid, _ := sm["id"].(string)
				sp := props(sm)
				cidr := str(sp, "addressPrefix")
				if cidr == "" {
					if l := strs(sp["addressPrefixes"]); len(l) > 0 {
						cidr = l[0]
					}
				}
				e.Subnets = append(e.Subnets, model.Subnet{Ref: k.ref(sid, str(sm, "name"), loc), VPCID: id, CIDR: cidr})
			}
		}
		return nil
	}); err != nil {
		skip("list virtual networks", err)
		return false
	}

	// Peerings are listed per VNet, because each side of a peering is its own object.
	for _, v := range e.VPCs[first:] {
		if v.Account != k.Subscription {
			continue
		}
		if err := k.list(ctx, v.ID+"/virtualNetworkPeerings?api-version="+apiNet, func(pm map[string]any) error {
			pid, _ := pm["id"].(string)
			name, _ := pm["name"].(string)
			p := props(pm)
			remote := str(p, "remoteVirtualNetwork", "id")
			var remoteCIDRs []string
			if ra, ok := p["remoteAddressSpace"].(map[string]any); ok {
				remoteCIDRs = strs(ra["addressPrefixes"])
			}
			flag := func(k string) bool { b, _ := p[k].(bool); return b }
			e.Peerings = append(e.Peerings, model.Peering{
				Ref:          k.ref(pid, name, v.Region),
				RequesterVPC: v.ID, RequesterAccount: k.Subscription, RequesterRegion: v.Region, RequesterCIDRs: v.CIDRs,
				// The remote VNet's location is not in the peering; it is the same unless
				// this is global peering, and Finalize corrects it when the remote VNet is scanned.
				AccepterVPC: remote, AccepterAccount: subscriptionOf(remote), AccepterRegion: v.Region, AccepterCIDRs: remoteCIDRs,
				State:                 strings.ToLower(str(p, "peeringState")),
				AllowForwardedTraffic: flag("allowForwardedTraffic"),
				AllowGatewayTransit:   flag("allowGatewayTransit"),
				UseRemoteGateways:     flag("useRemoteGateways"),
			})
			return nil
		}); err != nil {
			skip("list peerings of "+v.Name, err)
		}
	}

	subnetVNet := map[string]string{}
	for _, s := range e.Subnets {
		subnetVNet[strings.ToLower(s.ID)] = s.VPCID
	}
	if err := k.list(ctx, sub+"/providers/Microsoft.Network/routeTables?api-version="+apiNet, func(v map[string]any) error {
		id, _ := v["id"].(string)
		loc, _ := v["location"].(string)
		name, _ := v["name"].(string)
		p := props(v)
		rt := model.RouteTable{Ref: k.ref(id, name, loc), NoGatewayRoutes: boolOf(p, "disableBgpRoutePropagation")}
		if rs, ok := p["routes"].([]any); ok {
			for _, r := range rs {
				rm, _ := r.(map[string]any)
				rp := props(rm)
				rt.Routes = append(rt.Routes, model.Route{
					Destination: str(rp, "addressPrefix"),
					TargetKind:  nextHopKind(str(rp, "nextHopType")),
					TargetID:    str(rp, "nextHopIpAddress"),
					State:       "active",
					Origin:      "static",
				})
			}
		}
		vnets := map[string]bool{}
		if subs, ok := p["subnets"].([]any); ok {
			for _, s := range subs {
				sm, _ := s.(map[string]any)
				sid, _ := sm["id"].(string)
				rt.Subnets = append(rt.Subnets, sid)
				if vn := subnetVNet[strings.ToLower(sid)]; vn != "" {
					vnets[vn] = true
				}
			}
		}
		// An Azure route table is not tied to a VNet; when every subnet it serves
		// is in one VNet, record that VNet so screens can group it.
		if len(vnets) == 1 {
			for vn := range vnets {
				rt.VPCID = vn
			}
		}
		e.RouteTables = append(e.RouteTables, rt)
		return nil
	}); err != nil {
		skip("list route tables", err)
	}

	k.firewalls(ctx, e, skip)
	k.gateways(ctx, e, skip)
	k.dns(ctx, e, skip)
	k.workloads(ctx, e, skip)
	return true
}

// firewalls reads Azure Firewalls, their policies and the policies' rules.
func (k *Collector) firewalls(ctx context.Context, e *model.Estate, skip func(string, error)) {
	policies := map[string]model.FirewallPolicySummary{}
	if err := k.list(ctx, "/subscriptions/"+k.Subscription+"/providers/Microsoft.Network/azureFirewalls?api-version="+apiNet, func(v map[string]any) error {
		id, _ := v["id"].(string)
		loc, _ := v["location"].(string)
		name, _ := v["name"].(string)
		p := props(v)
		fw := model.Firewall{Ref: k.ref(id, name, loc), Status: str(p, "provisioningState"), SKU: str(p, "sku", "tier")}
		zones := strings.Join(strs(v["zones"]), ",")
		if cfgs, ok := p["ipConfigurations"].([]any); ok {
			for _, c := range cfgs {
				cm, _ := c.(map[string]any)
				cp := props(cm)
				subnet := str(cp, "subnet", "id")
				if fw.VPCID == "" {
					fw.VPCID = vnetOf(subnet)
				}
				cid, _ := cm["id"].(string)
				fw.Endpoints = append(fw.Endpoints, model.FirewallEndpoint{AZ: zones, SubnetID: subnet, EndpointID: cid,
					Status: str(cp, "provisioningState"), IP: str(cp, "privateIPAddress")})
			}
		}
		// A firewall in a Virtual WAN hub (secured hub) has no IP configurations: its "VPC" is the hub.
		if hub := str(p, "virtualHub", "id"); hub != "" && fw.VPCID == "" {
			fw.VPCID = hub
			ip := ""
			if h, ok := p["hubIPAddresses"].(map[string]any); ok {
				ip, _ = h["privateIPAddress"].(string)
			}
			fw.Endpoints = append(fw.Endpoints, model.FirewallEndpoint{AZ: zones, EndpointID: hub, Status: fw.Status, IP: ip})
		}
		if pid := str(p, "firewallPolicy", "id"); pid != "" {
			pol, ok := policies[strings.ToLower(pid)]
			if !ok {
				pol = k.policy(ctx, e, pid, skip)
				policies[strings.ToLower(pid)] = pol
			}
			fw.Policy = pol
		} else {
			// Classic rules on the firewall itself: one rule group per kind.
			fw.Policy = model.FirewallPolicySummary{Name: "classic rules"}
			for i, kind := range []string{"natRuleCollections", "networkRuleCollections", "applicationRuleCollections"} {
				rc, _ := p[kind].([]any)
				for _, c := range rc {
					cm, _ := c.(map[string]any)
					if n, _ := cm["name"].(string); n != "" {
						fw.Policy.StatefulRuleGroups = append(fw.Policy.StatefulRuleGroups, n)
					}
				}
				if i == 0 || len(rc) == 0 {
					continue
				}
				layer := "network"
				if i == 2 {
					layer = "application"
				}
				gid := id + "/" + kind
				fw.Policy.Groups = append(fw.Policy.Groups, model.PolicyGroupRef{Name: name + " " + layer + " rules", ID: gid, Kind: "stateful", Priority: i})
				e.FirewallRuleGroups = append(e.FirewallRuleGroups, model.FirewallRuleGroup{Ref: k.ref(gid, name+" "+layer+" rules", loc),
					ARN: gid, Kind: "stateful", Order: "strict", Rules: collectionRules(rc, layer)})
			}
			fw.Policy.Empty = len(fw.Policy.StatefulRuleGroups) == 0
		}
		e.Firewalls = append(e.Firewalls, fw)
		return nil
	}); err != nil {
		skip("list Azure Firewalls", err)
	}
}

// policy reads a firewall policy, its rule collection groups in priority
// order and their rules. The policy may live in another subscription; a call
// that fails is a skip and the policy keeps the name from its ID.
func (k *Collector) policy(ctx context.Context, e *model.Estate, id string, skip func(string, error)) model.FirewallPolicySummary {
	out := model.FirewallPolicySummary{Name: lastSegment(id), ARN: id}
	var pol map[string]any
	if err := k.C.Get(ctx, k.Tenant, id+"?api-version="+apiNet, &pol); err != nil {
		skip("read firewall policy "+out.Name, err)
		return out
	}
	if n, _ := pol["name"].(string); n != "" {
		out.Name = n
	}
	loc, _ := pol["location"].(string)
	if base := str(props(pol), "basePolicy", "id"); base != "" {
		// Rules inherited from a parent policy run first; PathSight does not
		// read them, so evaluation says the result is not known.
		out.Groups = append(out.Groups, model.PolicyGroupRef{Name: "parent policy " + lastSegment(base), ID: base, Kind: "stateful"})
	}
	type group struct {
		name, id string
		priority float64
		colls    []any
	}
	var groups []group
	if err := k.list(ctx, id+"/ruleCollectionGroups?api-version="+apiNet, func(g map[string]any) error {
		n, _ := g["name"].(string)
		gid, _ := g["id"].(string)
		if gid == "" {
			gid = id + "/ruleCollectionGroups/" + n
		}
		gp := props(g)
		prio, _ := gp["priority"].(float64)
		colls, _ := gp["ruleCollections"].([]any)
		groups = append(groups, group{n, gid, prio, colls})
		return nil
	}); err != nil {
		skip("list rule collection groups of "+out.Name, err)
		return out
	}
	sort.SliceStable(groups, func(i, j int) bool { return groups[i].priority < groups[j].priority })
	for _, g := range groups {
		out.StatefulRuleGroups = append(out.StatefulRuleGroups, g.name)
		out.Groups = append(out.Groups, model.PolicyGroupRef{Name: g.name, ID: g.id, Kind: "stateful", Priority: int(g.priority)})
		seen := false
		for _, x := range e.FirewallRuleGroups {
			if strings.EqualFold(x.ARN, g.id) {
				seen = true
			}
		}
		if !seen {
			rg := model.FirewallRuleGroup{Ref: k.ref(g.id, g.name, loc), ARN: g.id, Kind: "stateful", Order: "strict", Rules: collectionRules(g.colls, "")}
			for _, r := range rg.Rules {
				if r.Unknown != "" {
					rg.Unparsed++
				}
			}
			e.FirewallRuleGroups = append(e.FirewallRuleGroups, rg)
		}
	}
	out.Empty = len(groups) == 0
	return out
}

func tags(v map[string]any) []model.Tag {
	m, _ := v["tags"].(map[string]any)
	var out []model.Tag
	for key, val := range m {
		if s, ok := val.(string); ok {
			out = append(out, model.Tag{Key: key, Value: s})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// vnetOf returns the VNet ID of a subnet ID.
func vnetOf(subnetID string) string {
	if i := strings.Index(strings.ToLower(subnetID), "/subnets/"); i >= 0 {
		return subnetID[:i]
	}
	return ""
}

func lastSegment(id string) string {
	id = strings.TrimRight(id, "/")
	return id[strings.LastIndex(id, "/")+1:]
}

// nextHopKind maps Azure next-hop types onto the kinds the shared graph uses.
func nextHopKind(t string) string {
	switch t {
	case "VnetLocal":
		return "local"
	case "Internet":
		return "igw"
	case "VirtualAppliance":
		return "appliance"
	case "VirtualNetworkGateway":
		return "vgw"
	case "None":
		return "blackhole"
	}
	return strings.ToLower(t)
}

// subscriptionOf reads the subscription ID out of an ARM resource ID.
func subscriptionOf(id string) string {
	parts := strings.Split(id, "/")
	for i := 0; i+1 < len(parts); i++ {
		if strings.EqualFold(parts[i], "subscriptions") {
			return parts[i+1]
		}
	}
	return ""
}
