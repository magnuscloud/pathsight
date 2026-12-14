package azure

import (
	"context"
	"sort"
	"strconv"
	"strings"

	"github.com/magnuscloud/pathsight/internal/model"
)

// workloads reads network interfaces (as the VMs they belong to) and network
// security groups with their rules, so Path Analyzer can offer VMs as ends
// and check a port. Only network objects are read: a VM's name comes from
// the ID its NIC points at, so no compute permission is needed.
func (k *Collector) workloads(ctx context.Context, e *model.Estate, skip func(string, error)) {
	sub := "/subscriptions/" + k.Subscription
	if err := k.list(ctx, sub+"/providers/Microsoft.Network/networkInterfaces?api-version="+apiNet, func(v map[string]any) error {
		id, _ := v["id"].(string)
		loc, _ := v["location"].(string)
		name, _ := v["name"].(string)
		p := props(v)
		in := model.Instance{Ref: k.ref(id, name, loc)}
		if vm := str(p, "virtualMachine", "id"); vm != "" {
			in.Name = lastSegment(vm)
		}
		if nsg := str(p, "networkSecurityGroup", "id"); nsg != "" {
			in.SecurityGroups = []string{nsg}
		}
		if cfgs, ok := p["ipConfigurations"].([]any); ok {
			for _, c := range cfgs {
				cm, _ := c.(map[string]any)
				cp := props(cm)
				if sn := str(cp, "subnet", "id"); sn != "" && in.SubnetID == "" {
					in.SubnetID, in.VPCID = sn, vnetOf(sn)
				}
				if ip := str(cp, "privateIPAddress"); ip != "" && str(cp, "privateIPAddressVersion") != "IPv6" {
					in.PrivateIPs = append(in.PrivateIPs, ip)
				}
				if asgs, ok := cp["applicationSecurityGroups"].([]any); ok {
					for _, a := range asgs {
						am, _ := a.(map[string]any)
						if aid, _ := am["id"].(string); aid != "" {
							in.AppGroups = append(in.AppGroups, aid)
						}
					}
				}
			}
		}
		if in.SubnetID == "" || len(in.PrivateIPs) == 0 {
			return nil
		}
		e.Instances = append(e.Instances, in)
		return nil
	}); err != nil {
		skip("list network interfaces", err)
	}

	if err := k.list(ctx, sub+"/providers/Microsoft.Network/networkSecurityGroups?api-version="+apiNet, func(v map[string]any) error {
		id, _ := v["id"].(string)
		loc, _ := v["location"].(string)
		name, _ := v["name"].(string)
		p := props(v)
		g := model.SecurityGroup{Ref: k.ref(id, name, loc), Kind: model.GroupNSG}
		if subs, ok := p["subnets"].([]any); ok {
			for _, s := range subs {
				sm, _ := s.(map[string]any)
				if sid, _ := sm["id"].(string); sid != "" {
					g.Subnets = append(g.Subnets, sid)
					if g.VPCID == "" {
						g.VPCID = vnetOf(sid)
					}
				}
			}
		}
		for _, key := range []string{"securityRules", "defaultSecurityRules"} {
			rs, _ := p[key].([]any)
			for _, r := range rs {
				rm, _ := r.(map[string]any)
				g.Rules = append(g.Rules, nsgRule(rm, key == "defaultSecurityRules"))
			}
		}
		if _, ok := p["defaultSecurityRules"]; !ok {
			g.Rules = append(g.Rules, DefaultNSGRules()...)
		}
		sort.SliceStable(g.Rules, func(i, j int) bool { return g.Rules[i].Priority < g.Rules[j].Priority })
		e.SecurityGroups = append(e.SecurityGroups, g)
		return nil
	}); err != nil {
		skip("list network security groups", err)
	}
}

// nsgRule turns one Azure security rule into a filter rule. For an inbound
// rule the source is the peer and the destination is local; outbound, the
// other way round.
func nsgRule(rm map[string]any, isDefault bool) model.FilterRule {
	p := props(rm)
	name, _ := rm["name"].(string)
	inbound := strings.EqualFold(str(p, "direction"), "Inbound")
	prio, _ := p["priority"].(float64)
	r := model.FilterRule{Inbound: inbound, Allow: strings.EqualFold(str(p, "access"), "Allow"), Priority: int(prio),
		Protocol: azProto(str(p, "protocol")), Default: isDefault, Name: name}
	src := append(strs(p["sourceAddressPrefix"]), strs(p["sourceAddressPrefixes"])...)
	dst := append(strs(p["destinationAddressPrefix"]), strs(p["destinationAddressPrefixes"])...)
	srcASG, dstASG := asgIDs(p["sourceApplicationSecurityGroups"]), asgIDs(p["destinationApplicationSecurityGroups"])
	if inbound {
		r.Peers, r.Groups, r.Locals, r.LocalGroups = src, srcASG, dst, dstASG
	} else {
		r.Peers, r.Groups, r.Locals, r.LocalGroups = dst, dstASG, src, srcASG
	}
	for _, pr := range append(strs(p["destinationPortRange"]), strs(p["destinationPortRanges"])...) {
		if pr == "*" {
			r.Ports = nil
			break
		}
		if rg, ok := parseRange(pr); ok {
			r.Ports = append(r.Ports, rg)
		}
	}
	for _, sp := range append(strs(p["sourcePortRange"]), strs(p["sourcePortRanges"])...) {
		if sp != "*" && sp != "0-65535" {
			r.SourcePorts = true
		}
	}
	return r
}

func asgIDs(v any) []string {
	var out []string
	if l, ok := v.([]any); ok {
		for _, a := range l {
			am, _ := a.(map[string]any)
			if id, _ := am["id"].(string); id != "" {
				out = append(out, id)
			}
		}
	}
	return out
}

func azProto(p string) string {
	switch strings.ToLower(p) {
	case "*", "":
		return "all"
	case "tcp", "udp", "icmp":
		return strings.ToLower(p)
	}
	return strings.ToLower(p) // esp, ah: never match a tcp, udp or icmp flow
}

func parseRange(s string) (model.PortRange, bool) {
	s = strings.TrimSpace(s)
	a, b, found := strings.Cut(s, "-")
	from, err := strconv.Atoi(a)
	if err != nil {
		return model.PortRange{}, false
	}
	to := from
	if found {
		if to, err = strconv.Atoi(b); err != nil {
			return model.PortRange{}, false
		}
	}
	return model.PortRange{From: from, To: to}, true
}

// DefaultNSGRules are the rules every Azure network security group ends with.
func DefaultNSGRules() []model.FilterRule {
	return []model.FilterRule{
		{Inbound: true, Allow: true, Priority: 65000, Protocol: "all", Peers: []string{"VirtualNetwork"}, Locals: []string{"VirtualNetwork"}, Default: true, Name: "AllowVnetInBound"},
		{Inbound: true, Allow: true, Priority: 65001, Protocol: "all", Peers: []string{"AzureLoadBalancer"}, Locals: []string{"*"}, Default: true, Name: "AllowAzureLoadBalancerInBound"},
		{Inbound: true, Allow: false, Priority: 65500, Protocol: "all", Peers: []string{"*"}, Locals: []string{"*"}, Default: true, Name: "DenyAllInBound"},
		{Inbound: false, Allow: true, Priority: 65000, Protocol: "all", Peers: []string{"VirtualNetwork"}, Locals: []string{"VirtualNetwork"}, Default: true, Name: "AllowVnetOutBound"},
		{Inbound: false, Allow: true, Priority: 65001, Protocol: "all", Peers: []string{"Internet"}, Locals: []string{"*"}, Default: true, Name: "AllowInternetOutBound"},
		{Inbound: false, Allow: false, Priority: 65500, Protocol: "all", Peers: []string{"*"}, Locals: []string{"*"}, Default: true, Name: "DenyAllOutBound"},
	}
}
