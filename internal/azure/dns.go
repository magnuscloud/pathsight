package azure

import (
	"context"
	"fmt"
	"strings"

	"github.com/magnuscloud/pathsight/internal/model"
)

// Milestone 4: Azure Private DNS and DNS Private Resolver, GET only.
//
//   - Private DNS zones become private hosted zones; their virtual network
//     links become the zone's VPCs, and their record sets (A, AAAA, CNAME) are
//     kept so names can be resolved.
//   - A DNS Private Resolver's inbound and outbound endpoints become resolver
//     endpoints in the resolver's VNet.
//   - A DNS forwarding ruleset's rules become forward resolver rules on its
//     first outbound endpoint, and each VNet link becomes an association of
//     every rule in the ruleset with that VNet.
const (
	apiPrivateDNS = "2020-06-01"
	apiResolver   = "2022-07-01"
)

func (k *Collector) dns(ctx context.Context, e *model.Estate, skip func(string, error)) {
	sub := "/subscriptions/" + k.Subscription + "/providers/Microsoft.Network/"

	// Private DNS zones.
	if err := k.list(ctx, sub+"privateDnsZones?api-version="+apiPrivateDNS, func(v map[string]any) error {
		id, _ := v["id"].(string)
		name := strings.TrimSuffix(str(v, "name"), ".")
		p := props(v)
		z := model.HostedZone{Ref: k.ref(id, name, "global"), Domain: name, Private: true, Records: int64Of(p, "numberOfRecordSets")}
		if err := k.list(ctx, id+"/virtualNetworkLinks?api-version="+apiPrivateDNS, func(l map[string]any) error {
			if vn := idOf(props(l), "virtualNetwork"); vn != "" {
				z.VPCs = append(z.VPCs, model.ZoneVPC{VPCID: vn, Account: subscriptionOf(vn)})
				if boolOf(props(l), "registrationEnabled") {
					z.AutoRegistration = append(z.AutoRegistration, vn)
				}
			}
			return nil
		}); err != nil {
			skip("list virtual network links of private DNS zone "+name, err)
		}
		if err := k.list(ctx, id+"/ALL?api-version="+apiPrivateDNS, func(r map[string]any) error {
			if rec, ok := recordSet(name, r); ok {
				z.RecordSets = append(z.RecordSets, rec)
				z.Names = append(z.Names, rec.Name)
			}
			return nil
		}); err != nil {
			skip("list record sets of private DNS zone "+name, err)
		}
		e.HostedZones = append(e.HostedZones, z)
		return nil
	}); err != nil {
		skip("list private DNS zones", err)
	}

	// DNS Private Resolvers and their endpoints.
	if err := k.list(ctx, sub+"dnsResolvers?api-version="+apiResolver, func(v map[string]any) error {
		id, _ := v["id"].(string)
		loc, _ := v["location"].(string)
		vnet := idOf(props(v), "virtualNetwork")
		if err := k.list(ctx, id+"/inboundEndpoints?api-version="+apiResolver, func(ep map[string]any) error {
			ep2 := model.ResolverEndpoint{Ref: k.ref(str(ep, "id"), str(ep, "name"), loc), Direction: "inbound", VPCID: vnet,
				Status: str(props(ep), "provisioningState")}
			if cfgs, ok := props(ep)["ipConfigurations"].([]any); ok {
				for _, c := range cfgs {
					cm, _ := c.(map[string]any)
					if ip := str(cm, "privateIpAddress"); ip != "" {
						ep2.IPs = append(ep2.IPs, ip)
					}
					if sn := idOf(cm, "subnet"); sn != "" {
						ep2.SubnetIDs = append(ep2.SubnetIDs, sn)
					}
				}
			}
			e.ResolverEndpoints = append(e.ResolverEndpoints, ep2)
			return nil
		}); err != nil {
			skip("list inbound endpoints of DNS resolver "+lastSegment(id), err)
		}
		if err := k.list(ctx, id+"/outboundEndpoints?api-version="+apiResolver, func(ep map[string]any) error {
			ep2 := model.ResolverEndpoint{Ref: k.ref(str(ep, "id"), str(ep, "name"), loc), Direction: "outbound", VPCID: vnet,
				Status: str(props(ep), "provisioningState")}
			if sn := idOf(props(ep), "subnet"); sn != "" {
				ep2.SubnetIDs = append(ep2.SubnetIDs, sn)
			}
			e.ResolverEndpoints = append(e.ResolverEndpoints, ep2)
			return nil
		}); err != nil {
			skip("list outbound endpoints of DNS resolver "+lastSegment(id), err)
		}
		return nil
	}); err != nil {
		skip("list DNS private resolvers", err)
	}

	// DNS forwarding rulesets, their rules and VNet links.
	if err := k.list(ctx, sub+"dnsForwardingRulesets?api-version="+apiResolver, func(v map[string]any) error {
		id, _ := v["id"].(string)
		loc, _ := v["location"].(string)
		var outbound string
		if eps, ok := props(v)["dnsResolverOutboundEndpoints"].([]any); ok && len(eps) > 0 {
			m, _ := eps[0].(map[string]any)
			outbound = str(m, "id")
		}
		var rules []string
		if err := k.list(ctx, id+"/forwardingRules?api-version="+apiResolver, func(r map[string]any) error {
			p := props(r)
			if strings.EqualFold(str(p, "forwardingRuleState"), "Disabled") {
				return nil
			}
			rule := model.ResolverRule{Ref: k.ref(str(r, "id"), str(r, "name"), loc), Domain: strings.TrimSuffix(str(p, "domainName"), "."),
				Type: "forward", EndpointID: outbound, Owner: k.Subscription}
			if ts, ok := p["targetDnsServers"].([]any); ok {
				for _, t := range ts {
					tm, _ := t.(map[string]any)
					ip := str(tm, "ipAddress")
					if port := int64Of(tm, "port"); port != 0 && port != 53 {
						ip = fmt.Sprintf("%s:%d", ip, port)
					}
					if ip != "" {
						rule.Targets = append(rule.Targets, ip)
					}
				}
			}
			rules = append(rules, rule.ID)
			e.ResolverRules = append(e.ResolverRules, rule)
			return nil
		}); err != nil {
			skip("list forwarding rules of ruleset "+lastSegment(id), err)
		}
		if err := k.list(ctx, id+"/virtualNetworkLinks?api-version="+apiResolver, func(l map[string]any) error {
			vn := idOf(props(l), "virtualNetwork")
			for _, r := range rules {
				if vn != "" {
					e.RuleAssocs = append(e.RuleAssocs, model.ResolverRuleAssociation{Ref: k.ref(str(l, "id")+"|"+lastSegment(r), str(l, "name"), loc),
						RuleID: r, VPCID: vn, Status: "COMPLETE"})
				}
			}
			return nil
		}); err != nil {
			skip("list VNet links of ruleset "+lastSegment(id), err)
		}
		return nil
	}); err != nil {
		skip("list DNS forwarding rulesets", err)
	}
}

// recordSet turns a Private DNS record set into a record with its full name.
func recordSet(zone string, r map[string]any) (model.DNSRecord, bool) {
	typ := lastSegment(str(r, "type")) // Microsoft.Network/privateDnsZones/A
	name := str(r, "name")
	full := zone
	if name != "@" && name != "" {
		full = name + "." + zone
	}
	p := props(r)
	rec := model.DNSRecord{Name: full, Type: typ}
	switch typ {
	case "A", "AAAA":
		key, field := "aRecords", "ipv4Address"
		if typ == "AAAA" {
			key, field = "aaaaRecords", "ipv6Address"
		}
		if xs, ok := p[key].([]any); ok {
			for _, x := range xs {
				m, _ := x.(map[string]any)
				if v := str(m, field); v != "" {
					rec.Values = append(rec.Values, v)
				}
			}
		}
	case "CNAME":
		if c := str(p, "cnameRecord", "cname"); c != "" {
			rec.Values = []string{strings.TrimSuffix(c, ".")}
		}
	case "SOA":
		return rec, false
	}
	return rec, true
}
