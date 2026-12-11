package collect

import (
	"context"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/route53"
	r53types "github.com/aws/aws-sdk-go-v2/service/route53/types"
	"github.com/aws/aws-sdk-go-v2/service/route53resolver"
	rtypes "github.com/aws/aws-sdk-go-v2/service/route53resolver/types"

	"github.com/magnuscloud/pathsight/internal/model"
)

// maxRecordsPerZone bounds memory and snapshot size; a zone with more records
// is noted as partially read, never silently truncated.
const maxRecordsPerZone = 5000

// hostedZones reads Route 53 zones and records (a global service; once per account).
func (s *scope) hostedZones(ctx context.Context, api R53API) {
	p := route53.NewListHostedZonesPaginator(api, &route53.ListHostedZonesInput{})
	for p.HasMorePages() {
		out, err := p.NextPage(ctx)
		if err != nil {
			s.skip("route53", "ListHostedZones", err)
			return
		}
		for _, z := range out.HostedZones {
			id := strings.TrimPrefix(aws.ToString(z.Id), "/hostedzone/")
			m := model.HostedZone{Ref: model.Ref{Provider: model.ProviderAWS, Account: s.account, ID: id, Name: aws.ToString(z.Name)},
				Domain: strings.TrimSuffix(strings.ToLower(aws.ToString(z.Name)), "."), Records: aws.ToInt64(z.ResourceRecordSetCount)}
			if z.Config != nil {
				m.Private = z.Config.PrivateZone
			}
			if m.Private {
				if g, err := api.GetHostedZone(ctx, &route53.GetHostedZoneInput{Id: aws.String(id)}); err != nil {
					s.skip("route53", "GetHostedZone", err)
				} else {
					for _, v := range g.VPCs {
						m.VPCs = append(m.VPCs, model.ZoneVPC{VPCID: aws.ToString(v.VPCId), Region: string(v.VPCRegion)})
					}
				}
			}
			rp := route53.NewListResourceRecordSetsPaginator(api, &route53.ListResourceRecordSetsInput{HostedZoneId: aws.String(id)})
		records:
			for rp.HasMorePages() {
				ro, err := rp.NextPage(ctx)
				if err != nil {
					s.skip("route53", "ListResourceRecordSets", err)
					break
				}
				for _, r := range ro.ResourceRecordSets {
					if len(m.RecordSets) >= maxRecordsPerZone {
						s.skip("route53", "ListResourceRecordSets", errTruncatedZone(m.Domain))
						break records
					}
					m.RecordSets = append(m.RecordSets, dnsRecord(r))
				}
			}
			s.est.HostedZones = append(s.est.HostedZones, m)
		}
	}
}

type errTruncatedZone string

func (e errTruncatedZone) Error() string {
	return "zone " + string(e) + " has more than 5000 records: only the first 5000 were read"
}

func dnsRecord(r r53types.ResourceRecordSet) model.DNSRecord {
	m := model.DNSRecord{Name: strings.TrimSuffix(strings.ToLower(aws.ToString(r.Name)), "."), Type: string(r.Type)}
	for _, v := range r.ResourceRecords {
		m.Values = append(m.Values, aws.ToString(v.Value))
	}
	if r.AliasTarget != nil {
		m.Alias = aws.ToString(r.AliasTarget.DNSName)
	}
	return m
}

// resolver reads Route 53 Resolver endpoints, rules, rule associations (and
// which rules are shared) and DNS Firewall associations.
func (s *scope) resolver(ctx context.Context, api ResolverAPI) {
	eps := route53resolver.NewListResolverEndpointsPaginator(api, &route53resolver.ListResolverEndpointsInput{})
	for eps.HasMorePages() {
		out, err := eps.NextPage(ctx)
		if err != nil {
			s.skip("route53resolver", "ListResolverEndpoints", err)
			break
		}
		for _, e := range out.ResolverEndpoints {
			id := aws.ToString(e.Id)
			m := model.ResolverEndpoint{Ref: s.ref(id, aws.ToString(e.Name)), VPCID: aws.ToString(e.HostVPCId), Status: string(e.Status),
				Direction: strings.ToLower(strings.TrimSuffix(string(e.Direction), "BOUND"))}
			ips := route53resolver.NewListResolverEndpointIpAddressesPaginator(api, &route53resolver.ListResolverEndpointIpAddressesInput{ResolverEndpointId: aws.String(id)})
			for ips.HasMorePages() {
				io, err := ips.NextPage(ctx)
				if err != nil {
					s.skip("route53resolver", "ListResolverEndpointIpAddresses", err)
					break
				}
				for _, ip := range io.IpAddresses {
					m.IPs = append(m.IPs, aws.ToString(ip.Ip))
					m.SubnetIDs = append(m.SubnetIDs, aws.ToString(ip.SubnetId))
				}
			}
			s.est.ResolverEndpoints = append(s.est.ResolverEndpoints, m)
		}
	}

	rules := route53resolver.NewListResolverRulesPaginator(api, &route53resolver.ListResolverRulesInput{})
	for rules.HasMorePages() {
		out, err := rules.NextPage(ctx)
		if err != nil {
			s.skip("route53resolver", "ListResolverRules", err)
			break
		}
		for _, r := range out.ResolverRules {
			m := model.ResolverRule{Ref: s.ref(aws.ToString(r.Id), aws.ToString(r.Name)), Domain: strings.TrimSuffix(strings.ToLower(aws.ToString(r.DomainName)), "."),
				Type: strings.ToLower(string(r.RuleType)), EndpointID: aws.ToString(r.ResolverEndpointId), Owner: aws.ToString(r.OwnerId),
				Shared: r.ShareStatus == rtypes.ShareStatusSharedByMe || r.ShareStatus == rtypes.ShareStatusSharedWithMe}
			for _, t := range r.TargetIps {
				ip := aws.ToString(t.Ip)
				if ip == "" {
					ip = aws.ToString(t.Ipv6)
				}
				m.Targets = append(m.Targets, ip)
			}
			s.est.ResolverRules = append(s.est.ResolverRules, m)
		}
	}

	as := route53resolver.NewListResolverRuleAssociationsPaginator(api, &route53resolver.ListResolverRuleAssociationsInput{})
	for as.HasMorePages() {
		out, err := as.NextPage(ctx)
		if err != nil {
			s.skip("route53resolver", "ListResolverRuleAssociations", err)
			break
		}
		for _, a := range out.ResolverRuleAssociations {
			s.est.RuleAssocs = append(s.est.RuleAssocs, model.ResolverRuleAssociation{Ref: s.ref(aws.ToString(a.Id), aws.ToString(a.Name)),
				RuleID: aws.ToString(a.ResolverRuleId), VPCID: aws.ToString(a.VPCId), Status: string(a.Status)})
		}
	}

	fw := route53resolver.NewListFirewallRuleGroupAssociationsPaginator(api, &route53resolver.ListFirewallRuleGroupAssociationsInput{})
	for fw.HasMorePages() {
		out, err := fw.NextPage(ctx)
		if err != nil {
			s.skip("route53resolver", "ListFirewallRuleGroupAssociations", err)
			break
		}
		for _, a := range out.FirewallRuleGroupAssociations {
			s.est.DNSFirewall = append(s.est.DNSFirewall, model.DNSFirewallAssociation{Ref: s.ref(aws.ToString(a.Id), aws.ToString(a.Name)),
				RuleGroupID: aws.ToString(a.FirewallRuleGroupId), VPCID: aws.ToString(a.VpcId), Priority: aws.ToInt32(a.Priority), Status: string(a.Status)})
		}
	}
}
