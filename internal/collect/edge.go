package collect

import (
	"context"
	"sort"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudfront"
	"github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	"github.com/aws/aws-sdk-go-v2/service/networkfirewall"
	"github.com/aws/aws-sdk-go-v2/service/ram"
	ramtypes "github.com/aws/aws-sdk-go-v2/service/ram/types"

	"github.com/magnuscloud/pathsight/internal/model"
)

// firewalls reads AWS Network Firewall: endpoints per AZ, a one-page policy
// summary, and where logs go. Rule-level evaluation is after the MVP.
func (s *scope) firewalls(ctx context.Context, api NFWAPI) {
	p := networkfirewall.NewListFirewallsPaginator(api, &networkfirewall.ListFirewallsInput{})
	for p.HasMorePages() {
		out, err := p.NextPage(ctx)
		if err != nil {
			s.skip("network-firewall", "ListFirewalls", err)
			return
		}
		for _, f := range out.Firewalls {
			d, err := api.DescribeFirewall(ctx, &networkfirewall.DescribeFirewallInput{FirewallArn: f.FirewallArn})
			if err != nil {
				s.skip("network-firewall", "DescribeFirewall", err)
				continue
			}
			fw := d.Firewall
			if fw == nil {
				continue
			}
			m := model.Firewall{Ref: s.ref(aws.ToString(fw.FirewallName), aws.ToString(fw.FirewallName)), VPCID: aws.ToString(fw.VpcId),
				DeleteProtection: fw.DeleteProtection}
			if st := d.FirewallStatus; st != nil {
				m.Status = string(st.Status)
				for az, sync := range st.SyncStates {
					if sync.Attachment == nil {
						continue
					}
					m.Endpoints = append(m.Endpoints, model.FirewallEndpoint{AZ: az, SubnetID: aws.ToString(sync.Attachment.SubnetId),
						EndpointID: aws.ToString(sync.Attachment.EndpointId), Status: string(sync.Attachment.Status)})
				}
				sort.Slice(m.Endpoints, func(i, j int) bool { return m.Endpoints[i].AZ < m.Endpoints[j].AZ })
			}
			m.Policy = s.firewallPolicy(ctx, api, fw.FirewallPolicyArn)
			if lg, err := api.DescribeLoggingConfiguration(ctx, &networkfirewall.DescribeLoggingConfigurationInput{FirewallArn: f.FirewallArn}); err != nil {
				s.skip("network-firewall", "DescribeLoggingConfiguration", err)
			} else if lg.LoggingConfiguration != nil {
				for _, c := range lg.LoggingConfiguration.LogDestinationConfigs {
					m.LogDestinations = append(m.LogDestinations, string(c.LogType)+":"+string(c.LogDestinationType))
				}
			}
			s.est.Firewalls = append(s.est.Firewalls, m)
		}
	}
}

func (s *scope) firewallPolicy(ctx context.Context, api NFWAPI, arn *string) model.FirewallPolicySummary {
	var m model.FirewallPolicySummary
	if arn == nil {
		return m
	}
	out, err := api.DescribeFirewallPolicy(ctx, &networkfirewall.DescribeFirewallPolicyInput{FirewallPolicyArn: arn})
	if err != nil {
		s.skip("network-firewall", "DescribeFirewallPolicy", err)
		return m
	}
	if r := out.FirewallPolicyResponse; r != nil {
		m.Name, m.ARN = aws.ToString(r.FirewallPolicyName), aws.ToString(r.FirewallPolicyArn)
		m.Capacity = aws.ToInt32(r.ConsumedStatefulRuleCapacity) + aws.ToInt32(r.ConsumedStatelessRuleCapacity)
	}
	if r := out.FirewallPolicyResponse; r != nil && r.LastModifiedTime != nil {
		m.UpdatedAt = r.LastModifiedTime.UTC()
	}
	if p := out.FirewallPolicy; p != nil {
		m.StatelessDefault, m.StatelessFragment, m.StatefulDefault = p.StatelessDefaultActions, p.StatelessFragmentDefaultActions, p.StatefulDefaultActions
		if p.StatefulEngineOptions != nil {
			m.StatefulOrder = string(p.StatefulEngineOptions.RuleOrder)
		}
		for _, g := range p.StatefulRuleGroupReferences {
			m.StatefulRuleGroups = append(m.StatefulRuleGroups, arnName(aws.ToString(g.ResourceArn)))
			m.Groups = append(m.Groups, model.PolicyGroupRef{Name: arnName(aws.ToString(g.ResourceArn)), ID: aws.ToString(g.ResourceArn),
				Kind: "stateful", Priority: int(aws.ToInt32(g.Priority))})
			s.ruleGroup(ctx, api, aws.ToString(g.ResourceArn), "stateful")
		}
		for _, g := range p.StatelessRuleGroupReferences {
			m.StatelessRuleGroups = append(m.StatelessRuleGroups, arnName(aws.ToString(g.ResourceArn)))
			m.Groups = append(m.Groups, model.PolicyGroupRef{Name: arnName(aws.ToString(g.ResourceArn)), ID: aws.ToString(g.ResourceArn),
				Kind: "stateless", Priority: int(aws.ToInt32(g.Priority))})
			s.ruleGroup(ctx, api, aws.ToString(g.ResourceArn), "stateless")
		}
		if pv := p.PolicyVariables; pv != nil && len(pv.RuleVariables) > 0 {
			m.Variables = map[string][]string{}
			for k, v := range pv.RuleVariables {
				m.Variables[k] = v.Definition
			}
		}
		m.Empty = len(p.StatefulRuleGroupReferences) == 0 && len(p.StatelessRuleGroupReferences) == 0
	}
	return m
}

func arnName(arn string) string {
	if i := strings.LastIndex(arn, "/"); i >= 0 {
		return arn[i+1:]
	}
	return arn
}

// loadBalancers reads ALB, NLB and GWLB placement (VPC, subnets, AZs, scheme).
func (s *scope) loadBalancers(ctx context.Context, api ELBAPI) {
	p := elasticloadbalancingv2.NewDescribeLoadBalancersPaginator(api, &elasticloadbalancingv2.DescribeLoadBalancersInput{})
	for p.HasMorePages() {
		out, err := p.NextPage(ctx)
		if err != nil {
			s.skip("elbv2", "DescribeLoadBalancers", err)
			return
		}
		for _, lb := range out.LoadBalancers {
			m := model.LoadBalancer{Ref: s.ref(arnName(aws.ToString(lb.LoadBalancerArn)), aws.ToString(lb.LoadBalancerName)),
				Type: string(lb.Type), Scheme: string(lb.Scheme), VPCID: aws.ToString(lb.VpcId), DNSName: aws.ToString(lb.DNSName)}
			for _, az := range lb.AvailabilityZones {
				m.SubnetIDs = append(m.SubnetIDs, aws.ToString(az.SubnetId))
				m.AZs = append(m.AZs, aws.ToString(az.ZoneName))
			}
			s.est.LoadBalancers = append(s.est.LoadBalancers, m)
		}
	}
}

// cloudFront reads distributions (a global service; call it once per account).
func (s *scope) cloudFront(ctx context.Context, api CFAPI) {
	var marker *string
	for {
		out, err := api.ListDistributions(ctx, &cloudfront.ListDistributionsInput{Marker: marker})
		if err != nil {
			s.skip("cloudfront", "ListDistributions", err)
			return
		}
		if out.DistributionList == nil {
			return
		}
		for _, d := range out.DistributionList.Items {
			m := model.CloudFrontDistribution{Ref: model.Ref{Provider: model.ProviderAWS, Account: s.account, ID: aws.ToString(d.Id)}, Domain: aws.ToString(d.DomainName)}
			if d.Aliases != nil {
				m.Aliases = d.Aliases.Items
			}
			if d.Origins != nil {
				for _, o := range d.Origins.Items {
					m.Origins = append(m.Origins, aws.ToString(o.DomainName))
				}
			}
			s.est.CloudFront = append(s.est.CloudFront, m)
		}
		if !aws.ToBool(out.DistributionList.IsTruncated) {
			return
		}
		marker = out.DistributionList.NextMarker
	}
}

// ramShares reads the resource shares this account owns that carry network
// resources: Transit Gateways, Resolver rules, prefix lists and subnets.
func (s *scope) ramShares(ctx context.Context, api RAMAPI) {
	p := ram.NewGetResourceSharesPaginator(api, &ram.GetResourceSharesInput{ResourceOwner: ramtypes.ResourceOwnerSelf})
	for p.HasMorePages() {
		out, err := p.NextPage(ctx)
		if err != nil {
			s.skip("ram", "GetResourceShares", err)
			return
		}
		for _, sh := range out.ResourceShares {
			if sh.Status == ramtypes.ResourceShareStatusDeleted {
				continue
			}
			arn := aws.ToString(sh.ResourceShareArn)
			m := model.RAMShare{Ref: s.ref(arnName(arn), aws.ToString(sh.Name)), OwnerAccount: aws.ToString(sh.OwningAccountId),
				Status: string(sh.Status), AllowExternal: aws.ToBool(sh.AllowExternalPrincipals)}
			rp := ram.NewListResourcesPaginator(api, &ram.ListResourcesInput{ResourceOwner: ramtypes.ResourceOwnerSelf, ResourceShareArns: []string{arn}})
			for rp.HasMorePages() {
				ro, err := rp.NextPage(ctx)
				if err != nil {
					s.skip("ram", "ListResources", err)
					break
				}
				for _, r := range ro.Resources {
					m.ResourceARNs = append(m.ResourceARNs, aws.ToString(r.Arn))
					m.ResourceType = aws.ToString(r.Type)
				}
			}
			pp := ram.NewListPrincipalsPaginator(api, &ram.ListPrincipalsInput{ResourceOwner: ramtypes.ResourceOwnerSelf, ResourceShareArns: []string{arn}})
			for pp.HasMorePages() {
				po, err := pp.NextPage(ctx)
				if err != nil {
					s.skip("ram", "ListPrincipals", err)
					break
				}
				for _, pr := range po.Principals {
					m.Principals = append(m.Principals, aws.ToString(pr.Id))
				}
			}
			if isNetworkShare(m.ResourceType) {
				s.est.RAMShares = append(s.est.RAMShares, m)
			}
		}
	}
}

func isNetworkShare(t string) bool {
	switch t {
	case "ec2:TransitGateway", "route53resolver:ResolverRule", "ec2:PrefixList", "ec2:Subnet", "route53resolver:FirewallRuleGroup":
		return true
	}
	return false
}
