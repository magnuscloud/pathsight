package demo

import "github.com/magnuscloud/pathsight/internal/model"

func (b *builder) edge() {
	e := b.e
	// Network Firewall in the hub: endpoints in two of three AZs, no logging.
	e.Firewalls = append(e.Firewalls, model.Firewall{Ref: ref(Hub, Region, "fw-hub-inspection", "fw-hub-inspection"), VPCID: "vpc-inspect01", Status: "READY",
		DeleteProtection: true,
		Endpoints: []model.FirewallEndpoint{
			{AZ: "eu-west-1a", SubnetID: "subnet-insp-fw-a", EndpointID: "vpce-fw-a", Status: "READY"},
			{AZ: "eu-west-1b", SubnetID: "subnet-insp-fw-b", EndpointID: "vpce-fw-b", Status: "READY"},
		},
		Policy: model.FirewallPolicySummary{Name: "hub-inspection-policy", StatelessDefault: []string{"aws:forward_to_sfe"}, StatelessFragment: []string{"aws:forward_to_sfe"},
			StatefulOrder: "STRICT_ORDER", StatefulDefault: []string{"aws:drop_established"}, StatefulRuleGroups: []string{"allow-ntp-dns", "deny-bad-domains"},
			Capacity: 120}})

	// A public ALB in one AZ only, fronted by CloudFront.
	e.LoadBalancers = append(e.LoadBalancers, model.LoadBalancer{Ref: ref(Prod, Region, "app/prod-web/abc123", "prod-web"), Type: "application", Scheme: "internet-facing",
		VPCID: "vpc-prod01", SubnetIDs: []string{"subnet-vpc-prod01-pub-a"}, AZs: []string{"eu-west-1a"}, DNSName: "prod-web-123.eu-west-1.elb.amazonaws.com"})
	e.CloudFront = append(e.CloudFront, model.CloudFrontDistribution{Ref: model.Ref{Provider: model.ProviderAWS, Account: Prod, ID: "E1DEMO"}, Domain: "d111demo.cloudfront.net",
		Aliases: []string{"www.example.com"}, Origins: []string{"prod-web-123.eu-west-1.elb.amazonaws.com"}})
}
