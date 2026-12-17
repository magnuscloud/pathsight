package demo

import "github.com/magnuscloud/pathsight/internal/model"

func (b *builder) dns() {
	e := b.e
	// Shared services hosts the Resolver endpoints. The outbound endpoint has
	// both IPs in one AZ; the inbound endpoint is spread over two.
	e.ResolverEndpoints = append(e.ResolverEndpoints,
		model.ResolverEndpoint{Ref: ref(Shared, Region, "rslvr-in-1", "inbound"), Direction: "inbound", VPCID: "vpc-shared01", Status: "OPERATIONAL",
			IPs: []string{"10.50.0.10", "10.50.1.10"}, SubnetIDs: []string{"subnet-vpc-shared01-a", "subnet-vpc-shared01-b"}},
		model.ResolverEndpoint{Ref: ref(Shared, Region, "rslvr-out-1", "outbound"), Direction: "outbound", VPCID: "vpc-shared01", Status: "OPERATIONAL",
			IPs: []string{"10.50.0.20", "10.50.0.21"}, SubnetIDs: []string{"subnet-vpc-shared01-a", "subnet-vpc-shared01-a"}})
	e.ResolverRules = append(e.ResolverRules,
		model.ResolverRule{Ref: ref(Shared, Region, "rslvr-rr-corp", "forward-corp"), Domain: "corp.example.com", Type: "forward", Targets: []string{"10.0.0.53", "10.0.0.54"},
			EndpointID: "rslvr-out-1", Owner: Shared, Shared: true},
		model.ResolverRule{Ref: ref(Shared, Region, "rslvr-rr-dc", "forward-dc"), Domain: "dc.example.com", Type: "forward", Targets: []string{"10.1.0.53"},
			EndpointID: "rslvr-out-1", Owner: Shared, Shared: true})
	// Associated with prod, data and shared services; not with non-prod or sandbox.
	for _, v := range []string{"vpc-prod01", "vpc-data01", "vpc-shared01"} {
		for _, r := range []string{"rslvr-rr-corp", "rslvr-rr-dc"} {
			e.RuleAssocs = append(e.RuleAssocs, model.ResolverRuleAssociation{Ref: ref(Shared, Region, "rslvr-rrassoc-"+r+"-"+v, ""), RuleID: r, VPCID: v, Status: "COMPLETE"})
		}
	}
	e.DNSFirewall = append(e.DNSFirewall, model.DNSFirewallAssociation{Ref: ref(Prod, Region, "rslvr-frgassoc-prod", "prod-dns-firewall"), RuleGroupID: "rslvr-frg-1", VPCID: "vpc-prod01", Priority: 100, Status: "COMPLETE"})

	e.HostedZones = append(e.HostedZones,
		model.HostedZone{Ref: model.Ref{Provider: model.ProviderAWS, Account: Prod, ID: "Z0PUBLIC", Name: "example.com."}, Domain: "example.com", Records: 6,
			RecordSets: []model.DNSRecord{
				{Name: "www.example.com", Type: "A", Alias: "d111demo.cloudfront.net"},
				{Name: "app.example.com", Type: "A", Alias: "prod-web-123.eu-west-1.elb.amazonaws.com"}}},
		model.HostedZone{Ref: model.Ref{Provider: model.ProviderAWS, Account: Prod, ID: "Z0PRIVPROD", Name: "prod.internal.example.com."}, Domain: "prod.internal.example.com", Private: true, Records: 4,
			VPCs:       []model.ZoneVPC{{VPCID: "vpc-prod01", Region: Region}},
			RecordSets: []model.DNSRecord{{Name: "db.prod.internal.example.com", Type: "CNAME", Values: []string{"prod-db.cluster.eu-west-1.rds.amazonaws.com"}}}},
		// The same domain as a forward rule: the rule wins, which surprises people.
		model.HostedZone{Ref: model.Ref{Provider: model.ProviderAWS, Account: Shared, ID: "Z0PRIVCORP", Name: "corp.example.com."}, Domain: "corp.example.com", Private: true, Records: 3,
			VPCs:       []model.ZoneVPC{{VPCID: "vpc-shared01", Region: Region}},
			RecordSets: []model.DNSRecord{{Name: "tools.corp.example.com", Type: "A", Values: []string{"10.50.2.20"}}}},
		// A parent zone on the same network as prod.internal.example.com:
		// its records under prod.internal.example.com are never used there.
		model.HostedZone{Ref: model.Ref{Provider: model.ProviderAWS, Account: Shared, ID: "Z0PRIVINT", Name: "internal.example.com."}, Domain: "internal.example.com", Private: true, Records: 5,
			VPCs: []model.ZoneVPC{{VPCID: "vpc-prod01", Region: Region}, {VPCID: "vpc-shared01", Region: Region}},
			RecordSets: []model.DNSRecord{{Name: "ldap.internal.example.com", Type: "A", Values: []string{"10.50.0.53"}},
				{Name: "db.prod.internal.example.com", Type: "A", Values: []string{"10.21.0.99"}}}},
		// Left over under the old naming, empty, and not on the hub.
		model.HostedZone{Ref: model.Ref{Provider: model.ProviderAWS, Account: NonProd, ID: "Z0PRIVLEGACY", Name: "nonprod.legacy.example.net."}, Domain: "nonprod.legacy.example.net", Private: true, Records: 2,
			VPCs: []model.ZoneVPC{{VPCID: "vpc-nonprod01", Region: Region}}},
		// Outside the expected domains.
		model.HostedZone{Ref: model.Ref{Provider: model.ProviderAWS, Account: Prod, ID: "Z0PRIVAPPS", Name: "apps.example.org."}, Domain: "apps.example.org", Private: true, Records: 3,
			VPCs:       []model.ZoneVPC{{VPCID: "vpc-prod01", Region: Region}, {VPCID: "vpc-shared01", Region: Region}},
			RecordSets: []model.DNSRecord{{Name: "portal.apps.example.org", Type: "A", Values: []string{"10.20.0.30"}}}})
}
