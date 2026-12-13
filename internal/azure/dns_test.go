package azure

import (
	"strings"
	"testing"
)

func TestCollectPrivateDNSAndResolver(t *testing.T) {
	list := "/subscriptions/sub-1/providers/Microsoft.Network/"
	zone := rg + "privateDnsZones/corp.internal"
	res := rg + "dnsResolvers/dnsr-hub"
	rs := rg + "dnsForwardingRulesets/rs-onprem"
	hub := rg + "virtualNetworks/vnet-hub"
	spoke := rg + "virtualNetworks/vnet-spoke"
	e := collectWith(t, map[string]string{
		list + "privateDnsZones": `{"value":[{"id":"` + zone + `","name":"corp.internal","location":"global","properties":{"numberOfRecordSets":4}}]}`,
		zone + "/virtualNetworkLinks": `{"value":[{"properties":{"virtualNetwork":{"id":"` + hub + `"},"registrationEnabled":true}},
			{"properties":{"virtualNetwork":{"id":"` + spoke + `"},"registrationEnabled":false}}]}`,
		zone + "/ALL": `{"value":[{"name":"@","type":"Microsoft.Network/privateDnsZones/SOA","properties":{}},
			{"name":"app","type":"Microsoft.Network/privateDnsZones/A","properties":{"aRecords":[{"ipv4Address":"10.1.0.5"}]}},
			{"name":"www","type":"Microsoft.Network/privateDnsZones/CNAME","properties":{"cnameRecord":{"cname":"app.corp.internal."}}}]}`,
		list + "dnsResolvers": `{"value":[{"id":"` + res + `","name":"dnsr-hub","location":"westeurope","properties":{"virtualNetwork":{"id":"` + hub + `"}}}]}`,
		res + "/inboundEndpoints": `{"value":[{"id":"` + res + `/inboundEndpoints/in","name":"in","properties":{"provisioningState":"Succeeded",
			"ipConfigurations":[{"privateIpAddress":"10.0.3.4","subnet":{"id":"` + hub + `/subnets/snet-in"}}]}}]}`,
		res + "/outboundEndpoints":     `{"value":[{"id":"` + res + `/outboundEndpoints/out","name":"out","properties":{"provisioningState":"Succeeded","subnet":{"id":"` + hub + `/subnets/snet-out"}}}]}`,
		list + "dnsForwardingRulesets": `{"value":[{"id":"` + rs + `","name":"rs-onprem","location":"westeurope","properties":{"dnsResolverOutboundEndpoints":[{"id":"` + res + `/outboundEndpoints/out"}]}}]}`,
		rs + "/forwardingRules": `{"value":[{"id":"` + rs + `/forwardingRules/corp","name":"corp","properties":{"domainName":"corp.example.com.","forwardingRuleState":"Enabled",
			"targetDnsServers":[{"ipAddress":"10.0.0.53","port":53},{"ipAddress":"10.0.0.54","port":5353}]}},
			{"id":"` + rs + `/forwardingRules/old","name":"old","properties":{"domainName":"old.example.com.","forwardingRuleState":"Disabled","targetDnsServers":[]}}]}`,
		rs + "/virtualNetworkLinks": `{"value":[{"id":"` + rs + `/virtualNetworkLinks/hub","name":"hub","properties":{"virtualNetwork":{"id":"` + hub + `"}}}]}`,
	}, nil)
	if len(e.HostedZones) != 1 {
		t.Fatalf("zones: %+v", e.HostedZones)
	}
	z := e.HostedZones[0]
	if !z.Private || z.Domain != "corp.internal" || len(z.VPCs) != 2 || len(z.AutoRegistration) != 1 || len(z.RecordSets) != 2 {
		t.Errorf("zone: %+v", z)
	}
	if z.RecordSets[0].Name != "app.corp.internal" || z.RecordSets[0].Values[0] != "10.1.0.5" || z.RecordSets[1].Values[0] != "app.corp.internal" {
		t.Errorf("records: %+v", z.RecordSets)
	}
	if len(e.ResolverEndpoints) != 2 || e.ResolverEndpoints[0].IPs[0] != "10.0.3.4" || e.ResolverEndpoints[1].Direction != "outbound" || e.ResolverEndpoints[1].VPCID != hub {
		t.Errorf("endpoints: %+v", e.ResolverEndpoints)
	}
	if len(e.ResolverRules) != 1 || e.ResolverRules[0].Domain != "corp.example.com" || strings.Join(e.ResolverRules[0].Targets, ",") != "10.0.0.53,10.0.0.54:5353" ||
		!strings.HasSuffix(e.ResolverRules[0].EndpointID, "/out") {
		t.Errorf("rules: %+v", e.ResolverRules)
	}
	if len(e.RuleAssocs) != 1 || e.RuleAssocs[0].VPCID != hub {
		t.Errorf("rule links: %+v", e.RuleAssocs)
	}
}
