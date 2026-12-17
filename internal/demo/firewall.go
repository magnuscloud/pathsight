package demo

import (
	"time"

	"github.com/magnuscloud/pathsight/internal/fwrules"
	"github.com/magnuscloud/pathsight/internal/model"
)

func nfwARN(name string) string {
	return "arn:aws:network-firewall:" + Region + ":" + Hub + ":stateful-rulegroup/" + name
}

// firewallRules gives the hub firewall rule groups with flaws worth finding:
// a rule shadowed by a broader one above it, a rule that lets anything reach
// shared services, an opening for nonprod that was withdrawn but is still
// active, and a domain rule group after a drop-all that never decides.
func (b *builder) firewallRules() {
	e := b.e
	updated := e.ScannedAt.Add(-26 * time.Hour).Truncate(time.Minute)
	type grp struct {
		name, rules string
		prio        int
		vars        map[string][]string
	}
	groups := []grp{
		{"allow-ntp-dns", `pass udp $HOME_NET any -> $DNS_SERVERS 53 (msg:"DNS to shared resolvers"; sid:101;)
pass tcp $HOME_NET any -> $DNS_SERVERS 53 (msg:"DNS over TCP to shared resolvers"; sid:102;)
pass udp $HOME_NET any -> any 123 (msg:"NTP"; sid:103;)`, 100, map[string][]string{"DNS_SERVERS": {"10.50.0.0/24"}}},
		{"app-flows", `pass tcp 10.20.0.0/16 any -> 10.21.0.0/16 5432 (msg:"prod app to prod data, postgres"; sid:201;)
pass tcp 10.20.0.0/16 any -> 10.21.0.0/16 443 (msg:"prod app to prod data, https"; sid:202;)
pass tcp 10.30.0.0/16 any -> 10.21.0.0/16 5432 (msg:"nonprod to prod data, postgres"; sid:203;)
pass tcp 10.20.0.0/16 any -> 10.21.0.0/24 5432 (msg:"prod app to reporting replica"; sid:204;)
pass ip $HOME_NET any -> 10.50.0.0/16 any (msg:"anything to shared services"; sid:205;)
pass tcp 10.20.0.0/16 any -> 10.0.0.0/16 [1433,8443] (msg:"prod app to HQ"; sid:206;)`, 200, nil},
		{"egress-web", `pass tls $HOME_NET any -> $EXTERNAL_NET 443 (tls.sni; content:".example.org"; endswith; msg:"package mirrors"; sid:301;)
pass tls $HOME_NET any -> $EXTERNAL_NET 443 (tls.sni; content:"api.example.net"; startswith; endswith; msg:"partner API"; sid:302;)
pass http $HOME_NET any -> $EXTERNAL_NET 80 (http.host; content:"repo.example.org"; startswith; endswith; msg:"OS updates over http"; sid:303;)
drop tls $HOME_NET any -> $EXTERNAL_NET any (msg:"block other TLS egress"; sid:398;)
drop http $HOME_NET any -> $EXTERNAL_NET any (msg:"block other HTTP egress"; sid:399;)`, 300, nil},
	}
	var refs []model.PolicyGroupRef
	for _, g := range groups {
		rg := model.FirewallRuleGroup{Ref: ref(Hub, Region, nfwARN(g.name), g.name), ARN: nfwARN(g.name), Kind: "stateful", Order: "strict",
			Variables: g.vars, UpdatedAt: updated, Capacity: 100}
		rg.Rules = fwrules.ParseSuricata(g.rules, g.vars)
		e.FirewallRuleGroups = append(e.FirewallRuleGroups, rg)
		refs = append(refs, model.PolicyGroupRef{Name: g.name, ID: nfwARN(g.name), Kind: "stateful", Priority: g.prio})
	}
	deny := model.FirewallRuleGroup{Ref: ref(Hub, Region, nfwARN("deny-bad-domains"), "deny-bad-domains"), ARN: nfwARN("deny-bad-domains"), Kind: "stateful",
		Order: "strict", UpdatedAt: updated.Add(-30 * 24 * time.Hour), Capacity: 20,
		Rules: fwrules.DomainListRules([]string{".bad.example", "malware.example.net"}, []string{"TLS_SNI", "HTTP_HOST"}, "DENYLIST")}
	e.FirewallRuleGroups = append(e.FirewallRuleGroups, deny)
	refs = append(refs, model.PolicyGroupRef{Name: "deny-bad-domains", ID: nfwARN("deny-bad-domains"), Kind: "stateful", Priority: 400})

	for i := range e.Firewalls {
		f := &e.Firewalls[i]
		if f.ID != "fw-hub-inspection" {
			continue
		}
		f.Policy.Groups = refs
		f.Policy.StatefulRuleGroups = nil
		for _, r := range refs {
			f.Policy.StatefulRuleGroups = append(f.Policy.StatefulRuleGroups, r.Name)
		}
		// HOME_NET defaults to the firewall's own VPC; inspection hubs set it
		// to every network they protect.
		f.Policy.Variables = map[string][]string{"HOME_NET": {"10.0.0.0/8"}}
		f.Policy.UpdatedAt = updated
	}

	// The settings a client file can give: stage labels, the requested rules
	// exported from a request tool, and DNS conventions. All fictional.
	at := func(d time.Duration) time.Time { return e.ScannedAt.Add(-d).Truncate(time.Minute) }
	e.Profile = &model.Profile{
		Stages:      []string{"dev", "nonprod", "test", "prod", "shared", "sandbox"},
		StageLabels: map[string]string{"nonprod": "INT", "prod": "PROD", "shared": "SHARED"},
		Requested: &model.RequestedRules{Source: "request tool export", File: "requested-rules.json", ReadAt: e.ScannedAt, SyncWindow: "every 4 hours",
			Rules: []model.RequestedRule{
				{Destination: "10.21.0.0/16", Proto: "tcp", Port: 5432, Source: "10.20.0.0/16", Account: Prod, Stage: "prod", Region: Region, RuleGroup: "app-flows", RequestedAt: at(40 * 24 * time.Hour)},
				{Destination: "10.21.0.0/16", Proto: "tcp", Port: 443, Source: "10.20.0.0/16", Account: Prod, Stage: "prod", Region: Region, RuleGroup: "app-flows", RequestedAt: at(40 * 24 * time.Hour)},
				{Destination: "10.21.0.0/16", Proto: "tcp", Port: 5432, Source: "10.30.0.0/16", Account: NonProd, Stage: "nonprod", Region: Region, RuleGroup: "app-flows", Removed: true, RequestedAt: at(9 * 24 * time.Hour)},
				{Destination: "updates.example.org", Proto: "tls", Port: 443, Account: Prod, Stage: "prod", Region: Region, RuleGroup: "egress-web", RequestedAt: at(20 * 24 * time.Hour)},
				{Destination: "api.example.net", Proto: "tls", Port: 443, Account: Prod, Stage: "prod", Region: Region, RuleGroup: "egress-web", RequestedAt: at(20 * 24 * time.Hour)},
				{Destination: "metrics.example.com", Proto: "tls", Port: 443, Account: NonProd, Stage: "nonprod", Region: Region, RuleGroup: "egress-web", RequestedAt: at(90 * time.Minute)},
				{Destination: "billing.example.net", IPs: []string{"203.0.113.40"}, Proto: "tls", Port: 443, Account: Prod, Stage: "prod", Region: Region, RuleGroup: "egress-web", RequestedAt: at(3 * 24 * time.Hour)},
			}},
		DNS: model.DNSProfile{ZoneSuffixes: []string{"internal.example.com", "corp.example.com"}, LegacySuffixes: []string{"legacy.example.net"}},
	}
}

// azureFirewallRules gives the Azure demo hub policy two rule collection
// groups: web and service openings (one shadowed by a broader rule above
// it), and a deny for admin ports.
func azureFirewallRules(e *model.Estate) {
	pol := azID(AzHub, "firewallPolicies", "fwpolicy-hub")
	updated := e.ScannedAt.Add(-5 * 24 * time.Hour).Truncate(time.Minute)
	web := model.FirewallRuleGroup{Ref: azref(AzHub, AzRegion, pol+"/ruleCollectionGroups/allow-web", "allow-web"), ARN: pol + "/ruleCollectionGroups/allow-web",
		Kind: "stateful", Order: "strict", UpdatedAt: updated, Rules: []model.FirewallRule{
			{Collection: "net-allow", Name: "prod-to-hub-dns", Action: "allow", Protocol: "udp", Sources: []string{"10.201.0.0/16"}, Destinations: []string{"10.200.0.0/16"}, Ports: []model.PortRange{{From: 53, To: 53}}, Layer: "network"},
			{Collection: "net-allow", Name: "prod-to-aws-data", Action: "allow", Protocol: "tcp", Sources: []string{"10.201.0.0/16"}, Destinations: []string{"10.21.0.0/16"}, Ports: []model.PortRange{{From: 5432, To: 5432}}, Layer: "network"},
			{Collection: "net-allow", Name: "any-to-hub", Action: "allow", Protocol: "ip", Sources: []string{"*"}, Destinations: []string{"10.200.0.0/16"}, Layer: "network"},
			{Collection: "app-allow", Name: "package-mirrors", Action: "allow", Protocol: "tls", Sources: []string{"10.201.0.0/16"}, Domains: []string{"*.example.org"}, Ports: []model.PortRange{{From: 443, To: 443}}, Layer: "application"},
			{Collection: "app-allow", Name: "mirror-eu", Action: "allow", Protocol: "tls", Sources: []string{"10.201.0.0/16"}, Domains: []string{"eu.example.org"}, Ports: []model.PortRange{{From: 443, To: 443}}, Layer: "application"},
		}}
	deny := model.FirewallRuleGroup{Ref: azref(AzHub, AzRegion, pol+"/ruleCollectionGroups/deny-admin", "deny-admin"), ARN: pol + "/ruleCollectionGroups/deny-admin",
		Kind: "stateful", Order: "strict", UpdatedAt: updated, Rules: []model.FirewallRule{
			{Collection: "deny-admin-ports", Name: "block-ssh-rdp", Action: "deny", Protocol: "tcp", Sources: []string{"*"}, Destinations: []string{"10.0.0.0/8"},
				Ports: []model.PortRange{{From: 22, To: 22}, {From: 3389, To: 3389}}, Layer: "network"},
		}}
	for _, g := range []*model.FirewallRuleGroup{&web, &deny} {
		for i := range g.Rules {
			g.Rules[i].Order = i + 1
			g.Rules[i].ID = g.Rules[i].Name
			g.Rules[i].Text = g.Rules[i].Collection + " / " + g.Rules[i].Name + ": " + fwrules.RuleText(g.Rules[i])
		}
	}
	e.FirewallRuleGroups = append(e.FirewallRuleGroups, web, deny)
	for i := range e.Firewalls {
		if e.Firewalls[i].Provider == model.ProviderAzure {
			e.Firewalls[i].Policy.Groups = []model.PolicyGroupRef{{Name: "deny-admin", ID: deny.ARN, Kind: "stateful", Priority: 100}, {Name: "allow-web", ID: web.ARN, Kind: "stateful", Priority: 200}}
			e.Firewalls[i].Policy.StatefulRuleGroups = []string{"deny-admin", "allow-web"}
			e.Firewalls[i].Policy.UpdatedAt = updated
		}
	}
}
