package fwrules

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/magnuscloud/pathsight/internal/model"
)

const rules = `# platform rules
pass icmp 10.0.0.0/8 any -> 10.0.0.0/8 any (msg:"platform ICMP"; sid:1;)
pass tcp 172.18.0.0/16 any -> any [1:65535] (msg:"broad TCP access"; sid:18;)
pass tcp 172.18.0.0/16 any -> 10.40.0.0/16 8443 (msg:"requested account rule"; sid:27;)
pass tls $HOME_NET any -> any 443 (tls.sni; content:".example.net"; nocase; endswith; msg:"example.net names"; sid:30;)
pass tcp $HOME_NET any -> 203.0.113.0/24 443 (msg:"orders service"; sid:31;)
alert tcp any any -> any 22 (msg:"ssh seen"; sid:40;)
drop tcp any any -> any any (msg:"weird"; flowbits:isset,x; sid:41;)
`

func estate() (*model.Estate, *model.Firewall) {
	e := &model.Estate{}
	e.VPCs = []model.VPC{{Ref: model.Ref{Provider: "aws", Account: "1", Region: "r", ID: "vpc-fw"}, CIDRs: []string{"10.0.0.0/8"}}}
	g := model.FirewallRuleGroup{Ref: model.Ref{Provider: "aws", Account: "1", Region: "r", ID: "g1", Name: "intra-stateful"}, Kind: "stateful", Order: "strict",
		Rules: ParseSuricata(rules, nil)}
	e.FirewallRuleGroups = []model.FirewallRuleGroup{g}
	fw := model.Firewall{Ref: model.Ref{Provider: "aws", Account: "1", Region: "r", ID: "fw", Name: "fw"}, VPCID: "vpc-fw",
		Policy: model.FirewallPolicySummary{StatefulOrder: "STRICT_ORDER", StatefulDefault: []string{"aws:drop_strict"},
			Groups: []model.PolicyGroupRef{{Name: "intra-stateful", Kind: "stateful", Priority: 1}}}}
	e.Firewalls = []model.Firewall{fw}
	return e, &e.Firewalls[0]
}

func flow(src, dst, proto string, port int, host string) Flow {
	return Flow{Src: netip.MustParseAddr(src), Dst: netip.MustParseAddr(dst), Proto: proto, Port: port, Host: host}
}

func TestParse(t *testing.T) {
	rs := ParseSuricata(rules, nil)
	if len(rs) != 7 {
		t.Fatalf("rules: %d", len(rs))
	}
	if rs[1].ID != "18" || rs[1].Name != "broad TCP access" || rs[1].Ports[0].To != 65535 {
		t.Errorf("rule 2: %+v", rs[1])
	}
	if got := rs[3].Domains; len(got) != 1 || got[0] != ".example.net" {
		t.Errorf("domains: %v", got)
	}
	if rs[6].Unknown == "" || !strings.Contains(rs[6].Unknown, "flowbits") {
		t.Errorf("flowbits should be unknown: %+v", rs[6])
	}
	if rs[0].Order != 1 || rs[6].Order != 7 {
		t.Error("orders")
	}
}

func TestEvaluateStrict(t *testing.T) {
	e, fw := estate()
	r := Evaluate(e, fw, flow("10.1.1.1", "10.2.2.2", "icmp", 0, ""))
	if r.Verdict != Allowed || r.Decided.Rule.ID != "1" {
		t.Errorf("icmp: %+v", r)
	}
	r = Evaluate(e, fw, flow("172.18.1.1", "10.40.1.1", "tcp", 8443, ""))
	if r.Verdict != Allowed || r.Decided.Rule.ID != "18" {
		t.Errorf("broad rule matches first: %+v", r.Decided)
	}
	r = Evaluate(e, fw, flow("10.1.1.1", "203.0.113.9", "tcp", 443, "orders.example.net"))
	if r.Verdict != Allowed || r.Decided.Rule.ID != "30" {
		t.Errorf("sni: %v %+v", r.Verdict, r.Decided)
	}
	// No name known: the SNI rule may match, the address rule decides only if it does not.
	r = Evaluate(e, fw, flow("10.1.1.1", "203.0.113.9", "tcp", 443, ""))
	if r.Verdict != Allowed || r.Decided.Rule.ID != "31" {
		t.Errorf("both pass, so allowed: %v %+v", r.Verdict, r.Decided)
	}
	// Not covered: the unknown flowbits drop rule makes it unknown before the implicit drop... both drop, so blocked.
	r = Evaluate(e, fw, flow("10.1.1.1", "198.51.100.7", "tcp", 443, "api.other.org"))
	if r.Verdict != Blocked {
		t.Errorf("implicit drop: %+v", r)
	}
	if r.Closest == nil || (r.Closest.Rule.ID != "31" && r.Closest.Rule.ID != "30") {
		t.Errorf("closest should be the orders rule on 443: %+v", r.Closest)
	}
}

func TestShadowed(t *testing.T) {
	e, fw := estate()
	sh := Shadowed(e, fw)
	found := false
	for _, s := range sh {
		if s.Rule.ID == "27" && s.By.ID == "18" && !s.Conflict {
			found = true
		}
	}
	if !found {
		t.Errorf("rule 27 is shadowed by 18: %+v", sh)
	}
	for _, s := range sh {
		if s.Rule.ID == "1" || s.Rule.ID == "18" {
			t.Errorf("not shadowed: %+v", s)
		}
	}
}

func TestNotRead(t *testing.T) {
	e, fw := estate()
	e.FirewallRuleGroups = nil
	if r := Evaluate(e, fw, flow("10.1.1.1", "10.2.2.2", "tcp", 80, "")); r.Verdict != NotRead || len(r.Missing) != 1 {
		t.Errorf("%+v", r)
	}
}

func TestDomainList(t *testing.T) {
	rs := DomainListRules([]string{".example.com", "api.other.org"}, []string{"TLS_SNI"}, "ALLOWLIST")
	if len(rs) != 2 || rs[0].Action != "pass" || rs[1].Action != "drop" {
		t.Fatalf("%+v", rs)
	}
	e, fw := estate()
	e.FirewallRuleGroups[0].Rules = rs
	if r := Evaluate(e, fw, flow("10.1.1.1", "198.51.100.7", "tcp", 443, "x.example.com")); r.Verdict != Allowed {
		t.Errorf("%+v", r)
	}
	if r := Evaluate(e, fw, flow("10.1.1.1", "198.51.100.7", "tcp", 443, "evil.test")); r.Verdict != Blocked || r.Decided == nil {
		t.Errorf("%+v", r)
	}
}

func TestAzure(t *testing.T) {
	e := &model.Estate{}
	g := model.FirewallRuleGroup{Ref: model.Ref{Provider: "azure", ID: "rcg", Name: "rcg-app"}, Kind: "stateful", Order: "strict", Rules: []model.FirewallRule{
		{Order: 1, Action: "allow", Protocol: "tls", Sources: []string{"10.1.0.0/16"}, Domains: []string{"*.example.org"}, Ports: []model.PortRange{{From: 443, To: 443}}, Layer: "application"},
		{Order: 2, Action: "deny", Protocol: "tcp", Sources: []string{"any"}, Destinations: []string{"10.9.0.0/16"}, Layer: "network"},
		{Order: 3, Action: "allow", Protocol: "tcp", Sources: []string{"10.1.0.0/16"}, Destinations: []string{"10.2.0.0/16"}, Ports: []model.PortRange{{From: 1433, To: 1433}}, Layer: "network"},
	}}
	e.FirewallRuleGroups = []model.FirewallRuleGroup{g}
	fw := &model.Firewall{Ref: model.Ref{Provider: "azure", Name: "azfw"}, Policy: model.FirewallPolicySummary{Groups: []model.PolicyGroupRef{{Name: "rcg-app", ID: "rcg", Kind: "stateful", Priority: 100}}}}
	if r := Evaluate(e, fw, flow("10.1.1.1", "10.2.3.4", "tcp", 1433, "")); r.Verdict != Allowed {
		t.Errorf("network rule: %+v", r)
	}
	if r := Evaluate(e, fw, flow("10.1.1.1", "10.9.3.4", "tcp", 443, "a.example.org")); r.Verdict != Blocked {
		t.Errorf("network deny comes before application allow: %+v", r)
	}
	if r := Evaluate(e, fw, flow("10.1.1.1", "20.1.1.1", "tcp", 443, "a.example.org")); r.Verdict != Allowed {
		t.Errorf("application rule: %+v", r)
	}
	if r := Evaluate(e, fw, flow("10.1.1.1", "20.1.1.1", "tcp", 22, "")); r.Verdict != Blocked || r.Default == "" {
		t.Errorf("default deny: %+v", r)
	}
}

func TestDomainMatch(t *testing.T) {
	for _, c := range []struct {
		p, h string
		want bool
	}{{".example.net", "a.example.net", true}, {".example.net", "example.net", true}, {"*.example.net", "example.net", false},
		{"*example.net", "myexample.net", true}, {"a.example.net", "b.example.net", false}} {
		if DomainMatch(c.p, c.h) != c.want {
			t.Errorf("%s %s", c.p, c.h)
		}
	}
}

func TestHostAnchors(t *testing.T) {
	rules := ParseSuricata(`pass http any any -> any 80 (http.host; content:"repo.example.org"; startswith; endswith; sid:1;)
pass tls any any -> any 443 (tls.sni; content:"example.org"; endswith; sid:2;)`, nil)
	if len(rules) != 2 || rules[0].Domains[0] != "repo.example.org" || rules[1].Domains[0] != "*example.org" {
		t.Fatalf("domains = %+v", rules)
	}
}
