package collect

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	nfwtypes "github.com/aws/aws-sdk-go-v2/service/networkfirewall/types"
)

func TestRulesOf(t *testing.T) {
	rs, vars, order := rulesOf(&nfwtypes.RuleGroup{
		RuleVariables:       &nfwtypes.RuleVariables{IPSets: map[string]nfwtypes.IPSet{"APPS": {Definition: []string{"10.1.0.0/16"}}}},
		StatefulRuleOptions: &nfwtypes.StatefulRuleOptions{RuleOrder: nfwtypes.RuleOrderStrictOrder},
		RulesSource: &nfwtypes.RulesSource{RulesString: aws.String(
			`pass tls $APPS any -> any 443 (tls.sni; content:"updates.example.org"; endswith; msg:"updates"; sid:10;)` + "\n" +
				`drop tcp any any -> any any (sid:20;)`)},
	})
	if order != "strict" || vars["APPS"][0] != "10.1.0.0/16" || len(rs) != 2 || rs[0].Domains[0] != "*updates.example.org" || rs[1].Action != "drop" {
		t.Errorf("rules string: %s %v %+v", order, vars, rs)
	}

	rs, _, _ = rulesOf(&nfwtypes.RuleGroup{RulesSource: &nfwtypes.RulesSource{RulesSourceList: &nfwtypes.RulesSourceList{
		Targets: []string{".example.net"}, TargetTypes: []nfwtypes.TargetType{nfwtypes.TargetTypeTlsSni}, GeneratedRulesType: nfwtypes.GeneratedRulesTypeDenylist}}})
	if len(rs) == 0 || rs[0].Domains[0] != ".example.net" {
		t.Errorf("domain list: %+v", rs)
	}

	rs, _, _ = rulesOf(&nfwtypes.RuleGroup{RulesSource: &nfwtypes.RulesSource{StatelessRulesAndCustomActions: &nfwtypes.StatelessRulesAndCustomActions{
		StatelessRules: []nfwtypes.StatelessRule{{Priority: aws.Int32(5), RuleDefinition: &nfwtypes.RuleDefinition{Actions: []string{"aws:forward_to_sfe"},
			MatchAttributes: &nfwtypes.MatchAttributes{Protocols: []int32{6}, DestinationPorts: []nfwtypes.PortRange{{FromPort: 443, ToPort: 443}},
				Sources: []nfwtypes.Address{{AddressDefinition: aws.String("0.0.0.0/0")}}}}}}}}})
	if len(rs) != 1 || rs[0].Action != "forward" || rs[0].Protocol != "tcp" || rs[0].Ports[0].From != 443 || rs[0].Order != 5 {
		t.Errorf("stateless: %+v", rs)
	}
}
