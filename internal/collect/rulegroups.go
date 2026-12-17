package collect

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/networkfirewall"
	nfwtypes "github.com/aws/aws-sdk-go-v2/service/networkfirewall/types"

	"github.com/magnuscloud/pathsight/internal/fwrules"
	"github.com/magnuscloud/pathsight/internal/model"
)

// ruleGroup reads one Network Firewall rule group's rules (once per scope).
// AWS managed rule groups are read too when the policy uses them; a group
// that cannot be read is a skip, and evaluation then says so.
func (s *scope) ruleGroup(ctx context.Context, api NFWAPI, arn, kind string) {
	if arn == "" {
		return
	}
	for _, g := range s.est.FirewallRuleGroups {
		if g.ARN == arn {
			return
		}
	}
	out, err := api.DescribeRuleGroup(ctx, &networkfirewall.DescribeRuleGroupInput{RuleGroupArn: aws.String(arn)})
	if err != nil {
		s.skip("network-firewall", "DescribeRuleGroup", err)
		return
	}
	g := model.FirewallRuleGroup{Ref: s.ref(arnName(arn), arnName(arn)), ARN: arn, Kind: kind}
	if r := out.RuleGroupResponse; r != nil {
		if n := aws.ToString(r.RuleGroupName); n != "" {
			g.Name = n
		}
		g.Capacity = aws.ToInt32(r.Capacity)
		if r.LastModifiedTime != nil {
			g.UpdatedAt = r.LastModifiedTime.UTC()
		}
	}
	if rg := out.RuleGroup; rg != nil {
		g.Rules, g.Variables, g.Order = rulesOf(rg)
	}
	for _, r := range g.Rules {
		if r.Unknown != "" {
			g.Unparsed++
		}
	}
	s.est.FirewallRuleGroups = append(s.est.FirewallRuleGroups, g)
}

// rulesOf turns a rule group into model rules, whatever form it is in.
func rulesOf(rg *nfwtypes.RuleGroup) ([]model.FirewallRule, map[string][]string, string) {
	vars := map[string][]string{}
	if v := rg.RuleVariables; v != nil {
		for k, x := range v.IPSets {
			vars[k] = x.Definition
		}
		for k, x := range v.PortSets {
			vars[k] = x.Definition
		}
	}
	order := "action"
	if o := rg.StatefulRuleOptions; o != nil && o.RuleOrder == nfwtypes.RuleOrderStrictOrder {
		order = "strict"
	}
	if len(vars) == 0 {
		vars = nil
	}
	src := rg.RulesSource
	if src == nil {
		return nil, vars, order
	}
	switch {
	case src.RulesString != nil:
		return fwrules.ParseSuricata(aws.ToString(src.RulesString), vars), vars, order
	case src.RulesSourceList != nil:
		l := src.RulesSourceList
		var targets []string
		for _, t := range l.TargetTypes {
			targets = append(targets, string(t))
		}
		return fwrules.DomainListRules(l.Targets, targets, string(l.GeneratedRulesType)), vars, order
	case len(src.StatefulRules) > 0:
		var out []model.FirewallRule
		for i, r := range src.StatefulRules {
			h := r.Header
			if h == nil {
				continue
			}
			sid := strconv.Itoa(i + 1)
			for _, o := range r.RuleOptions {
				if strings.EqualFold(aws.ToString(o.Keyword), "sid") && len(o.Settings) > 0 {
					sid = o.Settings[0]
				}
			}
			fr := fwrules.FiveTuple(string(r.Action), string(h.Protocol), aws.ToString(h.Source), aws.ToString(h.SourcePort),
				string(h.Direction), aws.ToString(h.Destination), aws.ToString(h.DestinationPort), sid, vars)
			fr.Order = len(out) + 1
			out = append(out, fr)
		}
		return out, vars, order
	case src.StatelessRulesAndCustomActions != nil:
		var out []model.FirewallRule
		for _, r := range src.StatelessRulesAndCustomActions.StatelessRules {
			d := r.RuleDefinition
			if d == nil || d.MatchAttributes == nil {
				continue
			}
			m := d.MatchAttributes
			fr := model.FirewallRule{Order: int(aws.ToInt32(r.Priority)), Protocol: "ip"}
			if len(d.Actions) > 0 {
				fr.Action = strings.TrimPrefix(d.Actions[0], "aws:")
			}
			if fr.Action == "forward_to_sfe" {
				fr.Action = "forward"
			}
			for _, a := range m.Sources {
				fr.Sources = append(fr.Sources, aws.ToString(a.AddressDefinition))
			}
			for _, a := range m.Destinations {
				fr.Destinations = append(fr.Destinations, aws.ToString(a.AddressDefinition))
			}
			for _, p := range m.DestinationPorts {
				fr.Ports = append(fr.Ports, model.PortRange{From: int(p.FromPort), To: int(p.ToPort)})
			}
			for _, p := range m.SourcePorts {
				fr.SourcePorts = append(fr.SourcePorts, model.PortRange{From: int(p.FromPort), To: int(p.ToPort)})
			}
			switch {
			case len(m.Protocols) == 1 && m.Protocols[0] == 6:
				fr.Protocol = "tcp"
			case len(m.Protocols) == 1 && m.Protocols[0] == 17:
				fr.Protocol = "udp"
			case len(m.Protocols) == 1 && m.Protocols[0] == 1:
				fr.Protocol = "icmp"
			case len(m.Protocols) > 1:
				fr.Unknown = "it matches several protocols, which PathSight does not evaluate"
			}
			if len(m.TCPFlags) > 0 {
				fr.Unknown = "it matches TCP flags, which PathSight does not evaluate"
			}
			fr.Text = fmt.Sprintf("priority %d: %s %s %v → %v ports %v", fr.Order, fr.Action, fr.Protocol, fr.Sources, fr.Destinations, fr.Ports)
			out = append(out, fr)
		}
		return out, vars, order
	}
	return nil, vars, order
}
