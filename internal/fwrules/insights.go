package fwrules

import (
	"strings"

	"github.com/magnuscloud/pathsight/internal/model"
)

// Matching returns every allowing rule of the firewall that matches the flow
// for sure, in evaluation order, whatever comes before it: the rules that
// would let it through if nothing earlier decided.
func Matching(e *model.Estate, fw *model.Firewall, f Flow) []Step {
	stateless, stateful, _ := Groups(e, fw)
	var out []Step
	for _, g := range append(append([]*model.FirewallRuleGroup(nil), stateless...), stateful...) {
		en := newEnv(e, fw, g)
		for _, r := range g.Rules {
			if !pass(r.Action) {
				continue
			}
			if d := en.match(r, f); d.all() == yes {
				out = append(out, Step{Group: g.Name, Rule: r, Result: Match})
			}
		}
	}
	return out
}

// Broad says why an allowing rule opens more than a rule usually should:
// any source or destination (after variables, a /8 or wider counts), every
// port, or every protocol. "" when it is not broad. Domain rules are never
// broad: the name limits them.
func Broad(e *model.Estate, fw *model.Firewall, g *model.FirewallRuleGroup, r model.FirewallRule) string {
	if !pass(r.Action) || len(r.Domains) > 0 {
		return ""
	}
	en := newEnv(e, fw, g)
	width := func(list []string) (wide, wideish bool) {
		pos, neg, all, ok := en.resolved(list, 0)
		if !ok {
			return false, false
		}
		if all || len(neg) > 0 {
			return true, true
		}
		for _, p := range pos {
			if p.Bits() <= 8 {
				return true, true
			}
			if p.Bits() <= 16 {
				wideish = true
			}
		}
		return false, wideish
	}
	srcWide, _ := width(r.Sources)
	dstWide, dstWideish := width(r.Destinations)
	allPorts := len(r.Ports) == 0 && r.Protocol != "icmp"
	allProtos := r.Protocol == "ip" || r.Protocol == ""
	var why []string
	if srcWide {
		why = append(why, "any source")
	}
	if dstWide {
		why = append(why, "any destination")
	}
	switch {
	case allPorts && allProtos:
		why = append(why, "every protocol and port")
	case allPorts:
		why = append(why, "every "+r.Protocol+" port")
	}
	switch {
	case srcWide && dstWide,
		allPorts && (srcWide || dstWide),
		allPorts && allProtos && dstWideish:
		return strings.Join(why, ", ")
	}
	return ""
}
