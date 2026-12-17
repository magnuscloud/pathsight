package fwrules

import (
	"net/netip"
	"strings"

	"github.com/magnuscloud/pathsight/internal/model"
)

// Shadow is a rule an earlier rule always matches first, so it never
// decides anything.
type Shadow struct {
	Group   string             `json:"group"`
	Rule    model.FirewallRule `json:"rule"`
	ByGroup string             `json:"byGroup"`
	By      model.FirewallRule `json:"by"`
	// Conflict: the earlier rule does the opposite (the later rule was
	// meant to change something and cannot). Otherwise it is redundant.
	Conflict bool `json:"conflict"`
}

// Ordered is a rule in the firewall's evaluation order.
type Ordered struct {
	Group *model.FirewallRuleGroup
	Rule  model.FirewallRule
}

// Sequence returns the stateful (or Azure) rules in the order the firewall
// evaluates them. It is empty for action-order policies, where the order
// does not decide.
func Sequence(e *model.Estate, fw *model.Firewall) []Ordered {
	_, stateful, _ := Groups(e, fw)
	var out []Ordered
	if fw.Provider == model.ProviderAzure {
		for _, layer := range []string{"network", "application"} {
			for _, g := range stateful {
				for _, r := range g.Rules {
					l := r.Layer
					if l == "" {
						l = "network"
					}
					if l == layer {
						out = append(out, Ordered{g, r})
					}
				}
			}
		}
		return out
	}
	if !strings.EqualFold(fw.Policy.StatefulOrder, "STRICT_ORDER") && !strings.EqualFold(fw.Policy.StatefulOrder, "strict") {
		return nil
	}
	for _, g := range stateful {
		for _, r := range g.Rules {
			out = append(out, Ordered{g, r})
		}
	}
	return out
}

// Shadowed lists the rules of a firewall that an earlier rule always
// matches first.
func Shadowed(e *model.Estate, fw *model.Firewall) []Shadow {
	seq := Sequence(e, fw)
	var out []Shadow
	for i, later := range seq {
		if later.Rule.Unknown != "" || !(pass(later.Rule.Action) || dropping(later.Rule.Action)) {
			continue
		}
		enL := newEnv(e, fw, later.Group)
		for _, earlier := range seq[:i] {
			r := earlier.Rule
			if r.Unknown != "" || !(pass(r.Action) || dropping(r.Action)) {
				continue
			}
			enE := newEnv(e, fw, earlier.Group)
			if covers2(enE, r, enL, later.Rule) {
				out = append(out, Shadow{Group: later.Group.Name, Rule: later.Rule, ByGroup: earlier.Group.Name, By: r,
					Conflict: pass(r.Action) != pass(later.Rule.Action)})
				break
			}
		}
	}
	return out
}

// covers2: every flow rule b matches, rule a matches too.
func covers2(ea env, a model.FirewallRule, eb env, b model.FirewallRule) bool {
	if !protoCovers(a.Protocol, b.Protocol) {
		return false
	}
	if b.Both && !a.Both {
		return false
	}
	if !addrCovers(ea, a.Sources, eb, b.Sources) || !addrCovers(ea, a.Destinations, eb, b.Destinations) {
		return false
	}
	if len(a.Ports) > 0 {
		if len(b.Ports) == 0 {
			return false
		}
		for _, p := range b.Ports {
			if !covers(a.Ports, p) {
				return false
			}
		}
	}
	if len(a.SourcePorts) > 0 {
		if len(b.SourcePorts) == 0 {
			return false
		}
		for _, p := range b.SourcePorts {
			if !covers(a.SourcePorts, p) {
				return false
			}
		}
	}
	if len(a.Domains) > 0 {
		if len(b.Domains) == 0 {
			return false
		}
		for _, d := range b.Domains {
			if !domainCovered(a.Domains, d) {
				return false
			}
		}
	}
	return true
}

func protoCovers(a, b string) bool {
	switch a {
	case "ip", "any", "", "*":
		return true
	case b:
		return true
	case "tcp":
		switch b {
		case "tls", "http", "http2", "https", "ssh", "smtp", "ftp", "imap":
			return true
		}
	}
	return false
}

func domainCovered(as []string, b string) bool {
	bl := strings.ToLower(b)
	for _, a := range as {
		al := strings.ToLower(a)
		if al == bl || al == "*" {
			return true
		}
		suffix := strings.TrimPrefix(al, "*")
		if !strings.HasPrefix(suffix, ".") {
			if strings.HasPrefix(al, "*") && strings.HasSuffix(strings.TrimPrefix(bl, "*"), suffix) {
				return true
			}
			continue
		}
		bb := strings.TrimPrefix(bl, "*")
		if strings.HasSuffix(bb, suffix) || "."+strings.TrimPrefix(bb, ".") == suffix {
			return true
		}
	}
	return false
}

// resolved expands an address list to positive and negative prefixes; ok
// is false when a variable or address could not be read.
func (en env) resolved(list []string, depth int) (pos, neg []netip.Prefix, all, ok bool) {
	if len(list) == 0 {
		return nil, nil, true, true
	}
	if depth > 5 {
		return nil, nil, false, false
	}
	anyPos := false
	for _, item := range list {
		isNeg := strings.HasPrefix(item, "!")
		item = strings.TrimPrefix(item, "!")
		var p, n []netip.Prefix
		var everything bool
		switch {
		case item == "any" || item == "*" || item == "0.0.0.0/0":
			everything = true
		case strings.HasPrefix(item, "$"):
			vals, found := en.vars[strings.TrimPrefix(item, "$")]
			if !found {
				return nil, nil, false, false
			}
			var a, okk bool
			p, n, a, okk = en.resolved(expand(vals), depth+1)
			if !okk || len(n) > 0 && isNeg {
				return nil, nil, false, false
			}
			everything = a
		default:
			pr, err := prefix(item)
			if err != nil {
				return nil, nil, false, false
			}
			p = []netip.Prefix{pr}
		}
		if isNeg {
			if everything {
				return nil, nil, false, false
			}
			neg = append(neg, p...)
			continue
		}
		anyPos = true
		if everything {
			all = true
		}
		pos = append(pos, p...)
		neg = append(neg, n...)
	}
	if !anyPos {
		all = true
	}
	return pos, neg, all, true
}

func addrCovers(ea env, a []string, eb env, b []string) bool {
	ap, an, aAll, ok := ea.resolved(a, 0)
	if !ok {
		return false
	}
	bp, _, bAll, ok := eb.resolved(b, 0)
	if !ok {
		return false
	}
	if bAll {
		return aAll && len(an) == 0
	}
	for _, p := range bp {
		for _, n := range an {
			if n.Overlaps(p) {
				return false
			}
		}
		if aAll {
			continue
		}
		in := false
		for _, q := range ap {
			if q.Bits() <= p.Bits() && q.Contains(p.Addr()) {
				in = true
				break
			}
		}
		if !in {
			return false
		}
	}
	return true
}
