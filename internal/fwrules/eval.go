package fwrules

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/magnuscloud/pathsight/internal/model"
)

// Flow is what is evaluated: one connection from Src to Dst. Host is the
// TLS or HTTP name the client asks for, when known (for example when the
// destination was given as a name).
type Flow struct {
	Src, Dst netip.Addr
	Proto    string // tcp, udp, icmp
	Port     int
	Host     string
}

func (f Flow) String() string {
	p := f.Proto
	if p != "icmp" {
		p = fmt.Sprintf("%s/%d", f.Proto, f.Port)
	}
	return fmt.Sprintf("%s → %s %s", f.Src, f.Dst, p)
}

// Verdicts.
const (
	Allowed = "allowed"
	Blocked = "blocked"
	Unknown = "unknown"
	NotRead = "not-read"
)

// Step results.
const (
	NoMatch   = "no-match"
	Match     = "match"
	Maybe     = "maybe"
	AlertOnly = "alert"
)

// Step is one rule looked at.
type Step struct {
	Group  string             `json:"group"`
	Rule   model.FirewallRule `json:"rule"`
	Result string             `json:"result"` // no-match, match, maybe, alert
	Detail string             `json:"detail"`
}

// Result is what a firewall does with a flow.
type Result struct {
	Firewall string `json:"firewall"`
	Provider string `json:"provider,omitempty"`
	Flow     string `json:"flow"`
	Verdict  string `json:"verdict"` // allowed, blocked, unknown, not-read
	// Decided is the rule that decided; nil when the default action did.
	Decided *Step  `json:"decided,omitempty"`
	Default string `json:"default,omitempty"` // the default action that decided
	Summary string `json:"summary"`
	// Closest is the nearest rule that does not match, when the flow is
	// blocked: usually the opening someone meant to make.
	Closest *Step  `json:"closest,omitempty"`
	Steps   []Step `json:"steps"`
	// Missing lists rule groups the policy uses whose rules were not read.
	Missing []string `json:"missing,omitempty"`
	Order   string   `json:"order,omitempty"` // strict, action
}

// Groups returns the rule groups a firewall's policy uses, in evaluation
// order, and the names of those whose rules were not read.
func Groups(e *model.Estate, fw *model.Firewall) (stateless, stateful []*model.FirewallRuleGroup, missing []string) {
	refs := fw.Policy.Groups
	if len(refs) == 0 {
		for _, n := range fw.Policy.StatelessRuleGroups {
			refs = append(refs, model.PolicyGroupRef{Name: n, Kind: "stateless"})
		}
		for _, n := range fw.Policy.StatefulRuleGroups {
			refs = append(refs, model.PolicyGroupRef{Name: n, Kind: "stateful"})
		}
	}
	refs = append([]model.PolicyGroupRef(nil), refs...)
	sort.SliceStable(refs, func(i, j int) bool {
		if refs[i].Kind != refs[j].Kind {
			return refs[i].Kind == "stateless"
		}
		return refs[i].Priority < refs[j].Priority
	})
	for _, ref := range refs {
		g := findGroup(e, fw, ref)
		if g == nil {
			missing = append(missing, ref.Name)
			continue
		}
		if ref.Kind == "stateless" || g.Kind == "stateless" {
			stateless = append(stateless, g)
		} else {
			stateful = append(stateful, g)
		}
	}
	return stateless, stateful, missing
}

func findGroup(e *model.Estate, fw *model.Firewall, ref model.PolicyGroupRef) *model.FirewallRuleGroup {
	for i := range e.FirewallRuleGroups {
		g := &e.FirewallRuleGroups[i]
		if ref.ID != "" && (strings.EqualFold(g.ARN, ref.ID) || strings.EqualFold(g.ID, ref.ID)) {
			return g
		}
	}
	for i := range e.FirewallRuleGroups {
		g := &e.FirewallRuleGroups[i]
		if g.Name == ref.Name && g.Provider == fw.Provider && (g.Account == fw.Account || g.Account == "") && (g.Region == fw.Region || g.Region == "") {
			return g
		}
	}
	for i := range e.FirewallRuleGroups {
		g := &e.FirewallRuleGroups[i]
		if g.Name == ref.Name && g.Provider == fw.Provider {
			return g
		}
	}
	return nil
}

// HasRules reports whether any of the firewall's rules were read.
func HasRules(e *model.Estate, fw *model.Firewall) bool {
	sl, sf, _ := Groups(e, fw)
	return len(sl)+len(sf) > 0
}

// env resolves address variables for one firewall.
type env struct {
	vars map[string][]string
}

func newEnv(e *model.Estate, fw *model.Firewall, g *model.FirewallRuleGroup) env {
	v := map[string][]string{}
	if fw != nil {
		for _, vpc := range e.VPCs {
			if vpc.ID == fw.VPCID {
				v["HOME_NET"] = append([]string(nil), vpc.CIDRs...)
			}
		}
		for k, x := range fw.Policy.Variables {
			v[k] = x
		}
	}
	if g != nil {
		for k, x := range g.Variables {
			v[k] = x
		}
	}
	if _, ok := v["EXTERNAL_NET"]; !ok {
		if _, ok := v["HOME_NET"]; ok {
			v["EXTERNAL_NET"] = []string{"!$HOME_NET"}
		}
	}
	return env{vars: v}
}

// tri is yes, no or cannot tell.
type tri int

const (
	no tri = iota
	maybe
	yes
)

func and(a, b tri) tri {
	if a < b {
		return a
	}
	return b
}

// inList: is a in the address list? depth guards variable loops.
func (en env) inList(list []string, a netip.Addr, depth int) (tri, string) {
	if len(list) == 0 {
		return yes, ""
	}
	if depth > 5 {
		return maybe, "variables nest too deep"
	}
	pos, anyPos := no, false
	why := ""
	neg := no
	for _, item := range list {
		item = strings.TrimSpace(item)
		isNeg := strings.HasPrefix(item, "!")
		item = strings.TrimPrefix(item, "!")
		var t tri
		switch {
		case item == "any" || item == "*" || item == "0.0.0.0/0":
			t = yes
		case strings.HasPrefix(item, "$"):
			vals, ok := en.vars[strings.TrimPrefix(item, "$")]
			if !ok {
				t, why = maybe, "the variable "+item+" was not read"
			} else {
				var w string
				t, w = en.inList(expand(vals), a, depth+1)
				if w != "" {
					why = w
				}
			}
		default:
			pr, err := prefix(item)
			if err != nil {
				t, why = maybe, "the address "+item+" could not be read"
			} else if pr.Contains(a) {
				t = yes
			}
		}
		if isNeg {
			if t > neg {
				neg = t
			}
			continue
		}
		anyPos = true
		if t > pos {
			pos = t
		}
	}
	if !anyPos {
		pos = yes
	}
	// in = pos AND NOT neg
	notNeg := yes
	switch neg {
	case yes:
		notNeg = no
	case maybe:
		notNeg = maybe
	}
	return and(pos, notNeg), why
}

func expand(vals []string) []string {
	var out []string
	for _, v := range vals {
		out = append(out, addrList(v)...)
	}
	return out
}

func prefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		return p.Masked(), err
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func inPorts(rs []model.PortRange, p int) bool {
	if len(rs) == 0 {
		return true
	}
	for _, r := range rs {
		if p >= r.From && p <= r.To {
			return true
		}
	}
	return false
}

// protoMatch says whether a rule's protocol covers the flow.
func protoMatch(rule string, f Flow) (tri, string) {
	switch rule {
	case "ip", "any", "", "*":
		return yes, ""
	case "tcp", "udp", "icmp":
		if rule == f.Proto {
			return yes, ""
		}
		return no, "protocol " + rule
	case "dns":
		if f.Port == 53 && f.Proto != "icmp" {
			return yes, ""
		}
		return no, "protocol dns"
	}
	// Application protocols run over TCP; whether a flow is TLS or HTTP is
	// known from its port only by convention.
	if f.Proto != "tcp" {
		return no, "protocol " + rule
	}
	switch rule {
	case "tls", "https":
		if f.Port == 443 || f.Port == 8443 {
			return yes, ""
		}
	case "http", "http2":
		if f.Port == 80 || f.Port == 8080 {
			return yes, ""
		}
	}
	return maybe, "it matches " + rule + " traffic, and whether " + f.String() + " is " + rule + " is not known"
}

// DomainMatch says whether a host matches a rule domain: ".example.net"
// and "*.example.net" match names under it (and the name itself for a
// leading dot), "*" matches everything.
func DomainMatch(pattern, host string) bool {
	pattern, host = strings.ToLower(strings.TrimSuffix(pattern, ".")), strings.ToLower(strings.TrimSuffix(host, "."))
	switch {
	case pattern == "*" || pattern == "":
		return true
	case strings.HasPrefix(pattern, "*."):
		return strings.HasSuffix(host, pattern[1:])
	case strings.HasPrefix(pattern, "*"):
		return strings.HasSuffix(host, pattern[1:])
	case strings.HasPrefix(pattern, "."):
		return host == pattern[1:] || strings.HasSuffix(host, pattern)
	}
	return host == pattern
}

// Dims is how a rule compares with a flow, dimension by dimension.
type Dims struct {
	Proto, Src, Dst, Port, Domain tri
	Why                           []string
}

func (d Dims) all() tri {
	return and(and(and(d.Proto, d.Src), and(d.Dst, d.Port)), d.Domain)
}

// match compares a rule with a flow.
func (en env) match(r model.FirewallRule, f Flow) Dims {
	d := Dims{}
	var w string
	d.Proto, w = protoMatch(r.Protocol, f)
	if d.Proto != yes && w != "" {
		d.Why = append(d.Why, w)
	}
	d.Src, w = en.inList(r.Sources, f.Src, 0)
	if d.Src == no {
		d.Why = append(d.Why, "source "+f.Src.String()+" is not in "+strings.Join(r.Sources, ", "))
	} else if w != "" {
		d.Why = append(d.Why, w)
	}
	d.Dst, w = en.inList(r.Destinations, f.Dst, 0)
	if d.Dst == no {
		d.Why = append(d.Why, "destination "+f.Dst.String()+" is not in "+strings.Join(r.Destinations, ", "))
	} else if w != "" {
		d.Why = append(d.Why, w)
	}
	if r.Both {
		s2, _ := en.inList(r.Sources, f.Dst, 0)
		d2, _ := en.inList(r.Destinations, f.Src, 0)
		if rev := and(s2, d2); rev > and(d.Src, d.Dst) {
			d.Src, d.Dst = rev, rev
		}
	}
	d.Port = yes
	if f.Proto != "icmp" && !inPorts(r.Ports, f.Port) {
		d.Port = no
		d.Why = append(d.Why, fmt.Sprintf("port %d is not in %s", f.Port, portsText(r.Ports)))
	}
	if len(r.SourcePorts) > 0 && !covers(r.SourcePorts, model.PortRange{From: 1024, To: 65535}) {
		d.Port = and(d.Port, maybe)
		d.Why = append(d.Why, "it limits source ports, which are not known")
	}
	d.Domain = yes
	if len(r.Domains) > 0 {
		switch {
		case f.Host == "":
			d.Domain = maybe
			d.Why = append(d.Why, "it matches only the names "+strings.Join(r.Domains, ", ")+", and the name asked for is not known")
		default:
			d.Domain = no
			for _, p := range r.Domains {
				if DomainMatch(p, f.Host) {
					d.Domain = yes
				}
			}
			if d.Domain == no {
				d.Why = append(d.Why, f.Host+" is not one of "+strings.Join(r.Domains, ", "))
			}
		}
	}
	if r.Unknown != "" && d.all() != no {
		d.Proto = and(d.Proto, maybe)
		d.Why = append(d.Why, r.Unknown)
	}
	return d
}

func covers(rs []model.PortRange, want model.PortRange) bool {
	for _, r := range rs {
		if r.From <= want.From && r.To >= want.To {
			return true
		}
	}
	return false
}

func portsText(rs []model.PortRange) string {
	if len(rs) == 0 {
		return "any"
	}
	var parts []string
	for _, r := range rs {
		if r.From == r.To {
			parts = append(parts, fmt.Sprint(r.From))
		} else {
			parts = append(parts, fmt.Sprintf("%d-%d", r.From, r.To))
		}
	}
	return strings.Join(parts, ", ")
}

// RuleText is a short description of a rule.
func RuleText(r model.FirewallRule) string {
	if r.Text != "" && len(r.Text) < 160 {
		return r.Text
	}
	s := fmt.Sprintf("%s %s %s → %s port %s", r.Action, r.Protocol, list(r.Sources), list(r.Destinations), portsText(r.Ports))
	if len(r.Domains) > 0 {
		s += " for " + strings.Join(r.Domains, ", ")
	}
	return s
}

func list(xs []string) string {
	if len(xs) == 0 {
		return "any"
	}
	return strings.Join(xs, ", ")
}

func pass(action string) bool {
	switch strings.ToLower(action) {
	case "pass", "allow", "aws:pass":
		return true
	}
	return false
}

func dropping(action string) bool {
	switch strings.ToLower(action) {
	case "drop", "reject", "deny", "aws:drop":
		return true
	}
	return false
}

// Evaluate works out what a firewall does with a flow from the rules that
// were read. A rule PathSight cannot evaluate, or a rule group that was not
// read, makes the answer unknown rather than allowed.
func Evaluate(e *model.Estate, fw *model.Firewall, f Flow) Result {
	res := Result{Firewall: fw.Name, Provider: fw.Provider, Flow: f.String(), Steps: []Step{}}
	if res.Firewall == "" {
		res.Firewall = fw.ID
	}
	stateless, stateful, missing := Groups(e, fw)
	res.Missing = missing
	if len(stateless)+len(stateful) == 0 {
		res.Verdict = NotRead
		res.Summary = "the rules of " + res.Firewall + " were not read, so whether it allows " + f.String() + " is not known"
		return res
	}
	if fw.Provider == model.ProviderAzure {
		return evalAzure(e, fw, stateful, f, res)
	}
	// Stateless groups first, by priority; aws:forward_to_sfe passes to the
	// stateful engine.
	for _, g := range stateless {
		en := newEnv(e, fw, g)
		for _, r := range g.Rules {
			d := en.match(r, f)
			st := Step{Group: g.Name, Rule: r, Detail: strings.Join(d.Why, "; ")}
			switch d.all() {
			case no:
				st.Result = NoMatch
				res.Steps = append(res.Steps, st)
				continue
			case maybe:
				st.Result = Maybe
				res.Steps = append(res.Steps, st)
				res.Verdict = Unknown
				res.Decided = &st
				res.Summary = "stateless rule " + ruleLabel(g.Name, r) + " may match: " + st.Detail
				return res
			}
			st.Result = Match
			res.Steps = append(res.Steps, st)
			switch {
			case pass(r.Action):
				return decided(res, st, Allowed)
			case dropping(r.Action):
				return decided(res, st, Blocked)
			}
			goto stateful // forward to the stateful engine
		}
	}
	if len(fw.Policy.StatelessDefault) > 0 {
		switch fw.Policy.StatelessDefault[0] {
		case "aws:pass":
			res.Verdict, res.Default = Allowed, "aws:pass"
			res.Summary = "no stateless rule matches and the stateless default action is aws:pass, so the stateful rules are skipped"
			return res
		case "aws:drop":
			res.Verdict, res.Default = Blocked, "aws:drop"
			res.Summary = "no stateless rule matches and the stateless default action is aws:drop"
			return res
		}
	}
stateful:
	strict := strings.EqualFold(fw.Policy.StatefulOrder, "STRICT_ORDER") || strings.EqualFold(fw.Policy.StatefulOrder, "strict")
	if strict {
		res.Order = "strict"
		return evalStrict(e, fw, stateful, f, res)
	}
	res.Order = "action"
	return evalActionOrder(e, fw, stateful, f, res)
}

func ruleLabel(group string, r model.FirewallRule) string {
	n := fmt.Sprintf("#%02d", r.Order)
	if r.Name != "" {
		n += " " + r.Name
	} else if r.ID != "" {
		n += " (sid " + r.ID + ")"
	}
	return n + " in " + group
}

func decided(res Result, st Step, verdict string) Result {
	res.Verdict = verdict
	res.Decided = &st
	verb := "allows"
	if verdict == Blocked {
		verb = "blocks"
	}
	res.Summary = "rule " + ruleLabel(st.Group, st.Rule) + " " + verb + " " + res.Flow
	return res
}

func evalStrict(e *model.Estate, fw *model.Firewall, groups []*model.FirewallRuleGroup, f Flow, res Result) Result {
	var firstMaybe *Step
	for _, g := range groups {
		en := newEnv(e, fw, g)
		for _, r := range g.Rules {
			d := en.match(r, f)
			st := Step{Group: g.Name, Rule: r, Detail: strings.Join(d.Why, "; ")}
			switch d.all() {
			case no:
				st.Result = NoMatch
				res.Steps = append(res.Steps, st)
				continue
			case maybe:
				st.Result = Maybe
				res.Steps = append(res.Steps, st)
				if firstMaybe == nil && (pass(r.Action) || dropping(r.Action)) {
					s := st
					firstMaybe = &s
				}
				continue
			}
			if !pass(r.Action) && !dropping(r.Action) {
				st.Result = AlertOnly
				res.Steps = append(res.Steps, st)
				continue
			}
			st.Result = Match
			res.Steps = append(res.Steps, st)
			v := Allowed
			if dropping(r.Action) {
				v = Blocked
			}
			if firstMaybe != nil && pass(firstMaybe.Rule.Action) != pass(r.Action) {
				return unknownBy(res, *firstMaybe, v, st)
			}
			out := decided(res, st, v)
			if v == Blocked {
				out.Closest = closest(e, fw, groups, f, &st)
			}
			return out
		}
	}
	// No rule decided: the stateful default action applies.
	v, def := Allowed, ""
	for _, a := range fw.Policy.StatefulDefault {
		switch a {
		case "aws:drop_strict", "aws:drop_established", "aws:reject_established":
			v, def = Blocked, a
		}
	}
	if firstMaybe != nil && pass(firstMaybe.Rule.Action) != (v == Allowed) {
		return unknownBy(res, *firstMaybe, v, Step{})
	}
	res.Verdict, res.Default = v, def
	if v == Blocked {
		res.Summary = "no rule matches " + res.Flow + " before the implicit drop (" + def + ")"
		res.Closest = closest(e, fw, groups, f, nil)
	} else {
		res.Summary = "no rule matches " + res.Flow + " and the default action lets it through"
	}
	return res
}

func unknownBy(res Result, m Step, otherwise string, by Step) Result {
	res.Verdict = Unknown
	mm := m
	res.Decided = &mm
	res.Summary = "rule " + ruleLabel(m.Group, m.Rule) + " may match (" + m.Detail + "); if it does not, the flow is " + otherwise
	_ = by
	return res
}

func evalActionOrder(e *model.Estate, fw *model.Firewall, groups []*model.FirewallRuleGroup, f Flow, res Result) Result {
	var passYes, dropYes, passMaybe, dropMaybe *Step
	for _, g := range groups {
		en := newEnv(e, fw, g)
		for _, r := range g.Rules {
			d := en.match(r, f)
			st := Step{Group: g.Name, Rule: r, Detail: strings.Join(d.Why, "; ")}
			t := d.all()
			switch t {
			case no:
				st.Result = NoMatch
			case maybe:
				st.Result = Maybe
			default:
				st.Result = Match
			}
			if t != no && !pass(r.Action) && !dropping(r.Action) {
				st.Result = AlertOnly
			}
			res.Steps = append(res.Steps, st)
			s := st
			switch {
			case t == yes && pass(r.Action) && passYes == nil:
				passYes = &s
			case t == yes && dropping(r.Action) && dropYes == nil:
				dropYes = &s
			case t == maybe && pass(r.Action) && passMaybe == nil:
				passMaybe = &s
			case t == maybe && dropping(r.Action) && dropMaybe == nil:
				dropMaybe = &s
			}
		}
	}
	switch {
	case passYes != nil:
		return decided(res, *passYes, Allowed)
	case passMaybe != nil && dropYes != nil:
		return unknownBy(res, *passMaybe, Blocked, *dropYes)
	case dropYes != nil:
		out := decided(res, *dropYes, Blocked)
		out.Closest = closest(e, fw, groups, f, dropYes)
		return out
	case dropMaybe != nil:
		return unknownBy(res, *dropMaybe, Allowed, Step{})
	}
	res.Verdict = Allowed
	res.Summary = "no pass or drop rule matches " + res.Flow + "; with action order the firewall lets it through"
	return res
}

// evalAzure: network rules first, then application rules, each in rule
// collection group and rule collection priority order; deny by default.
func evalAzure(e *model.Estate, fw *model.Firewall, groups []*model.FirewallRuleGroup, f Flow, res Result) Result {
	res.Order = "priority"
	var firstMaybe *Step
	for _, layer := range []string{"network", "application"} {
		for _, g := range groups {
			en := newEnv(e, fw, g)
			for _, r := range g.Rules {
				l := r.Layer
				if l == "" {
					l = "network"
				}
				if l != layer {
					continue
				}
				d := en.match(r, f)
				st := Step{Group: g.Name, Rule: r, Detail: strings.Join(d.Why, "; ")}
				switch d.all() {
				case no:
					st.Result = NoMatch
					res.Steps = append(res.Steps, st)
					continue
				case maybe:
					st.Result = Maybe
					res.Steps = append(res.Steps, st)
					if firstMaybe == nil {
						s := st
						firstMaybe = &s
					}
					continue
				}
				st.Result = Match
				res.Steps = append(res.Steps, st)
				v := Allowed
				if dropping(r.Action) {
					v = Blocked
				}
				if firstMaybe != nil && pass(firstMaybe.Rule.Action) != (v == Allowed) {
					return unknownBy(res, *firstMaybe, v, st)
				}
				out := decided(res, st, v)
				if v == Blocked {
					out.Closest = closest(e, fw, groups, f, &st)
				}
				return out
			}
		}
	}
	if firstMaybe != nil && pass(firstMaybe.Rule.Action) {
		return unknownBy(res, *firstMaybe, Blocked, Step{})
	}
	res.Verdict, res.Default = Blocked, "deny by default"
	res.Summary = "no rule allows " + res.Flow + ": Azure Firewall denies what no rule allows"
	res.Closest = closest(e, fw, groups, f, nil)
	return res
}

// closest finds the allowing rule most like the flow: same destination or
// name first, then same port and protocol.
func closest(e *model.Estate, fw *model.Firewall, groups []*model.FirewallRuleGroup, f Flow, skip *Step) *Step {
	var best *Step
	bestScore := 0
	for _, g := range groups {
		en := newEnv(e, fw, g)
		for _, r := range g.Rules {
			if !pass(r.Action) {
				continue
			}
			if skip != nil && skip.Group == g.Name && skip.Rule.Order == r.Order {
				continue
			}
			d := en.match(r, f)
			if d.all() == yes {
				continue
			}
			score := 0
			if d.Dst == yes && !isAny(r.Destinations) {
				score += 4
			}
			if len(r.Domains) > 0 && d.Domain != no {
				score += 4
			}
			if f.Host != "" && len(r.Domains) > 0 && d.Domain == no && sameParent(r.Domains, f.Host) {
				score += 3
			}
			if d.Port == yes && len(r.Ports) > 0 {
				score += 2
			}
			if d.Proto == yes {
				score++
			}
			if d.Src == yes {
				score++
			}
			if score > bestScore {
				bestScore = score
				s := Step{Group: g.Name, Rule: r, Result: NoMatch, Detail: strings.Join(d.Why, "; ")}
				best = &s
			}
		}
	}
	if bestScore < 3 {
		return nil
	}
	return best
}

func isAny(xs []string) bool {
	return len(xs) == 0 || (len(xs) == 1 && (xs[0] == "any" || xs[0] == "0.0.0.0/0"))
}

// sameParent: the host shares its parent domain with one of the names.
func sameParent(domains []string, host string) bool {
	parent := func(s string) string {
		s = strings.TrimLeft(strings.ToLower(s), "*.")
		if i := strings.Index(s, "."); i >= 0 {
			return s[i+1:]
		}
		return s
	}
	ph := parent(host)
	for _, d := range domains {
		if parent(d) == ph || strings.TrimLeft(strings.ToLower(d), "*.") == ph {
			return true
		}
	}
	return false
}
