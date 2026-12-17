// Package fwrules reads firewall rules (AWS Network Firewall Suricata rules,
// five-tuple rules and domain lists; Azure Firewall rule collections) into
// the model, evaluates a flow against them in the order the firewall would,
// and finds rules that can never take effect. It never changes a rule.
package fwrules

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/magnuscloud/pathsight/internal/model"
)

// headerRE splits a Suricata rule into action, protocol, the five-tuple and
// its options.
var headerRE = regexp.MustCompile(`^\s*(\w+)\s+(\S+)\s+(.+?)\s+(->|<>)\s+(.+?)\s*\((.*)\)\s*$`)

// Options that change what a rule matches beyond what PathSight reads make
// the rule unknown; these are known not to.
var harmless = map[string]bool{
	"msg": true, "sid": true, "rev": true, "gid": true, "flow": true, "classtype": true, "metadata": true,
	"priority": true, "reference": true, "nocase": true, "noalert": true, "target": true,
}

// domainBuffers are the sticky buffers that hold a host name.
var domainBuffers = map[string]bool{"tls.sni": true, "http.host": true, "tls_sni": true, "http_host": true}

// ParseSuricata reads Suricata-compatible rules, one per line ("\" continues
// a line; "#" starts a comment). vars resolves $PORT variables used in port
// fields; address variables are kept as written and resolved when a flow is
// evaluated, because their default depends on the firewall.
func ParseSuricata(text string, vars map[string][]string) []model.FirewallRule {
	var out []model.FirewallRule
	text = strings.ReplaceAll(text, "\\\n", " ")
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		r := parseRule(line, vars)
		r.Order = len(out) + 1
		out = append(out, r)
	}
	return out
}

func parseRule(line string, vars map[string][]string) model.FirewallRule {
	r := model.FirewallRule{Text: line}
	m := headerRE.FindStringSubmatch(line)
	if m == nil {
		r.Action, r.Protocol = "unknown", "ip"
		r.Unknown = "the rule could not be read"
		return r
	}
	r.Action, r.Protocol = strings.ToLower(m[1]), strings.ToLower(m[2])
	src, dst := fields(m[3]), fields(m[5])
	if len(src) != 2 || len(dst) != 2 {
		r.Unknown = "the addresses and ports could not be read"
		return r
	}
	r.Both = m[4] == "<>"
	r.Sources, r.Destinations = addrList(src[0]), addrList(dst[0])
	var why string
	r.SourcePorts, why = PortList(src[1], vars)
	if why != "" {
		r.Unknown = why
	}
	r.Ports, why = PortList(dst[1], vars)
	if why != "" && r.Unknown == "" {
		r.Unknown = why
	}
	options(&r, m[6])
	return r
}

// fields splits on spaces outside brackets.
func fields(s string) []string {
	var out []string
	depth, start := 0, -1
	for i, c := range s {
		switch {
		case c == '[':
			depth++
		case c == ']':
			depth--
		}
		if c == ' ' || c == '\t' {
			if depth == 0 && start >= 0 {
				out = append(out, s[start:i])
				start = -1
			}
			continue
		}
		if start < 0 {
			start = i
		}
	}
	if start >= 0 {
		out = append(out, s[start:])
	}
	return out
}

// addrList flattens "[10.0.0.0/8, !10.1.0.0/16]" into its entries.
func addrList(s string) []string {
	s = strings.TrimSpace(s)
	neg := ""
	if strings.HasPrefix(s, "![") {
		neg, s = "!", s[1:]
	}
	s = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
	var out []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if strings.EqualFold(p, "any") {
			p = "any"
		}
		out = append(out, neg+p)
	}
	return out
}

// PortList reads "any", "443", "[80,443]", "1024:65535", "1024:" or a $VAR.
// A negated port makes the rule unknown.
func PortList(s string, vars map[string][]string) ([]model.PortRange, string) {
	s = strings.TrimSpace(s)
	if s == "" || strings.EqualFold(s, "any") {
		return nil, ""
	}
	s = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
	var out []model.PortRange
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if strings.HasPrefix(p, "!") {
			return nil, "it excludes ports (" + p + "), which PathSight does not evaluate"
		}
		if strings.HasPrefix(p, "$") {
			vals, ok := vars[strings.TrimPrefix(p, "$")]
			if !ok {
				return nil, "its port variable " + p + " was not read"
			}
			for _, v := range vals {
				rs, why := PortList(v, nil)
				if why != "" {
					return nil, why
				}
				if rs == nil {
					return nil, ""
				}
				out = append(out, rs...)
			}
			continue
		}
		pr, ok := portRange(p)
		if !ok {
			return nil, "its port " + p + " could not be read"
		}
		out = append(out, pr)
	}
	return out, ""
}

func portRange(p string) (model.PortRange, bool) {
	a, b, isRange := strings.Cut(p, ":")
	if !isRange {
		a, b, isRange = strings.Cut(p, "-")
	}
	from, to := 0, 65535
	var err error
	if a != "" {
		if from, err = strconv.Atoi(a); err != nil {
			return model.PortRange{}, false
		}
	}
	if !isRange {
		return model.PortRange{From: from, To: from}, true
	}
	if b != "" {
		if to, err = strconv.Atoi(b); err != nil {
			return model.PortRange{}, false
		}
	}
	return model.PortRange{From: from, To: to}, true
}

// options reads the parts of the options PathSight understands: the
// message, the sid, and host names under tls.sni or http.host.
func options(r *model.FirewallRule, s string) {
	var buffer string
	var pending string // last content, waiting for endswith/startswith
	var ends, starts bool
	flush := func() {
		if pending == "" {
			return
		}
		d := strings.ToLower(pending)
		if ends && !starts && !strings.HasPrefix(d, ".") {
			d = "*" + d // any name ending in it; startswith too makes it exact
		}
		r.Domains = append(r.Domains, d)
		pending, ends, starts = "", false, false
	}
	for _, opt := range splitOptions(s) {
		key, val, _ := strings.Cut(opt, ":")
		key, val = strings.ToLower(strings.TrimSpace(key)), strings.TrimSpace(val)
		switch {
		case key == "msg":
			r.Name = strings.Trim(val, `"`)
		case key == "sid":
			r.ID = val
		case domainBuffers[key]:
			flush()
			buffer = key
		case key == "content":
			if buffer == "" {
				if r.Unknown == "" {
					r.Unknown = "it matches packet content, which PathSight does not evaluate"
				}
				continue
			}
			flush()
			pending = strings.Trim(val, `"`)
		case key == "endswith" || key == "dotprefix":
			ends = true
			if key == "dotprefix" && pending != "" && !strings.HasPrefix(pending, ".") {
				pending = "." + pending
			}
		case key == "startswith":
			starts = true
		case key == "isdataat" || key == "bsize":
			// anchors that keep an exact host name exact
		case harmless[key]:
		default:
			if r.Unknown == "" {
				r.Unknown = fmt.Sprintf("it uses %q, which PathSight does not evaluate", key)
			}
		}
	}
	flush()
}

// splitOptions splits on semicolons outside quotes.
func splitOptions(s string) []string {
	var out []string
	var b strings.Builder
	quoted, esc := false, false
	for _, c := range s {
		switch {
		case esc:
			esc = false
		case c == '\\':
			esc = true
		case c == '"':
			quoted = !quoted
		case c == ';' && !quoted:
			if t := strings.TrimSpace(b.String()); t != "" {
				out = append(out, t)
			}
			b.Reset()
			continue
		}
		b.WriteRune(c)
	}
	if t := strings.TrimSpace(b.String()); t != "" {
		out = append(out, t)
	}
	return out
}

// DomainListRules turns an AWS domain list rule group into the rules AWS
// generates from it: a pass (or drop) for each listed domain over TLS SNI
// and HTTP host, and for an allow list a drop of every other TLS and HTTP
// flow from HOME_NET.
func DomainListRules(domains, targets []string, kind string) []model.FirewallRule {
	action := "pass"
	switch strings.ToUpper(kind) {
	case "DENYLIST":
		action = "drop"
	case "REJECTLIST":
		action = "reject"
	}
	var out []model.FirewallRule
	add := func(r model.FirewallRule) {
		r.Order = len(out) + 1
		out = append(out, r)
	}
	for _, t := range targets {
		proto := "tls"
		if strings.EqualFold(t, "HTTP_HOST") {
			proto = "http"
		}
		ds := make([]string, 0, len(domains))
		for _, d := range domains {
			ds = append(ds, strings.ToLower(d))
		}
		add(model.FirewallRule{Action: action, Protocol: proto, Sources: []string{"$HOME_NET"}, Destinations: []string{"any"}, Domains: ds,
			Name: strings.ToLower(kind) + " " + proto, Text: action + " " + proto + " $HOME_NET any -> any any (" + strings.Join(ds, ", ") + ")"})
	}
	if action == "pass" {
		for _, t := range targets {
			proto := "tls"
			if strings.EqualFold(t, "HTTP_HOST") {
				proto = "http"
			}
			add(model.FirewallRule{Action: "drop", Protocol: proto, Sources: []string{"$HOME_NET"}, Destinations: []string{"any"},
				Name: "allow list: drop other " + proto, Text: "drop " + proto + " $HOME_NET any -> any any (not on the allow list)"})
		}
	}
	return out
}

// FiveTuple builds a rule from AWS's structured stateful rule fields.
func FiveTuple(action, proto, src, srcPort, dir, dst, dstPort, sid string, vars map[string][]string) model.FirewallRule {
	arrow := "->"
	if strings.EqualFold(dir, "ANY") {
		arrow = "<>"
	}
	text := fmt.Sprintf("%s %s %s %s %s %s %s (sid:%s;)", strings.ToLower(action), strings.ToLower(proto), src, srcPort, arrow, dst, dstPort, sid)
	return parseRule(text, vars)
}
