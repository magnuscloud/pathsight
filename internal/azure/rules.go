package azure

import (
	"fmt"
	"sort"
	"strings"

	"github.com/magnuscloud/pathsight/internal/fwrules"
	"github.com/magnuscloud/pathsight/internal/model"
)

// collectionRules turns Azure rule collections (policy rule collection groups
// or classic firewall rule collections) into rules in evaluation order:
// collection priority, then the rule's place in its collection. NAT (DNAT)
// collections are for inbound traffic from the internet and are not
// evaluated here.
func collectionRules(collections []any, classicLayer string) []model.FirewallRule {
	type coll struct {
		name     string
		priority float64
		action   string
		rules    []any
		layer    string
	}
	var cs []coll
	for _, c := range collections {
		cm, _ := c.(map[string]any)
		if cm == nil {
			continue
		}
		p := cm
		if pp := props(cm); pp != nil {
			p = pp // classic collections keep their fields under properties
		}
		if t, _ := cm["ruleCollectionType"].(string); strings.Contains(t, "Nat") {
			continue
		}
		name, _ := cm["name"].(string)
		prio, _ := p["priority"].(float64)
		action := strings.ToLower(str(p, "action", "type"))
		rules, _ := p["rules"].([]any)
		cs = append(cs, coll{name, prio, action, rules, classicLayer})
	}
	sort.SliceStable(cs, func(i, j int) bool { return cs[i].priority < cs[j].priority })
	var out []model.FirewallRule
	for _, c := range cs {
		for _, r := range c.rules {
			rm, _ := r.(map[string]any)
			if rm == nil {
				continue
			}
			for _, fr := range azureRule(rm, c.layer) {
				fr.Action, fr.Collection = c.action, c.name
				fr.Order = len(out) + 1
				fr.Text = fmt.Sprintf("%s / %s: %s", c.name, fr.Name, fwrules.RuleText(fr))
				out = append(out, fr)
			}
		}
	}
	return out
}

// azureRule reads one network or application rule. A network rule with
// several protocols becomes one rule per protocol.
func azureRule(m map[string]any, layer string) []model.FirewallRule {
	name, _ := m["name"].(string)
	kind, _ := m["ruleType"].(string)
	if kind == "" {
		kind = layer
	}
	base := model.FirewallRule{Name: name, Sources: strs(m["sourceAddresses"])}
	var unknown []string
	if len(strs(m["sourceIpGroups"])) > 0 || len(strs(m["destinationIpGroups"])) > 0 {
		unknown = append(unknown, "it uses IP groups, which PathSight does not read")
	}
	if strings.Contains(strings.ToLower(kind), "application") {
		base.Layer = "application"
		base.Domains = strs(m["targetFqdns"])
		if len(strs(m["fqdnTags"])) > 0 || len(strs(m["webCategories"])) > 0 || len(strs(m["targetUrls"])) > 0 {
			unknown = append(unknown, "it uses FQDN tags, web categories or URLs, which PathSight does not evaluate")
		}
		base.Unknown = strings.Join(unknown, "; ")
		var out []model.FirewallRule
		protos, _ := m["protocols"].([]any)
		for _, p := range protos {
			pm, _ := p.(map[string]any)
			t := strings.ToLower(str(pm, "protocolType"))
			port, _ := pm["port"].(float64)
			r := base
			switch t {
			case "https":
				r.Protocol = "tls"
			case "http":
				r.Protocol = "http"
			default:
				r.Protocol = "tcp"
			}
			if port > 0 {
				r.Ports = []model.PortRange{{From: int(port), To: int(port)}}
			}
			out = append(out, r)
		}
		if len(out) == 0 {
			r := base
			r.Protocol = "tls"
			r.Ports = []model.PortRange{{From: 443, To: 443}}
			out = append(out, r)
		}
		return out
	}
	base.Layer = "network"
	base.Destinations = strs(m["destinationAddresses"])
	base.Domains = strs(m["destinationFqdns"])
	for _, p := range strs(m["destinationPorts"]) {
		if p == "*" {
			base.Ports = nil
			break
		}
		rs, why := fwrules.PortList(p, nil)
		if why != "" {
			unknown = append(unknown, why)
		}
		base.Ports = append(base.Ports, rs...)
	}
	base.Unknown = strings.Join(unknown, "; ")
	protos := strs(m["ipProtocols"])
	if len(protos) == 0 {
		protos = strs(m["protocols"]) // classic network rules
	}
	var out []model.FirewallRule
	for _, p := range protos {
		r := base
		switch strings.ToLower(p) {
		case "tcp":
			r.Protocol = "tcp"
		case "udp":
			r.Protocol = "udp"
		case "icmp":
			r.Protocol = "icmp"
		default:
			r.Protocol = "ip"
		}
		out = append(out, r)
	}
	if len(out) == 0 {
		base.Protocol = "ip"
		out = append(out, base)
	}
	return out
}
