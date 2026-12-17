package model

import "time"

// FirewallRuleGroup is the rules of one AWS Network Firewall rule group or one
// Azure Firewall rule collection group, as read. PathSight only reads them:
// the rules are evaluated against a flow in internal/fwrules.
type FirewallRuleGroup struct {
	Ref
	ARN  string `json:"arn,omitempty"`
	Kind string `json:"kind"` // stateful, stateless
	// Order is how the rules inside are evaluated: strict (in the order
	// listed) or action (pass, then drop, reject and alert).
	Order string         `json:"order,omitempty"`
	Rules []FirewallRule `json:"rules"`
	// Variables are the group's IP sets and port sets ($HOME_NET, $WEB_PORTS).
	Variables map[string][]string `json:"variables,omitempty"`
	// Unparsed counts rules that were read but use keywords PathSight does
	// not evaluate; they are kept with Unknown set.
	Unparsed  int       `json:"unparsed,omitempty"`
	UpdatedAt time.Time `json:"updatedAt,omitempty"` // when the group was last changed, if the cloud says
	Capacity  int32     `json:"capacity,omitempty"`
}

// FirewallRule is one rule in evaluation order within its group.
type FirewallRule struct {
	Order  int    `json:"order"`          // position within the group, from 1
	ID     string `json:"id,omitempty"`   // Suricata sid, or the rule's name (Azure)
	Name   string `json:"name,omitempty"` // msg, or the rule's name
	Action string `json:"action"`         // pass, drop, reject, alert (AWS); allow, deny (Azure)
	// Protocol is tcp, udp, icmp, ip (any), or an application protocol such
	// as tls or http that runs over TCP.
	Protocol     string      `json:"protocol"`
	Sources      []string    `json:"sources,omitempty"`      // CIDRs, "any", $VARIABLES, !negations
	SourcePorts  []PortRange `json:"sourcePorts,omitempty"`  // empty: any
	Destinations []string    `json:"destinations,omitempty"` // as Sources
	Ports        []PortRange `json:"ports,omitempty"`        // destination ports; empty: any
	// Domains are TLS SNI or HTTP host names; a leading dot means the domain
	// and every name under it.
	Domains    []string `json:"domains,omitempty"`
	Both       bool     `json:"both,omitempty"`       // <> : either direction
	Collection string   `json:"collection,omitempty"` // Azure rule collection name
	// Layer orders Azure rules: network rules are processed before
	// application rules whatever their priority.
	Layer string `json:"layer,omitempty"`
	Text  string `json:"text,omitempty"` // the rule as written, for evidence
	// Unknown says why PathSight cannot tell whether the rule matches a flow.
	Unknown string `json:"unknown,omitempty"`
}

// PolicyGroupRef is a rule group a firewall policy uses, with its priority.
type PolicyGroupRef struct {
	Name     string `json:"name"`
	ID       string `json:"id,omitempty"` // ARN or Azure resource ID
	Kind     string `json:"kind"`         // stateful, stateless
	Priority int    `json:"priority,omitempty"`
}
