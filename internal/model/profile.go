package model

import (
	"strings"
	"time"
)

// Profile is the optional client-specific part of a client file. Every field
// is a plain setting with a neutral default, so the same build serves any
// client: nothing about one client's platform is built in.
type Profile struct {
	// Stages names the environments in the order the Overview shows them,
	// such as dev, test, prod. Accounts get their stage from pathsight_stage
	// in the client file (or from their name); stages not listed here still
	// show, after these.
	Stages []string `json:"stages,omitempty"`
	// StageLabels maps a stage to the label to show for it ("test": "INT").
	StageLabels map[string]string `json:"stageLabels,omitempty"`

	// Requested is what people asked the firewall to allow, exported from the
	// client's own request tool. Without it Firewall insights shows only what
	// is active.
	Requested *RequestedRules `json:"requested,omitempty"`

	DNS DNSProfile `json:"dns,omitempty"`
}

// RequestedRules is the requested firewall configuration.
type RequestedRules struct {
	// Source names where the requests come from, as shown in the UI, such as
	// "request tool". Default: "requests".
	Source string          `json:"source,omitempty"`
	File   string          `json:"file,omitempty"` // the file it was read from
	ReadAt time.Time       `json:"readAt,omitempty"`
	Rules  []RequestedRule `json:"rules"`
	// SyncWindow says how often requested rules are applied, such as "every
	// 4 hours"; it explains why a new request is not active yet.
	SyncWindow string `json:"syncWindow,omitempty"`
	// Error says why the requested-rules file could not be read.
	Error string `json:"error,omitempty"`
}

// RequestedRule is one requested firewall opening.
type RequestedRule struct {
	// Destination is a host name (TLS SNI or HTTP host) or an address or CIDR.
	Destination string   `json:"destination"`
	IPs         []string `json:"ips,omitempty"` // addresses the name is expected to resolve to
	Proto       string   `json:"proto,omitempty"`
	Port        int      `json:"port,omitempty"`
	Source      string   `json:"source,omitempty"` // CIDR the traffic comes from, if known
	Account     string   `json:"account,omitempty"`
	Stage       string   `json:"stage,omitempty"`
	Region      string   `json:"region,omitempty"`
	RuleGroup   string   `json:"ruleGroup,omitempty"` // the rule group it should land in
	// Removed: the request was withdrawn, so the rule should not be active.
	Removed     bool      `json:"removed,omitempty"`
	RequestedAt time.Time `json:"requestedAt,omitempty"`
}

// DNSProfile are the client's DNS conventions.
type DNSProfile struct {
	// HubVPCs must be associated with every private zone so the hub (and
	// on-prem, through the inbound resolver) can resolve it. Default: the
	// VPCs that hold an inbound Resolver endpoint.
	HubVPCs []string `json:"hubVpcs,omitempty"`
	// ZoneSuffixes are the domains private zones are expected to live under.
	// A zone outside them is reported as not following the naming.
	ZoneSuffixes []string `json:"zoneSuffixes,omitempty"`
	// LegacySuffixes are older domains that should be gone once a team has
	// moved to the new naming; zones still under them are reported.
	LegacySuffixes []string `json:"legacySuffixes,omitempty"`
}

// StageLabel returns the label to show for a stage.
func (p *Profile) StageLabel(stage string) string {
	if p != nil {
		if l := p.StageLabels[stage]; l != "" {
			return l
		}
	}
	if stage == "" {
		return "no stage"
	}
	return strings.ToUpper(stage)
}

// StageOrder returns the stages to show, in order: the profile's first,
// then the known ones, then the rest of the given stages.
func (p *Profile) StageOrder(present []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	has := map[string]bool{}
	for _, s := range present {
		has[s] = true
	}
	if p != nil {
		for _, s := range p.Stages {
			if has[s] {
				add(s)
			}
		}
	}
	for _, s := range KnownStages {
		if has[s] {
			add(s)
		}
	}
	for _, s := range present {
		add(s)
	}
	return out
}
