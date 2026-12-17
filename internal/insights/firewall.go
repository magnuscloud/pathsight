// Package insights builds the Overview, Firewall insights and DNS & domains
// screens from a scan. Everything here is calculated from configuration that
// was read; nothing is sent to the cloud, and figures that need traffic data
// (flow logs) are reported as not available rather than guessed.
package insights

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/magnuscloud/pathsight/internal/fwrules"
	"github.com/magnuscloud/pathsight/internal/model"
)

// NeedsFlowLogs is shown where a figure needs traffic data.
const NeedsFlowLogs = "not available: needs flow logs, which PathSight does not read"

// Firewalls is the Firewall insights screen.
type Firewalls struct {
	Counts    FirewallCounts `json:"counts"`
	Firewalls []FirewallInfo `json:"firewalls"`
	Rules     []RuleRow      `json:"rules"`
	// Requested compares the requested rules (from the client file's
	// requested-rules export) with what is active and what takes effect.
	Requested *RequestedView `json:"requested,omitempty"`
	// NotAvailable lists what the screen cannot show, and why.
	NotAvailable []string `json:"notAvailable"`
}

type FirewallCounts struct {
	Firewalls     int `json:"firewalls"`
	RulesRead     int `json:"rulesRead"`
	GroupsNotRead int `json:"groupsNotRead"`
	Shadowed      int `json:"shadowed"`
	Conflicts     int `json:"conflicts"`
	Broad         int `json:"broad"`
	Unparsed      int `json:"unparsed"`
	Requested     int `json:"requested"`
	Active        int `json:"active"`
	PendingSync   int `json:"pendingSync"`
	Missing       int `json:"missing"`
	NotEffective  int `json:"notEffective"`
	Drift         int `json:"drift"`
}

type FirewallInfo struct {
	ID          string              `json:"id"`
	Name        string              `json:"name"`
	Provider    string              `json:"provider"`
	Account     string              `json:"account"`
	AccountName string              `json:"accountName"`
	Region      string              `json:"region"`
	Policy      string              `json:"policy"`
	Order       string              `json:"order"`   // strict, action, priority (Azure)
	Default     string              `json:"default"` // what happens when no rule matches
	Groups      []GroupInfo         `json:"groups"`
	Variables   map[string][]string `json:"variables,omitempty"`
	UpdatedAt   time.Time           `json:"updatedAt,omitempty"`
	RulesRead   bool                `json:"rulesRead"`
}

type GroupInfo struct {
	Name      string    `json:"name"`
	Kind      string    `json:"kind"`
	Priority  int       `json:"priority,omitempty"`
	Read      bool      `json:"read"`
	Rules     int       `json:"rules"`
	Unparsed  int       `json:"unparsed,omitempty"`
	UpdatedAt time.Time `json:"updatedAt,omitempty"`
}

// RuleRow is one active rule with what PathSight found about it.
type RuleRow struct {
	Firewall   string             `json:"firewall"`
	FirewallID string             `json:"firewallId"`
	Provider   string             `json:"provider"`
	Group      string             `json:"group"`
	Position   int                `json:"position"` // place in the firewall's evaluation order, from 1
	Rule       model.FirewallRule `json:"rule"`
	// ShadowedBy names the earlier rule that always matches first.
	ShadowedBy string `json:"shadowedBy,omitempty"`
	Conflict   bool   `json:"conflict,omitempty"`
	Broad      string `json:"broad,omitempty"`
	// Requested: requested, withdrawn (the request was removed), not-requested,
	// or "" when no requested rules were given for this group.
	Requested string `json:"requested,omitempty"`
	Unused    string `json:"unused"`
}

type RequestedView struct {
	Source     string         `json:"source"`
	File       string         `json:"file,omitempty"`
	ReadAt     time.Time      `json:"readAt,omitempty"`
	SyncWindow string         `json:"syncWindow,omitempty"`
	Error      string         `json:"error,omitempty"`
	Rows       []RequestedRow `json:"rows"`
}

// Requested-rule statuses.
const (
	ReqActive       = "active"        // a rule allows it and nothing earlier stops it
	ReqPendingSync  = "pending-sync"  // requested recently; the next sync should apply it
	ReqMissing      = "missing"       // requested longer ago than the sync window and not active
	ReqNotEffective = "not-effective" // a rule exists, but an earlier rule decides otherwise
	ReqDrift        = "drift"         // withdrawn, but still active
	ReqRemoved      = "removed"       // withdrawn and gone
	ReqUnknown      = "unknown"       // could not be evaluated
)

type RequestedRow struct {
	model.RequestedRule
	Firewall string `json:"firewall,omitempty"`
	Status   string `json:"status"`
	// Active is the rule that allows the request, if one does.
	Active string `json:"active,omitempty"`
	// Effective is what the firewall does with the requested flow, in order.
	Effective   string `json:"effective"`
	EffectiveBy string `json:"effectiveBy,omitempty"`
	Detail      string `json:"detail"`
	Flow        string `json:"flow,omitempty"`
}

// FirewallInsights builds the Firewall insights screen.
func FirewallInsights(e *model.Estate) Firewalls {
	out := Firewalls{Firewalls: []FirewallInfo{}, Rules: []RuleRow{}, NotAvailable: []string{
		"Unused in the last 30 days and hit counts: " + NeedsFlowLogs + ".",
	}}
	var req []model.RequestedRule
	var reqGroups map[string]bool
	if e.Profile != nil && e.Profile.Requested != nil {
		req = e.Profile.Requested.Rules
		reqGroups = map[string]bool{}
		for _, r := range req {
			if r.RuleGroup != "" {
				reqGroups[r.RuleGroup] = true
			}
		}
	}
	for i := range e.Firewalls {
		fw := &e.Firewalls[i]
		info := firewallInfo(e, fw)
		out.Firewalls = append(out.Firewalls, info)
		out.Counts.Firewalls++
		for _, g := range info.Groups {
			if !g.Read {
				out.Counts.GroupsNotRead++
			}
			out.Counts.Unparsed += g.Unparsed
		}
		shadows := map[string]fwrules.Shadow{}
		for _, s := range fwrules.Shadowed(e, fw) {
			shadows[s.Group+"#"+strconv.Itoa(s.Rule.Order)] = s
		}
		stateless, stateful, _ := fwrules.Groups(e, fw)
		pos := 0
		groups := append(append([]*model.FirewallRuleGroup(nil), stateless...), stateful...)
		if seq := fwrules.Sequence(e, fw); len(seq) > 0 {
			// Azure runs network rules before application rules: list them in
			// the order they are evaluated.
			groups = nil
			for _, g := range stateless {
				for _, r := range g.Rules {
					pos++
					out.Rules = append(out.Rules, ruleRow(e, fw, g, r, pos, shadows, req, reqGroups))
				}
			}
			for _, o := range seq {
				pos++
				out.Rules = append(out.Rules, ruleRow(e, fw, o.Group, o.Rule, pos, shadows, req, reqGroups))
			}
		}
		for _, g := range groups {
			for _, r := range g.Rules {
				pos++
				out.Rules = append(out.Rules, ruleRow(e, fw, g, r, pos, shadows, req, reqGroups))
			}
		}
	}
	for _, r := range out.Rules {
		out.Counts.RulesRead++
		if r.ShadowedBy != "" {
			out.Counts.Shadowed++
		}
		if r.Conflict {
			out.Counts.Conflicts++
		}
		if r.Broad != "" {
			out.Counts.Broad++
		}
	}
	if e.Profile != nil && e.Profile.Requested != nil {
		rq := e.Profile.Requested
		v := &RequestedView{Source: rq.Source, File: rq.File, ReadAt: rq.ReadAt, SyncWindow: rq.SyncWindow, Error: rq.Error, Rows: []RequestedRow{}}
		if v.Source == "" {
			v.Source = "requests"
		}
		window := syncWindow(rq.SyncWindow)
		for _, r := range rq.Rules {
			row := requestedRow(e, r, window)
			v.Rows = append(v.Rows, row)
			out.Counts.Requested++
			switch row.Status {
			case ReqActive:
				out.Counts.Active++
			case ReqPendingSync:
				out.Counts.PendingSync++
			case ReqMissing:
				out.Counts.Missing++
			case ReqNotEffective:
				out.Counts.NotEffective++
			case ReqDrift:
				out.Counts.Drift++
			}
		}
		for _, r := range out.Rules {
			if r.Requested == "not-requested" {
				out.Counts.Drift++
			}
		}
		out.Requested = v
	} else {
		out.NotAvailable = append(out.NotAvailable, "Requested rules: no requested-rules export is set in the client file (pathsight.profile.requested_rules), so only what is active is shown.")
	}
	return out
}

func firewallInfo(e *model.Estate, fw *model.Firewall) FirewallInfo {
	info := FirewallInfo{ID: fw.ID, Name: refName(fw.Ref), Provider: fw.Provider, Account: fw.Account, AccountName: acctName(e, fw.Account),
		Region: fw.Region, Policy: fw.Policy.Name, Variables: fw.Policy.Variables, UpdatedAt: fw.Policy.UpdatedAt, Groups: []GroupInfo{}}
	switch {
	case fw.Provider == model.ProviderAzure:
		info.Order, info.Default = "priority", "deny (Azure Firewall denies what no rule allows)"
	case strings.EqualFold(fw.Policy.StatefulOrder, "STRICT_ORDER") || strings.EqualFold(fw.Policy.StatefulOrder, "strict"):
		info.Order, info.Default = "strict", strings.Join(fw.Policy.StatefulDefault, ", ")
		if info.Default == "" {
			info.Default = "none (traffic no rule matches is passed)"
		}
	default:
		info.Order, info.Default = "action", "pass (action order passes what no drop rule matches)"
	}
	refs := fw.Policy.Groups
	if len(refs) == 0 {
		for _, n := range fw.Policy.StatelessRuleGroups {
			refs = append(refs, model.PolicyGroupRef{Name: n, Kind: "stateless"})
		}
		for _, n := range fw.Policy.StatefulRuleGroups {
			refs = append(refs, model.PolicyGroupRef{Name: n, Kind: "stateful"})
		}
	}
	stateless, stateful, _ := fwrules.Groups(e, fw)
	read := map[string]*model.FirewallRuleGroup{}
	for _, g := range append(stateless, stateful...) {
		read[g.Name] = g
	}
	for _, r := range refs {
		gi := GroupInfo{Name: r.Name, Kind: r.Kind, Priority: r.Priority}
		if g := read[r.Name]; g != nil {
			gi.Read, gi.Rules, gi.Unparsed, gi.UpdatedAt = true, len(g.Rules), g.Unparsed, g.UpdatedAt
			info.RulesRead = true
		}
		info.Groups = append(info.Groups, gi)
	}
	return info
}

func ruleRow(e *model.Estate, fw *model.Firewall, g *model.FirewallRuleGroup, r model.FirewallRule, pos int,
	shadows map[string]fwrules.Shadow, req []model.RequestedRule, reqGroups map[string]bool) RuleRow {
	row := RuleRow{Firewall: refName(fw.Ref), FirewallID: fw.ID, Provider: fw.Provider, Group: g.Name, Position: pos, Rule: r, Unused: NeedsFlowLogs}
	if s, ok := shadows[g.Name+"#"+strconv.Itoa(r.Order)]; ok {
		row.ShadowedBy = label(s.ByGroup, s.By)
		row.Conflict = s.Conflict
	}
	row.Broad = fwrules.Broad(e, fw, g, r)
	if reqGroups[g.Name] && allowing(r.Action) {
		row.Requested = "not-requested"
		for _, q := range req {
			f, _, ok := requestedFlow(e, q)
			if !ok {
				continue
			}
			for _, m := range fwrules.Matching(e, fw, f) {
				if m.Group == g.Name && m.Rule.Order == r.Order {
					if q.Removed {
						if row.Requested == "not-requested" {
							row.Requested = "withdrawn"
						}
					} else {
						row.Requested = "requested"
					}
				}
			}
		}
	}
	return row
}

func allowing(action string) bool {
	a := strings.ToLower(action)
	return a == "pass" || a == "allow"
}

func label(group string, r model.FirewallRule) string {
	n := r.Name
	if n == "" {
		n = r.ID
	}
	s := fmt.Sprintf("#%02d", r.Order)
	if n != "" {
		s += " " + n
	}
	return s + " in " + group
}

// requestedFlow turns a requested rule into a flow to evaluate. ok is false
// when no source or destination address can be worked out.
func requestedFlow(e *model.Estate, r model.RequestedRule) (fwrules.Flow, string, bool) {
	f := fwrules.Flow{Proto: strings.ToLower(r.Proto), Port: r.Port}
	var notes []string
	switch f.Proto {
	case "tls", "https":
		f.Proto = "tcp"
		if f.Port == 0 {
			f.Port = 443
		}
	case "http":
		f.Proto = "tcp"
		if f.Port == 0 {
			f.Port = 80
		}
	case "", "any", "ip":
		f.Proto = "tcp"
	}
	if src, ok := firstHost(r.Source); ok {
		f.Src = src
	} else {
		for _, v := range e.VPCs {
			if v.Account == r.Account && (r.Region == "" || v.Region == r.Region) && len(v.CIDRs) > 0 {
				if a, ok := firstHost(v.CIDRs[0]); ok {
					f.Src = a
					notes = append(notes, "source taken from "+refName(v.Ref))
					break
				}
			}
		}
	}
	if dst, ok := firstHost(r.Destination); ok {
		f.Dst = dst
	} else {
		f.Host = strings.ToLower(strings.TrimSuffix(r.Destination, "."))
		if len(r.IPs) > 0 {
			if a, err := netip.ParseAddr(r.IPs[0]); err == nil {
				f.Dst = a
			}
		}
		if !f.Dst.IsValid() {
			// A name with no address: the rule decides by the name, so any
			// internet address stands in for it.
			f.Dst = netip.MustParseAddr("203.0.113.10")
			notes = append(notes, "address of "+f.Host+" not known; checked by name")
		}
	}
	return f, strings.Join(notes, "; "), f.Src.IsValid() && f.Dst.IsValid()
}

func firstHost(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if a, err := netip.ParseAddr(s); err == nil {
		return a, true
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		a := p.Masked().Addr()
		if p.Bits() < 31 {
			a = a.Next()
		}
		return a, true
	}
	return netip.Addr{}, false
}

// firewallFor picks the firewall a requested rule is meant for: the one
// whose policy uses the named rule group, else one in the same region.
func firewallFor(e *model.Estate, r model.RequestedRule) *model.Firewall {
	if r.RuleGroup != "" {
		for i := range e.Firewalls {
			for _, g := range e.Firewalls[i].Policy.Groups {
				if g.Name == r.RuleGroup {
					return &e.Firewalls[i]
				}
			}
			for _, g := range append(e.Firewalls[i].Policy.StatefulRuleGroups, e.Firewalls[i].Policy.StatelessRuleGroups...) {
				if g == r.RuleGroup {
					return &e.Firewalls[i]
				}
			}
		}
	}
	for i := range e.Firewalls {
		if r.Region == "" || e.Firewalls[i].Region == r.Region {
			return &e.Firewalls[i]
		}
	}
	return nil
}

func requestedRow(e *model.Estate, r model.RequestedRule, window time.Duration) RequestedRow {
	row := RequestedRow{RequestedRule: r, Status: ReqUnknown, Effective: fwrules.Unknown}
	fw := firewallFor(e, r)
	if fw == nil {
		row.Detail = "no firewall in the scan matches this request"
		return row
	}
	row.Firewall = refName(fw.Ref)
	f, note, ok := requestedFlow(e, r)
	if !ok {
		row.Detail = "the source or destination could not be turned into an address"
		return row
	}
	row.Flow = f.String()
	if f.Host != "" {
		row.Flow += " (" + f.Host + ")"
	}
	res := fwrules.Evaluate(e, fw, f)
	row.Effective = res.Verdict
	if res.Decided != nil {
		row.EffectiveBy = label(res.Decided.Group, res.Decided.Rule)
	} else if res.Default != "" {
		row.EffectiveBy = "default action " + res.Default
	}
	match := fwrules.Matching(e, fw, f)
	if len(match) > 0 {
		row.Active = label(match[0].Group, match[0].Rule)
	}
	age := time.Duration(0)
	if !r.RequestedAt.IsZero() {
		age = e.ScannedAt.Sub(r.RequestedAt)
	}
	switch {
	case res.Verdict == fwrules.NotRead:
		row.Status, row.Detail = ReqUnknown, res.Summary
	case r.Removed && len(match) > 0:
		row.Status, row.Detail = ReqDrift, "the request was withdrawn, but "+row.Active+" still allows it"
	case r.Removed:
		row.Status, row.Detail = ReqRemoved, "withdrawn, and no rule allows it any more"
	case len(match) > 0 && res.Verdict == fwrules.Allowed:
		row.Status, row.Detail = ReqActive, "allowed by "+row.EffectiveBy
	case len(match) > 0 && res.Verdict == fwrules.Blocked:
		row.Status, row.Detail = ReqNotEffective, row.Active+" allows it, but "+row.EffectiveBy+" decides first and blocks it"
	case res.Verdict == fwrules.Allowed:
		row.Status, row.Detail = ReqActive, "allowed by "+row.EffectiveBy
	case res.Verdict == fwrules.Unknown:
		row.Status, row.Detail = ReqUnknown, res.Summary
	case !r.RequestedAt.IsZero() && age < window:
		row.Status = ReqPendingSync
		row.Detail = "requested " + ago(age) + "; not active yet"
		if w := e.Profile.Requested.SyncWindow; w != "" {
			row.Detail += "; requests are applied " + w
		}
	default:
		row.Status, row.Detail = ReqMissing, "no rule allows it"
		if !r.RequestedAt.IsZero() {
			row.Detail = "requested " + ago(age) + ", and no rule allows it"
		}
	}
	if note != "" {
		row.Detail += " (" + note + ")"
	}
	return row
}

var windowRE = regexp.MustCompile(`(?i)(\d+)\s*(minute|min|hour|hr|h|day|d)`)

// syncWindow reads "every 4 hours" or "30 minutes"; default one day.
func syncWindow(s string) time.Duration {
	m := windowRE.FindStringSubmatch(s)
	if m == nil {
		return 24 * time.Hour
	}
	n, _ := strconv.Atoi(m[1])
	switch strings.ToLower(m[2])[0] {
	case 'm':
		return time.Duration(n) * time.Minute
	case 'd':
		return time.Duration(n) * 24 * time.Hour
	}
	return time.Duration(n) * time.Hour
}

func ago(d time.Duration) string {
	n, unit := int(d.Hours()/24), "day"
	switch {
	case d < time.Hour:
		n, unit = int(d.Minutes()), "minute"
	case d < 48*time.Hour:
		n, unit = int(d.Hours()), "hour"
	}
	if n != 1 {
		unit += "s"
	}
	return fmt.Sprintf("%d %s ago", n, unit)
}

func refName(r model.Ref) string {
	if r.Name != "" {
		return r.Name
	}
	if i := strings.LastIndex(r.ID, "/"); i >= 0 {
		return r.ID[i+1:]
	}
	return r.ID
}

func acctName(e *model.Estate, id string) string {
	for _, a := range e.Accounts {
		if a.ID == id && a.Name != "" {
			return a.Name
		}
	}
	return id
}
