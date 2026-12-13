// Package findings turns an estate into a ranked list of problems: paths that
// skip a firewall or come back another way, hybrid links at one location,
// overlapping ranges, DNS gaps, tunnels that are down and accounts that could
// not be read. Every finding says what it rests on, what it means and how to
// fix it. A check that could not run is listed as skipped, never as passed.
package findings

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/magnuscloud/pathsight/internal/hybrid"
	"github.com/magnuscloud/pathsight/internal/model"
	"github.com/magnuscloud/pathsight/internal/resolve"
	"github.com/magnuscloud/pathsight/internal/trace"
)

// Ruleset is the version of the rules. It changes whenever a rule does, so a
// report can say which rules produced it.
const Ruleset = "2026.12.1"

// Severities, most urgent first.
const (
	High    = "high"
	Medium  = "medium"
	Low     = "low"
	Unknown = "unknown"
)

var rank = map[string]int{High: 0, Medium: 1, Low: 2, Unknown: 3}

// Finding is one problem.
type Finding struct {
	ID       string   `json:"id"`
	Rule     string   `json:"rule"`
	Severity string   `json:"severity"`
	Title    string   `json:"title"`
	Summary  string   `json:"summary"`
	Evidence []string `json:"evidence,omitempty"`
	Impact   string   `json:"impact"`
	Fix      string   `json:"fix"`
	Provider string   `json:"provider,omitempty"`
	// Accounts the finding is about, so stage and region filters apply.
	Accounts []string `json:"accounts,omitempty"`
	// Trace, when set, opens the path in the Path Analyzer.
	Trace *trace.Preset `json:"trace,omitempty"`
}

// Check is one rule and whether it ran.
type Check struct {
	Rule   string `json:"rule"`
	Title  string `json:"title"`
	Ran    bool   `json:"ran"`
	Reason string `json:"reason,omitempty"` // why it was skipped
	Found  int    `json:"found"`
}

// Report is the findings of an estate.
type Report struct {
	Ruleset  string         `json:"ruleset"`
	Counts   map[string]int `json:"counts"`
	Findings []Finding      `json:"findings"`
	Checks   []Check        `json:"checks"`
}

type builder struct {
	e      *model.Estate
	out    []Finding
	checks []Check
	rule   string
}

func (b *builder) run(rule, title string, skip string, f func()) {
	c := Check{Rule: rule, Title: title}
	if skip != "" {
		c.Reason = skip
		b.checks = append(b.checks, c)
		return
	}
	before := len(b.out)
	b.rule = rule
	f()
	c.Ran, c.Found = true, len(b.out)-before
	b.checks = append(b.checks, c)
}

func (b *builder) add(f Finding) {
	f.Rule = b.rule
	b.out = append(b.out, f)
}

// Build runs every rule on an estate.
func Build(e *model.Estate) Report {
	b := &builder{e: e}
	opts := trace.Options(e)
	clientSites := []trace.Place{}
	for _, s := range opts.Sites {
		if siteSource(e, s.ID) == "client-file" {
			clientSites = append(clientSites, s)
		}
	}
	workloads := []trace.Place{}
	for _, p := range opts.Clouds {
		if !hubAccount(e, p.Account) && !hasFirewall(e, p.ID) {
			workloads = append(workloads, p)
		}
	}

	noSites := ""
	if len(clientSites) == 0 {
		noSites = "no on-prem sites in the client file"
	}
	b.run("paths", "Paths to on-prem and across clouds", noSites, func() { b.paths(workloads, clientSites) })
	b.run("egress", "Internet traffic and the firewall", none(len(e.Firewalls) == 0, "no firewall in the scan"), func() { b.egress(workloads) })
	b.run("hybrid", "Hybrid link resilience", none(len(e.DXConnections) == 0, "no Direct Connect or ExpressRoute in the scan"), b.hybrid)
	b.run("vpn", "VPN tunnels", none(len(e.VPNs) == 0, "no VPN connections in the scan"), b.vpn)
	b.run("overlap", "Overlapping address ranges", "", b.overlap)
	b.run("appliance-mode", "Appliance mode on inspection attachments", none(len(e.Firewalls) == 0 || len(e.TGWs) == 0, "no firewall behind a transit gateway"), b.applianceMode)
	b.run("dns", "On-prem names from each network", none(!hasDomains(e), "no on-prem DNS domains in the client file"), b.dns)
	b.run("coverage", "Accounts and subscriptions read", "", b.coverage)

	sort.SliceStable(b.out, func(i, j int) bool { return rank[b.out[i].Severity] < rank[b.out[j].Severity] })
	r := Report{Ruleset: Ruleset, Counts: map[string]int{High: 0, Medium: 0, Low: 0, Unknown: 0}, Findings: b.out, Checks: b.checks}
	if r.Findings == nil {
		r.Findings = []Finding{}
	}
	for i := range r.Findings {
		r.Findings[i].ID = fmt.Sprintf("F-%03d", i+1)
		r.Counts[r.Findings[i].Severity]++
	}
	return r
}

func none(cond bool, why string) string {
	if cond {
		return why
	}
	return ""
}

// paths traces every workload network to every on-prem site, and across
// clouds, and reports asymmetric routes and firewall bypasses. Paths that
// share a cause are one finding.
func (b *builder) paths(workloads []trace.Place, sites []trace.Place) {
	type group struct {
		f     Finding
		paths []string
	}
	groups := map[string]*group{}
	order := []string{}
	unknown := map[string]*group{}
	var unknownOrder []string
	check := func(from trace.Place, toIP, toVPC, toSite, toLabel string) {
		f, err1 := trace.ParseEndpoint(b.e, from.Example, from.ID, "")
		t, err2 := trace.ParseEndpoint(b.e, toIP, toVPC, toSite)
		if err1 != nil || err2 != nil {
			return
		}
		r := trace.Trace(b.e, f, t)
		label := short(from.Name) + " → " + toLabel
		preset := &trace.Preset{Label: label, From: from.Example, FromVPC: from.ID, To: toIP, ToVPC: toVPC, ToSite: toSite}
		if r.Verdict == trace.Unknown {
			why := r.Forward.Reason
			if r.Forward.Verdict != trace.Unknown {
				why = r.Return.Reason
			}
			if g, ok := unknown[why]; ok {
				g.paths = append(g.paths, label)
			} else {
				unknown[why] = &group{f: Finding{Severity: Unknown, Title: "Path cannot be judged", Summary: why,
					Impact:   "PathSight shows these paths as unknown, never as reachable or not reachable.",
					Fix:      "Scan the account, subscription or peer that the path crosses, then trace it again.",
					Provider: from.Provider, Accounts: []string{from.Account}, Trace: preset}, paths: []string{label}}
				unknownOrder = append(unknownOrder, why)
			}
			return
		}
		if r.Verdict != trace.Reachable || !r.Asymmetric {
			return
		}
		key := r.Bypass + "|" + strings.Join(r.Forward.Links, ",") + "|" + strings.Join(r.Return.Links, ",")
		if g, ok := groups[key]; ok {
			g.paths = append(g.paths, label)
			g.f.Accounts = appendNew(g.f.Accounts, from.Account)
			return
		}
		f2 := Finding{Provider: from.Provider, Accounts: []string{from.Account}, Trace: preset}
		route := fmt.Sprintf("forward over %s, return over %s", orDirect(r.Forward.Links), orDirect(r.Return.Links))
		if strings.Join(r.Forward.Links, ",") == strings.Join(r.Return.Links, ",") {
			route = "both ways over " + orDirect(r.Forward.Links)
		}
		if r.Bypass != "" {
			f2.Severity, f2.Title = High, "Asymmetric path with firewall bypass"
			f2.Summary = fmt.Sprintf("Traffic goes through %s in one direction only (%s).", r.Bypass, route)
			f2.Impact = "A stateful firewall that sees only one direction drops the flow, so these connections fail or hang."
			f2.Fix = fmt.Sprintf("Send the return traffic through %s too: route the gateway or VPN side through the firewall (an Azure GatewaySubnet route table, or the TGW route table the hybrid attachment uses), or stop the forward path using it.", r.Bypass)
		} else {
			f2.Severity, f2.Title = Medium, "Asymmetric path"
			f2.Summary = "Forward and return traffic take different links (" + route + ")."
			f2.Impact = "Works while both links are up, but troubleshooting is harder and anything stateful on one link sees half the flow."
			f2.Fix = "Make both ends prefer the same link: match static routes with BGP preferences, or advertise the same prefixes over both."
		}
		f2.Evidence = append(f2.Evidence, r.Notes...)
		groups[key] = &group{f: f2, paths: []string{label}}
		order = append(order, key)
	}
	for _, w := range workloads {
		for _, s := range sites {
			check(w, s.Example, "", s.ID, s.Name)
		}
	}
	// Across clouds: each workload to the first workload of the other cloud.
	first := map[string]trace.Place{}
	for _, w := range workloads {
		if _, ok := first[w.Provider]; !ok {
			first[w.Provider] = w
		}
	}
	if len(first) > 1 {
		for _, w := range workloads {
			for p, o := range first {
				if p != w.Provider {
					check(w, o.Example, o.ID, "", short(o.Name))
				}
			}
		}
	}
	for _, k := range order {
		g := groups[k]
		g.f.Evidence = append([]string{"Paths: " + strings.Join(g.paths, ", ")}, g.f.Evidence...)
		b.add(g.f)
	}
	for _, k := range unknownOrder {
		g := unknown[k]
		g.f.Evidence = []string{"Paths: " + strings.Join(g.paths, ", ")}
		b.add(g.f)
	}
}

// egress flags workload networks whose internet traffic leaves without going
// through a firewall when the same cloud has one.
func (b *builder) egress(workloads []trace.Place) {
	fwProv := map[string]bool{}
	for _, f := range b.e.Firewalls {
		fwProv[f.Provider] = true
	}
	for _, w := range workloads {
		if !fwProv[w.Provider] {
			continue
		}
		from, err := trace.ParseEndpoint(b.e, w.Example, w.ID, "")
		if err != nil {
			continue
		}
		to, _ := trace.ParseEndpoint(b.e, "8.8.8.8", "", "")
		p := trace.Forward(b.e, from, to)
		if p.Verdict != trace.Reached || len(p.Firewalls) > 0 {
			continue
		}
		last := ""
		if len(p.Hops) > 0 {
			last = p.Hops[0].Decided
		}
		b.add(Finding{Severity: Medium, Title: "Internet traffic skips the firewall", Provider: w.Provider, Accounts: []string{w.Account},
			Summary:  fmt.Sprintf("%s reaches the internet directly, though the scan has an %s firewall.", w.Name, providerName(w.Provider)),
			Evidence: []string{"First hop: " + last},
			Impact:   "Outbound traffic from this network is not inspected or logged by the firewall.",
			Fix:      "Add a default route (0.0.0.0/0) to the firewall in this network's route table.",
			Trace:    &trace.Preset{Label: short(w.Name) + " → internet", From: w.Example, FromVPC: w.ID, To: "8.8.8.8"}})
	}
}

func (b *builder) hybrid() {
	v := hybrid.Build(b.e)
	for _, r := range v.Resilience {
		if r.Tier != hybrid.TierNone && r.Tier != hybrid.TierSingle {
			continue
		}
		kind := "Direct Connect"
		if r.Provider == model.ProviderAzure {
			kind = "ExpressRoute"
		}
		locs := []string{}
		for _, l := range r.Locations {
			locs = append(locs, fmt.Sprintf("%s (%d)", l.Name, l.Links))
		}
		title := kind + " at a single location"
		if r.Target != "" {
			title += " (" + r.Target + " tier)"
		}
		b.add(Finding{Severity: High, Title: title, Provider: r.Provider,
			Summary:  fmt.Sprintf("%s has %d link(s), all at %s.", r.Name, r.Links, strings.Join(locs, ", ")),
			Evidence: []string{"Locations: " + strings.Join(locs, ", ")},
			Impact:   "One facility outage cuts every " + kind + " path; traffic falls back to VPN if one is routed, or stops.",
			Fix:      firstNonEmpty(r.Next, "Add a link at a second location.")})
	}
}

func (b *builder) vpn() {
	for _, v := range b.e.VPNs {
		if len(v.Tunnels) == 0 {
			continue
		}
		down := 0
		for _, t := range v.Tunnels {
			if !strings.EqualFold(t.Status, "UP") {
				down++
			}
		}
		if down == 0 {
			continue
		}
		f := Finding{Provider: v.Provider, Accounts: []string{v.Account},
			Evidence: []string{fmt.Sprintf("%s: %d of %d tunnels down", nameOf(v.Ref), down, len(v.Tunnels))}}
		if down == len(v.Tunnels) {
			f.Severity, f.Title = High, "VPN connection down"
			f.Summary = nameOf(v.Ref) + " has no tunnel up."
			f.Impact = "Every path that uses this VPN is blocked."
			f.Fix = "Check the on-prem device, its pre-shared key and the public IPs on both sides."
		} else {
			f.Severity, f.Title = Medium, "VPN tunnel down"
			f.Summary = fmt.Sprintf("%s runs on %d of %d tunnels.", nameOf(v.Ref), len(v.Tunnels)-down, len(v.Tunnels))
			f.Impact = "The VPN has no redundancy until the tunnel comes back; maintenance on the remaining tunnel cuts it."
			f.Fix = "Bring the down tunnel up on the on-prem device."
		}
		b.add(f)
	}
}

// overlap flags VPCs and VNets whose ranges overlap each other or an on-prem
// site from the client file.
func (b *builder) overlap() {
	type rng struct {
		p     netip.Prefix
		label string
		acct  string
		prov  string
	}
	var all []rng
	for _, v := range b.e.VPCs {
		for _, c := range v.CIDRs {
			if p, err := netip.ParsePrefix(c); err == nil {
				all = append(all, rng{p.Masked(), acctName(b.e, v.Account) + " · " + nameOf(v.Ref), v.Account, v.Provider})
			}
		}
	}
	for _, s := range b.e.OnPrem {
		if s.Source != "client-file" {
			continue
		}
		for _, c := range s.CIDRs {
			if p, err := netip.ParsePrefix(c); err == nil {
				all = append(all, rng{p.Masked(), "on-prem " + s.Name, "", ""})
			}
		}
	}
	for i := range all {
		for j := i + 1; j < len(all); j++ {
			a, c := all[i], all[j]
			if a.label == c.label || !a.p.Overlaps(c.p) {
				continue
			}
			f := Finding{Severity: Medium, Title: "Overlapping address ranges", Provider: firstNonEmpty(a.prov, c.prov),
				Accounts: nonEmpty(a.acct, c.acct),
				Summary:  fmt.Sprintf("%s (%s) overlaps %s (%s).", a.label, a.p, c.label, c.p),
				Evidence: []string{a.label + ": " + a.p.String(), c.label + ": " + c.p.String()},
				Impact:   "Routes to the shared range can only point one way, so one side is unreachable from the other, and joining them later needs renumbering.",
				Fix:      "Renumber one side, or keep them apart and use NAT where they must talk."}
			if a.acct == "" || c.acct == "" {
				f.Severity = High
				f.Impact = "Traffic for the on-prem range can be sent to the VPC or VNet instead (or the other way round), depending on which route wins."
			}
			b.add(f)
		}
	}
}

func (b *builder) applianceMode() {
	for _, a := range b.e.TGWAttachments {
		if a.Type != model.AttVPC || a.ApplianceMode || !hasFirewall(b.e, a.ResourceID) {
			continue
		}
		b.add(Finding{Severity: Medium, Title: "Appliance mode off on the inspection attachment", Provider: model.ProviderAWS, Accounts: []string{a.Account},
			Summary:  nameOf(a.Ref) + " sends traffic to a firewall VPC without appliance mode.",
			Evidence: []string{"Attachment " + a.ID + " in " + strings.Join(a.AZs, ", ")},
			Impact:   "Forward and return traffic of a flow can reach firewall endpoints in different AZs, and the firewall drops the half it has no state for.",
			Fix:      "Turn on appliance mode on the attachment (one setting, no downtime)."})
	}
}

// dns resolves a name under each on-prem domain from each network and
// reports the networks where it does not reach on-prem DNS, one finding per
// network.
func (b *builder) dns() {
	for _, src := range resolve.Sources(b.e) {
		if hubAccount(b.e, src.Account) || hasFirewall(b.e, src.ID) {
			continue
		}
		var domains, evidence []string
		for _, s := range b.e.OnPrem {
			if s.Source != "client-file" {
				continue
			}
			for _, d := range s.DNSDomains {
				a, err := resolve.Resolve(b.e, src.ID, "db01."+d, "A")
				if err != nil || !dnsBroken(a) {
					continue
				}
				domains = append(domains, d)
				evidence = append(evidence, fmt.Sprintf("db01.%s: %s", d, a.Summary))
				for _, g := range a.Gaps {
					if strings.Contains(g, short(src.Name)) {
						evidence = appendNew(evidence, g)
					}
				}
			}
		}
		if len(domains) == 0 {
			continue
		}
		b.add(Finding{Severity: Medium, Title: "On-prem names do not resolve from " + short(src.Name), Provider: src.Provider, Accounts: []string{src.Account},
			Summary:  fmt.Sprintf("Names under %s do not reach on-prem DNS from %s.", strings.Join(domains, " and "), src.Name),
			Evidence: evidence,
			Impact:   "Workloads in this network cannot reach on-prem services by name.",
			Fix:      fixDNS(src.Provider)})
	}
}

// dnsBroken is true when an on-prem name does not reach on-prem DNS.
func dnsBroken(a resolve.Answer) bool {
	switch a.Verdict {
	case resolve.Public, resolve.NoRecord, resolve.NoDNS:
		return true
	case resolve.CustomDNS:
		return strings.Contains(a.Summary, "no route")
	}
	return false
}

func fixDNS(provider string) string {
	if provider == model.ProviderAzure {
		return "Link the DNS forwarding ruleset to this VNet, or point the VNet's DNS servers at the resolver's inbound endpoint."
	}
	return "Share the Resolver forwarding rule with this account (AWS RAM) and associate it with this VPC."
}

func (b *builder) coverage() {
	for _, a := range b.e.Accounts {
		if a.Scanned {
			continue
		}
		kind, conn := "account", "Connect AWS"
		prov := acctProvider(b.e, a.ID)
		if prov == model.ProviderAzure {
			kind, conn = "subscription", "Connect Azure"
		}
		f := Finding{Severity: Unknown, Title: fmt.Sprintf("%s %s not scanned", nameOr(a.Name, a.ID), kind), Provider: prov, Accounts: []string{a.ID},
			Summary: fmt.Sprintf("PathSight could not read the %s %s, so paths that cross it are unknown.", kind, nameOr(a.Name, a.ID)),
			Impact:  "Anything routed through this " + kind + " is shown as unknown, never as reachable or not reachable.",
			Fix:     "Give PathSight read access to it in " + conn + ", then rescan."}
		for _, s := range b.e.Skipped {
			if s.Account == a.ID && s.Error != "" {
				f.Evidence = appendNew(f.Evidence, s.Error)
			}
		}
		b.add(f)
	}
}

// ---- helpers ---------------------------------------------------------------

// acctProvider tells AWS accounts (12 digits) from Azure subscriptions.
func acctProvider(e *model.Estate, id string) string {
	if e.Provider != model.ProviderMulti && e.Provider != "" {
		return e.Provider
	}
	if len(id) == 12 && strings.Trim(id, "0123456789") == "" {
		return model.ProviderAWS
	}
	return model.ProviderAzure
}

func siteSource(e *model.Estate, name string) string {
	for _, s := range e.OnPrem {
		if s.Name == name {
			return s.Source
		}
	}
	return ""
}

func hasDomains(e *model.Estate) bool {
	for _, s := range e.OnPrem {
		if s.Source == "client-file" && len(s.DNSDomains) > 0 {
			return true
		}
	}
	return false
}

func hubAccount(e *model.Estate, id string) bool {
	for _, a := range e.Accounts {
		if a.ID == id {
			return a.Role == model.RoleHub
		}
	}
	return false
}

func hasFirewall(e *model.Estate, vpcID string) bool {
	for _, f := range e.Firewalls {
		if strings.EqualFold(f.VPCID, vpcID) {
			return true
		}
	}
	return false
}

func acctName(e *model.Estate, id string) string {
	for _, a := range e.Accounts {
		if a.ID == id && a.Name != "" {
			return a.Name
		}
	}
	return id
}

func nameOf(r model.Ref) string { return nameOr(r.Name, r.ID) }

func nameOr(n, id string) string {
	if n != "" {
		return n
	}
	if i := strings.LastIndex(id, "/"); i >= 0 {
		return id[i+1:]
	}
	return id
}

func short(n string) string {
	if i := strings.LastIndex(n, " · "); i >= 0 {
		return n[i+len(" · "):]
	}
	return n
}

func providerName(p string) string {
	if p == model.ProviderAzure {
		return "Azure"
	}
	return "AWS"
}

func orDirect(links []string) string {
	if len(links) == 0 {
		return "no hybrid link"
	}
	return strings.Join(links, " and ")
}

func firstNonEmpty(xs ...string) string {
	for _, x := range xs {
		if x != "" {
			return x
		}
	}
	return ""
}

func nonEmpty(xs ...string) []string {
	var out []string
	for _, x := range xs {
		if x != "" {
			out = appendNew(out, x)
		}
	}
	return out
}

func appendNew(xs []string, x string) []string {
	for _, y := range xs {
		if y == x {
			return xs
		}
	}
	return append(xs, x)
}
