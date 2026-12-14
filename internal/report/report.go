// Package report turns a saved scan into a shareable network resilience
// report (summary, topology, hybrid connectivity and findings) and compares
// two saved scans. Everything is calculated from the scans; nothing here
// calls AWS or Azure.
package report

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/magnuscloud/pathsight/internal/findings"
	"github.com/magnuscloud/pathsight/internal/hybrid"
	"github.com/magnuscloud/pathsight/internal/model"
	"github.com/magnuscloud/pathsight/internal/topology"
)

// Link is one hybrid entry point and how resilient it is.
type Link struct {
	Provider  string `json:"provider"`
	Name      string `json:"name"`
	Tier      string `json:"tier"`
	Links     int    `json:"links"`
	Locations string `json:"locations"`
	Next      string `json:"next,omitempty"`
}

// Report is the whole report.
type Report struct {
	Title     string    `json:"title"`
	Name      string    `json:"name"`
	Provider  string    `json:"provider"`
	ScannedAt time.Time `json:"scannedAt"`
	Demo      bool      `json:"demo,omitempty"`
	Ruleset   string    `json:"ruleset"`
	Accounts  int       `json:"accounts"`
	Scanned   int       `json:"scanned"`
	Unscanned []string  `json:"unscanned"`
	Summary   string    `json:"summary"`
	// Counts are findings by severity.
	Counts    map[string]int     `json:"counts"`
	Topology  topology.Counts    `json:"topology"`
	Hubs      []string           `json:"hubs"`
	Firewalls []string           `json:"firewalls"`
	Sites     []string           `json:"sites"`
	Hybrid    []Link             `json:"hybrid"`
	Findings  []findings.Finding `json:"findings"`
	Skipped   []findings.Check   `json:"skippedChecks"`
	Markdown  string             `json:"markdown"`
}

// Build writes the report for an estate.
func Build(e *model.Estate) Report {
	f := findings.Build(e)
	g := topology.Build(e)
	r := Report{
		Name: e.Name, Provider: e.Provider, ScannedAt: e.ScannedAt, Demo: e.Demo, Ruleset: f.Ruleset,
		Accounts: len(e.Accounts), Counts: f.Counts, Topology: g.Counts, Findings: f.Findings,
		Unscanned: []string{}, Hubs: []string{}, Firewalls: []string{}, Sites: []string{}, Hybrid: []Link{}, Skipped: []findings.Check{},
	}
	if r.Findings == nil {
		r.Findings = []findings.Finding{}
	}
	who := e.Client
	if who == "" {
		who = e.Name
	}
	r.Title = strings.TrimSpace(who + " network resilience report")
	for _, a := range e.Accounts {
		if a.Scanned {
			r.Scanned++
		} else {
			r.Unscanned = append(r.Unscanned, nameOr(a.Name, a.ID))
		}
	}
	for _, n := range g.Nodes {
		switch n.Kind {
		case topology.KindHub:
			r.Hubs = append(r.Hubs, n.Label+" ("+n.Sub+")")
		case topology.KindFirewall:
			r.Firewalls = append(r.Firewalls, n.Label+" ("+n.Sub+")")
		case topology.KindSite:
			r.Sites = append(r.Sites, n.Label)
		}
	}
	for _, h := range hybrid.Build(e).Resilience {
		var locs []string
		for _, l := range h.Locations {
			locs = append(locs, fmt.Sprintf("%s (%d)", l.Name, l.Links))
		}
		r.Hybrid = append(r.Hybrid, Link{Provider: h.Provider, Name: nameOr(h.Name, h.Gateway), Tier: h.Tier, Links: h.Links, Locations: strings.Join(locs, ", "), Next: h.Next})
	}
	for _, c := range f.Checks {
		if !c.Ran {
			r.Skipped = append(r.Skipped, c)
		}
	}
	r.Summary = summary(r)
	r.Markdown = Markdown(r)
	return r
}

func summary(r Report) string {
	var parts []string
	for _, s := range []string{findings.High, findings.Medium, findings.Low} {
		if n := r.Counts[s]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, s))
		}
	}
	out := "No findings."
	if len(parts) > 0 {
		out = joinAnd(parts) + " " + plural(sumOf(r.Counts, findings.High, findings.Medium, findings.Low), "finding", "findings") + "."
	}
	if n := len(r.Unscanned); n > 0 {
		out += fmt.Sprintf(" %s could not be scanned, so paths through %s are unknown, never shown as passed.", count(n, "account or subscription", "accounts or subscriptions"), them(n))
	}
	return out
}

func sumOf(m map[string]int, keys ...string) int {
	n := 0
	for _, k := range keys {
		n += m[k]
	}
	return n
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func count(n int, one, many string) string {
	if n == 1 {
		return "One " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func them(n int) string {
	if n == 1 {
		return "it"
	}
	return "them"
}

func joinAnd(xs []string) string {
	switch len(xs) {
	case 0:
		return ""
	case 1:
		return xs[0]
	}
	return strings.Join(xs[:len(xs)-1], ", ") + " and " + xs[len(xs)-1]
}

func nameOr(n, id string) string {
	if n != "" {
		return n
	}
	return id
}

var tierText = map[string]string{
	hybrid.TierNone:    "no resilience (one link)",
	hybrid.TierSingle:  "single location",
	hybrid.TierHigh:    "high resilience",
	hybrid.TierMaximum: "maximum resilience",
}

func providerName(p string) string {
	switch p {
	case model.ProviderAzure:
		return "Azure"
	case model.ProviderAWS:
		return "AWS"
	case model.ProviderMulti:
		return "AWS and Azure"
	}
	return p
}

// Markdown renders the report as Markdown.
func Markdown(r Report) string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	w("# %s\n\n", r.Title)
	w("Scan %s · %s · %d of %d accounts and subscriptions scanned · ruleset %s · calculated from the saved scan, not verified with live traffic.\n\n",
		r.ScannedAt.UTC().Format("2006-01-02 15:04 UTC"), providerName(r.Provider), r.Scanned, r.Accounts, r.Ruleset)
	if r.Demo {
		w("> Demo data: made-up estate, no AWS or Azure calls were made.\n\n")
	}

	w("## 1. Summary\n\n%s\n\n", r.Summary)
	if len(r.Unscanned) > 0 {
		w("Not scanned: %s.\n\n", strings.Join(r.Unscanned, ", "))
	}

	t := r.Topology
	w("## 2. Topology\n\n")
	w("- %d networks (VPCs and VNets), %d hubs, %d firewalls, %d hybrid links\n", t.Networks, t.Hubs, t.Firewalls, t.Links)
	if t.Down > 0 || t.Unknown > 0 {
		w("- %d connections down or broken, %d unknown\n", t.Down, t.Unknown)
	}
	if len(r.Hubs) > 0 {
		w("- Hubs: %s\n", strings.Join(r.Hubs, "; "))
	}
	if len(r.Firewalls) > 0 {
		w("- Firewalls: %s\n", strings.Join(r.Firewalls, "; "))
	}
	if len(r.Sites) > 0 {
		w("- On-prem sites: %s\n", strings.Join(r.Sites, ", "))
	}
	w("\n")

	if len(r.Hybrid) > 0 {
		w("## 3. Hybrid connectivity\n\n| Entry point | Cloud | Resilience | Links | Locations |\n|---|---|---|---|---|\n")
		for _, h := range r.Hybrid {
			w("| %s | %s | %s | %d | %s |\n", cell(h.Name), providerName(h.Provider), nameOr(tierText[h.Tier], h.Tier), h.Links, cell(h.Locations))
		}
		w("\n")
	}

	n := 3
	if len(r.Hybrid) > 0 {
		n = 4
	}
	w("## %d. Findings\n\n", n)
	if len(r.Findings) == 0 {
		w("No findings.\n\n")
	}
	for _, f := range r.Findings {
		w("### %s %s: %s\n\n", f.ID, severityLabel(f.Severity), f.Title)
		w("%s\n\n", f.Summary)
		for _, ev := range f.Evidence {
			w("- %s\n", ev)
		}
		if len(f.Evidence) > 0 {
			w("\n")
		}
		if f.Impact != "" {
			w("**Impact:** %s\n\n", f.Impact)
		}
		if f.Fix != "" {
			w("**Fix:** %s\n\n", f.Fix)
		}
	}
	if len(r.Skipped) > 0 {
		w("## %d. Checks not run\n\n", n+1)
		for _, c := range r.Skipped {
			w("- %s: %s\n", c.Title, c.Reason)
		}
		w("\n")
	}
	w("---\nGenerated by PathSight from a saved scan. Paths are calculated from routes, not tested with live traffic.\n")
	return b.String()
}

func cell(s string) string { return strings.ReplaceAll(s, "|", "\\|") }

func severityLabel(s string) string {
	switch s {
	case findings.High:
		return "High"
	case findings.Medium:
		return "Medium"
	case findings.Low:
		return "Low"
	}
	return "Unknown"
}

// ---- comparing scans ---------------------------------------------------------

// Scan names one side of a comparison.
type Scan struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	ScannedAt time.Time `json:"scannedAt"`
	Accounts  int       `json:"accounts"`
	Scanned   int       `json:"scanned"`
}

// Diff is what changed between an earlier scan and the current one.
type Diff struct {
	Base            Scan               `json:"base"`
	Current         Scan               `json:"current"`
	New             []findings.Finding `json:"new"`
	Resolved        []findings.Finding `json:"resolved"`
	Unchanged       int                `json:"unchanged"`
	NowScanned      []string           `json:"nowScanned"`
	NoLongerScanned []string           `json:"noLongerScanned"`
	NetworksAdded   []string           `json:"networksAdded"`
	NetworksRemoved []string           `json:"networksRemoved"`
	Summary         string             `json:"summary"`
	Note            string             `json:"note,omitempty"`
}

// Compare finds what changed from base to cur. A finding is the same when
// its rule and title are (finding IDs are renumbered in every report). When
// one scan holds both clouds and the other only one, only that cloud is
// compared.
func Compare(cur, base *model.Estate, curID, baseID string) Diff {
	d := Diff{
		Base: scanOf(base, baseID), Current: scanOf(cur, curID),
		New: []findings.Finding{}, Resolved: []findings.Finding{}, NowScanned: []string{}, NoLongerScanned: []string{},
		NetworksAdded: []string{}, NetworksRemoved: []string{},
	}
	only := ""
	if cur.Provider != base.Provider {
		switch {
		case cur.Provider == model.ProviderMulti:
			only = base.Provider
		case base.Provider == model.ProviderMulti:
			only = cur.Provider
		}
		if only != "" {
			d.Note = "Only the " + providerName(only) + " part is compared: the other scan has no " + providerName(otherCloud(only)) + "."
		}
	}
	keep := func(p string) bool { return only == "" || p == "" || p == only }

	key := func(f findings.Finding) string { return f.Rule + "|" + f.Title }
	before := map[string]bool{}
	for _, f := range findings.Build(base).Findings {
		if keep(f.Provider) {
			before[key(f)] = true
		}
	}
	now := map[string]bool{}
	for _, f := range findings.Build(cur).Findings {
		if !keep(f.Provider) {
			continue
		}
		now[key(f)] = true
		if before[key(f)] {
			d.Unchanged++
		} else {
			d.New = append(d.New, f)
		}
	}
	for _, f := range findings.Build(base).Findings {
		if keep(f.Provider) && !now[key(f)] {
			d.Resolved = append(d.Resolved, f)
		}
	}

	was := map[string]model.Account{}
	for _, a := range base.Accounts {
		was[a.ID] = a
	}
	for _, a := range cur.Accounts {
		if !keep(providerOf(a.ID)) {
			continue
		}
		b, ok := was[a.ID]
		switch {
		case a.Scanned && (!ok || !b.Scanned):
			d.NowScanned = append(d.NowScanned, nameOr(a.Name, a.ID))
		case !a.Scanned && ok && b.Scanned:
			d.NoLongerScanned = append(d.NoLongerScanned, nameOr(a.Name, a.ID))
		}
	}

	nets := func(e *model.Estate) map[string]string {
		m := map[string]string{}
		for _, v := range e.VPCs {
			if keep(v.Provider) {
				m[v.ID] = nameOr(v.Name, v.ID)
			}
		}
		return m
	}
	a, b := nets(cur), nets(base)
	for id, n := range a {
		if _, ok := b[id]; !ok {
			d.NetworksAdded = append(d.NetworksAdded, n)
		}
	}
	for id, n := range b {
		if _, ok := a[id]; !ok {
			d.NetworksRemoved = append(d.NetworksRemoved, n)
		}
	}
	sort.Strings(d.NetworksAdded)
	sort.Strings(d.NetworksRemoved)

	var parts []string
	if n := len(d.New); n > 0 {
		parts = append(parts, fmt.Sprintf("%d new %s", n, plural(n, "finding", "findings")))
	}
	if n := len(d.Resolved); n > 0 {
		parts = append(parts, fmt.Sprintf("%d resolved", n))
	}
	if n := len(d.NowScanned); n > 0 {
		parts = append(parts, fmt.Sprintf("%d %s now scanned", n, plural(n, "account", "accounts")))
	}
	if n := len(d.NoLongerScanned); n > 0 {
		parts = append(parts, fmt.Sprintf("%d no longer scanned", n))
	}
	d.Summary = "No changes in findings or coverage."
	if len(parts) > 0 {
		d.Summary = strings.Join(parts, " · ")
	}
	return d
}

func otherCloud(p string) string {
	if p == model.ProviderAWS {
		return model.ProviderAzure
	}
	return model.ProviderAWS
}

func providerOf(id string) string {
	if len(id) == 12 && strings.Trim(id, "0123456789") == "" {
		return model.ProviderAWS
	}
	return model.ProviderAzure
}

func scanOf(e *model.Estate, id string) Scan {
	s := Scan{ID: id, Name: e.Name, ScannedAt: e.ScannedAt, Accounts: len(e.Accounts)}
	for _, a := range e.Accounts {
		if a.Scanned {
			s.Scanned++
		}
	}
	return s
}
