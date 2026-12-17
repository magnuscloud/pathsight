package insights

import (
	"sort"
	"strings"

	"github.com/magnuscloud/pathsight/internal/model"
)

// DNS is the DNS & domains screen: private zones and how healthy they are.
type DNS struct {
	Counts DNSCounts  `json:"counts"`
	Zones  []ZoneRow  `json:"zones"`
	Issues []DNSIssue `json:"issues"`
	// HubVPCs are the networks every private zone should be associated with,
	// and where that list came from.
	HubVPCs      []string     `json:"hubVpcs"`
	HubSource    string       `json:"hubSource"`
	Forwarded    []ForwardRow `json:"forwarded"`
	ZoneSuffixes []string     `json:"zoneSuffixes,omitempty"`
	Legacy       []string     `json:"legacySuffixes,omitempty"`
	NotAvailable []string     `json:"notAvailable"`
}

type DNSCounts struct {
	PrivateZones   int `json:"privateZones"`
	PublicZones    int `json:"publicZones"`
	MissingHub     int `json:"missingHub"`
	Overlaps       int `json:"overlaps"`
	Empty          int `json:"empty"`
	Unassociated   int `json:"unassociated"`
	OffNaming      int `json:"offNaming"`
	Legacy         int `json:"legacy"`
	ForwardedRules int `json:"forwardedRules"`
	Issues         int `json:"issues"`
}

type ZoneRow struct {
	ID          string   `json:"id"`
	Domain      string   `json:"domain"`
	Provider    string   `json:"provider"`
	Account     string   `json:"account"`
	AccountName string   `json:"accountName"`
	Private     bool     `json:"private"`
	Records     int64    `json:"records"`
	VPCs        []string `json:"vpcs"`
	HubLinked   bool     `json:"hubLinked"`
	// Status is ok, warn or fail; Problems says why.
	Status   string   `json:"status"`
	Problems []string `json:"problems"`
}

type DNSIssue struct {
	Kind     string `json:"kind"` // missing-hub, overlap, forward-overlap, empty, unassociated, naming, legacy, rule-not-associated
	Severity string `json:"severity"`
	Domain   string `json:"domain"`
	Detail   string `json:"detail"`
	Fix      string `json:"fix"`
}

// ForwardRow is a Resolver forwarding rule and the networks that use it.
type ForwardRow struct {
	Domain   string   `json:"domain"`
	Targets  []string `json:"targets"`
	VPCs     []string `json:"vpcs"`
	Missing  []string `json:"missing"` // scanned spokes in the same region that do not use it
	Provider string   `json:"provider"`
}

// DNSHealth builds the DNS & domains screen.
func DNSHealth(e *model.Estate) DNS {
	out := DNS{Zones: []ZoneRow{}, Issues: []DNSIssue{}, HubVPCs: []string{}, Forwarded: []ForwardRow{},
		NotAvailable: []string{"Query counts and failed lookups: not available: needs Resolver query logs, which PathSight does not read."}}
	var prof model.DNSProfile
	if e.Profile != nil {
		prof = e.Profile.DNS
	}
	out.ZoneSuffixes, out.Legacy = prof.ZoneSuffixes, prof.LegacySuffixes
	hubs := map[string]bool{}
	if len(prof.HubVPCs) > 0 {
		for _, v := range prof.HubVPCs {
			hubs[v] = true
		}
		out.HubSource = "client file (pathsight.profile.dns.hub_vpcs)"
	} else {
		for _, ep := range e.ResolverEndpoints {
			if ep.Direction == "inbound" {
				hubs[ep.VPCID] = true
			}
		}
		out.HubSource = "networks with an inbound Resolver endpoint (where on-prem lookups arrive)"
	}
	for v := range hubs {
		out.HubVPCs = append(out.HubVPCs, vpcName(e, v))
	}
	sort.Strings(out.HubVPCs)
	issue := func(kind, sev, domain, detail, fix string) {
		out.Issues = append(out.Issues, DNSIssue{Kind: kind, Severity: sev, Domain: domain, Detail: detail, Fix: fix})
	}

	// Zones by the network they are associated with, to find overlaps.
	byVPC := map[string][]*model.HostedZone{}
	for i := range e.HostedZones {
		z := &e.HostedZones[i]
		if !z.Private {
			out.Counts.PublicZones++
			continue
		}
		for _, v := range z.VPCs {
			byVPC[v.VPCID] = append(byVPC[v.VPCID], z)
		}
	}
	for i := range e.HostedZones {
		z := &e.HostedZones[i]
		dom := strings.TrimSuffix(strings.ToLower(z.Domain), ".")
		row := ZoneRow{ID: z.ID, Domain: dom, Provider: z.Provider, Account: z.Account, AccountName: acctName(e, z.Account), Private: z.Private,
			Records: z.Records, VPCs: []string{}, Status: "ok", Problems: []string{}}
		if !z.Private {
			out.Zones = append(out.Zones, row)
			continue
		}
		out.Counts.PrivateZones++
		warn := func(p string) {
			row.Problems = append(row.Problems, p)
			if row.Status == "ok" {
				row.Status = "warn"
			}
		}
		for _, v := range z.VPCs {
			row.VPCs = append(row.VPCs, vpcName(e, v.VPCID))
			if hubs[v.VPCID] {
				row.HubLinked = true
			}
		}
		var hubNames []string
		for h := range hubs {
			if p := vpcProvider(e, h); p == z.Provider || p == "" {
				hubNames = append(hubNames, vpcName(e, h))
			}
		}
		sort.Strings(hubNames)
		hubSameProvider := len(hubNames) > 0
		switch {
		case len(z.VPCs) == 0:
			warn("not associated with any network, so nothing resolves it")
			out.Counts.Unassociated++
			issue("unassociated", "medium", dom, "The private zone "+dom+" is not associated with any network.", "Associate it with the networks that need it, or delete it if it is no longer used.")
		case !row.HubLinked && hubSameProvider && len(hubs) > 0:
			row.Status = "fail"
			row.Problems = append(row.Problems, "not associated with the hub ("+strings.Join(hubNames, ", ")+"), so on-prem and the hub cannot resolve it")
			out.Counts.MissingHub++
			issue("missing-hub", "high", dom, "The private zone "+dom+" is associated with "+strings.Join(row.VPCs, ", ")+" but not with the hub, so lookups from on-prem through the inbound Resolver endpoint fail.",
				"Associate "+dom+" with "+strings.Join(hubNames, ", ")+".")
		}
		if z.Records <= 2 && z.Provider != model.ProviderAzure || z.Provider == model.ProviderAzure && z.Records <= 1 {
			warn("holds no records of its own (only SOA and NS)")
			out.Counts.Empty++
			issue("empty", "low", dom, "The private zone "+dom+" has no records besides SOA and NS.", "Delete it if it is left over, or add the records it was made for.")
		}
		for _, s := range prof.LegacySuffixes {
			if under(dom, s) {
				warn("under the legacy domain " + s)
				out.Counts.Legacy++
				issue("legacy", "medium", dom, "The private zone "+dom+" is still under the legacy domain "+s+".", "Move its records to the current naming and retire the zone.")
				break
			}
		}
		if len(prof.ZoneSuffixes) > 0 {
			ok := false
			for _, s := range append(append([]string(nil), prof.ZoneSuffixes...), prof.LegacySuffixes...) {
				if under(dom, s) {
					ok = true
				}
			}
			if !ok {
				warn("outside the expected domains (" + strings.Join(prof.ZoneSuffixes, ", ") + ")")
				out.Counts.OffNaming++
				issue("naming", "low", dom, "The private zone "+dom+" is outside the expected domains "+strings.Join(prof.ZoneSuffixes, ", ")+".", "Rename it under the expected domain, or add its domain to zone_suffixes.")
			}
		}
		// A parent and child zone on the same network: names under the child
		// are answered only by the child.
		seen := map[string]bool{}
		for _, v := range z.VPCs {
			for _, o := range byVPC[v.VPCID] {
				od := strings.TrimSuffix(strings.ToLower(o.Domain), ".")
				if o == z || seen[od] {
					continue
				}
				if od == dom {
					seen[od] = true
					warn("the same domain is another private zone on " + vpcName(e, v.VPCID))
					if z.ID < o.ID {
						out.Counts.Overlaps++
						issue("overlap", "high", dom, "Two private zones for "+dom+" are associated with "+vpcName(e, v.VPCID)+"; which one answers is not defined.", "Keep one zone for "+dom+" per network.")
					}
				} else if under(od, dom) {
					seen[od] = true
					warn("names under " + od + " are answered by that zone, not this one, on " + vpcName(e, v.VPCID))
					out.Counts.Overlaps++
					issue("overlap", "medium", dom, "On "+vpcName(e, v.VPCID)+", the zone "+od+" sits under "+dom+": names under "+od+" are answered only by it, and records for them in "+dom+" are never used.",
						"Move those records into "+od+", or drop the association of one of the zones.")
				}
			}
		}
		// A forwarding rule for the same domain wins over the private zone.
		for _, r := range e.ResolverRules {
			rd := strings.TrimSuffix(strings.ToLower(r.Domain), ".")
			if r.Type == "forward" && (rd == dom || under(dom, rd)) && usesRule(e, r.ID, z.VPCs) {
				warn("the forwarding rule for " + rd + " sends lookups elsewhere, so this zone is not used where the rule is associated")
				out.Counts.Overlaps++
				issue("forward-overlap", "medium", dom, "The Resolver rule "+refName(r.Ref)+" forwards "+rd+" to "+strings.Join(r.Targets, ", ")+"; on the networks that use the rule it wins over the private zone "+dom+".",
					"Add a system rule for "+dom+" if the zone should answer, or remove the zone.")
			}
		}
		out.Zones = append(out.Zones, row)
	}

	// Forwarding rules and the scanned spokes that do not use them.
	for _, r := range e.ResolverRules {
		if r.Type != "forward" {
			continue
		}
		out.Counts.ForwardedRules++
		fr := ForwardRow{Domain: strings.TrimSuffix(r.Domain, "."), Targets: r.Targets, VPCs: []string{}, Missing: []string{}, Provider: r.Provider}
		assoc := map[string]bool{}
		for _, a := range e.RuleAssocs {
			if a.RuleID == r.ID {
				assoc[a.VPCID] = true
				fr.VPCs = append(fr.VPCs, vpcName(e, a.VPCID))
			}
		}
		if r.Shared {
			for _, v := range e.VPCs {
				if v.Provider == r.Provider && v.Region == r.Region && !assoc[v.ID] && !isInfraVPC(e, v) {
					fr.Missing = append(fr.Missing, refName(v.Ref))
				}
			}
		}
		sort.Strings(fr.VPCs)
		sort.Strings(fr.Missing)
		if len(fr.Missing) > 0 {
			issue("rule-not-associated", "medium", fr.Domain, "The forwarding rule for "+fr.Domain+" is shared but not associated with "+strings.Join(fr.Missing, ", ")+", so they cannot resolve "+fr.Domain+".",
				"Associate the rule with those networks.")
		}
		out.Forwarded = append(out.Forwarded, fr)
	}
	sort.SliceStable(out.Zones, func(i, j int) bool {
		rank := map[string]int{"fail": 0, "warn": 1, "ok": 2}
		if rank[out.Zones[i].Status] != rank[out.Zones[j].Status] {
			return rank[out.Zones[i].Status] < rank[out.Zones[j].Status]
		}
		return out.Zones[i].Domain < out.Zones[j].Domain
	})
	sev := map[string]int{"high": 0, "medium": 1, "low": 2}
	sort.SliceStable(out.Issues, func(i, j int) bool { return sev[out.Issues[i].Severity] < sev[out.Issues[j].Severity] })
	out.Counts.Issues = len(out.Issues)
	return out
}

func under(name, suffix string) bool {
	suffix = strings.TrimPrefix(strings.TrimSuffix(strings.ToLower(suffix), "."), ".")
	return name == suffix || strings.HasSuffix(name, "."+suffix)
}

func usesRule(e *model.Estate, ruleID string, vpcs []model.ZoneVPC) bool {
	for _, a := range e.RuleAssocs {
		if a.RuleID != ruleID {
			continue
		}
		for _, v := range vpcs {
			if v.VPCID == a.VPCID {
				return true
			}
		}
	}
	return false
}

func vpcName(e *model.Estate, id string) string {
	for _, v := range e.VPCs {
		if v.ID == id {
			return refName(v.Ref)
		}
	}
	return refName(model.Ref{ID: id})
}

func vpcProvider(e *model.Estate, id string) string {
	for _, v := range e.VPCs {
		if v.ID == id {
			return v.Provider
		}
	}
	return ""
}

func isInfraVPC(e *model.Estate, v model.VPC) bool {
	for _, a := range e.Accounts {
		if a.ID == v.Account {
			return a.IsInfra()
		}
	}
	return false
}
