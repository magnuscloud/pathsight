package insights

import (
	"sort"
	"strings"
	"time"

	"github.com/magnuscloud/pathsight/internal/findings"
	"github.com/magnuscloud/pathsight/internal/model"
	"github.com/magnuscloud/pathsight/internal/trace"
)

// HealthyDefinition says what the healthy paths figure counts, so the
// screen can show it next to the number.
const HealthyDefinition = "Healthy paths is the share of paths that are reachable, out of the paths " +
	"traced from each scanned workload network (hubs, firewalls and shared services left out) to each " +
	"on-prem site, to the inbound DNS resolver and, where there is internet egress, to the internet. " +
	"It is calculated from the routes and gateways PathSight read; ports and security groups are not part of it."

// InternetProbe is the documentation address used to trace internet egress.
const InternetProbe = "203.0.113.10"

// Overview is the estate at a glance.
type Overview struct {
	Tiles        Tiles              `json:"tiles"`
	Stages       []StageCol         `json:"stages"`
	Regions      []string           `json:"regions"`
	Posture      []PostureCell      `json:"posture"`
	Healthy      Ratio              `json:"healthy"`
	Definition   string             `json:"definition"`
	Deps         Dependencies       `json:"dependencies"`
	Runs         []RunRow           `json:"runs"`
	Top          []findings.Finding `json:"topFindings"`
	Counts       map[string]int     `json:"findingCounts"`
	ScannedAt    time.Time          `json:"scannedAt,omitempty"`
	NotAvailable []string           `json:"notAvailable"`
}

// Tiles are the headline counts.
type Tiles struct {
	AccountsScanned int `json:"accountsScanned"`
	AccountsTotal   int `json:"accountsTotal"`
	AccountsFailed  int `json:"accountsFailed"`
	AccountsPartial int `json:"accountsPartial"`
	// PermissionGaps counts accounts with at least one call denied.
	PermissionGaps int `json:"permissionGaps"`
	Networks       int `json:"networks"` // VPCs and VNets
	Subnets        int `json:"subnets"`
	Regions        int `json:"regions"`
	TransitHubs    int `json:"transitHubs"` // transit gateways and Virtual WAN hubs
	Attachments    int `json:"attachments"`
	// RouteProblems counts findings about routing and transit.
	RouteProblems int `json:"routeProblems"`
	Firewalls     int `json:"firewalls"`
	RulesRead     int `json:"rulesRead"`
	RuleIssues    int `json:"ruleIssues"` // shadowed, broad and drift
	Zones         int `json:"zones"`
	DNSIssues     int `json:"dnsIssues"`
	DNSHigh       int `json:"dnsHigh"`
}

// StageCol is one stage column of the posture grid.
type StageCol struct {
	Stage string `json:"stage"`
	Label string `json:"label"`
}

// Ratio is a healthy count out of a total.
type Ratio struct {
	Healthy int `json:"healthy"`
	Total   int `json:"total"`
	Percent int `json:"percent"` // -1 when there is nothing to count
}

// PostureCell is one stage and region of the grid.
type PostureCell struct {
	Stage    string `json:"stage"`
	Region   string `json:"region"`
	Networks int    `json:"networks"`
	Ratio
	// Failing are a few of the paths that are not reachable.
	Failing []FailingPath `json:"failing,omitempty"`
}

// FailingPath is one path counted as not healthy.
type FailingPath struct {
	From    string       `json:"from"`
	To      string       `json:"to"`
	Verdict string       `json:"verdict"`
	Summary string       `json:"summary"`
	Trace   trace.Preset `json:"trace"`
}

// Dependencies are the links the estate relies on.
type Dependencies struct {
	Sites        int  `json:"sites"`
	VPNs         int  `json:"vpns"`
	Circuits     int  `json:"circuits"` // Direct Connect and ExpressRoute
	ForwardRules int  `json:"forwardRules"`
	Egress       int  `json:"egress"` // NAT gateways and egress firewalls
	Peerings     int  `json:"peerings"`
	Endpoints    int  `json:"endpoints"` // VPC endpoints and private endpoints
	CrossCloud   bool `json:"crossCloud"`
}

// RunRow is the last collection of one account.
type RunRow struct {
	Account   string    `json:"account"`
	Name      string    `json:"name"`
	Provider  string    `json:"provider"`
	Role      string    `json:"role,omitempty"`
	Stage     string    `json:"stage"`
	Status    string    `json:"status"`
	Source    string    `json:"source,omitempty"`
	Regions   []string  `json:"regions,omitempty"`
	Resources int       `json:"resources"`
	ScannedAt time.Time `json:"scannedAt,omitempty"`
	Skips     int       `json:"skips"`
	Denied    int       `json:"denied"`
	LastError string    `json:"lastError,omitempty"`
}

// routeRules are the findings rules about routing and transit.
var routeRules = map[string]bool{"paths": true, "egress": true, "hybrid": true, "vpn": true, "overlap": true, "appliance-mode": true}

// BuildOverview puts the overview together.
func BuildOverview(e *model.Estate) Overview {
	o := Overview{Definition: HealthyDefinition, Runs: []RunRow{}, Posture: []PostureCell{}, Stages: []StageCol{}, Regions: []string{},
		NotAvailable: []string{"Traffic volumes and unused rules: " + NeedsFlowLogs}}

	// Accounts and collection runs.
	denied := map[string]int{}
	skips := map[string]int{}
	for _, s := range e.Skipped {
		skips[s.Account]++
		if s.Denied {
			denied[s.Account]++
		}
	}
	res := resourcesByAccount(e)
	for _, a := range e.Accounts {
		o.Tiles.AccountsTotal++
		if a.Scanned {
			o.Tiles.AccountsScanned++
		}
		switch a.Status {
		case model.StatusFailed:
			o.Tiles.AccountsFailed++
		case model.StatusPartial:
			o.Tiles.AccountsPartial++
		}
		if denied[a.ID] > 0 {
			o.Tiles.PermissionGaps++
		}
		status := a.Status
		if status == "" {
			status = model.StatusOK
			if !a.Scanned {
				status = model.StatusFailed
			}
		}
		n := a.Skips
		if skips[a.ID] > n {
			n = skips[a.ID]
		}
		o.Runs = append(o.Runs, RunRow{Account: a.ID, Name: a.Name, Provider: providerOf(e, a.ID), Role: a.Role,
			Stage: e.Profile.StageLabel(a.Stage), Status: status, Source: a.Source, Regions: a.Regions,
			Resources: res[a.ID], ScannedAt: a.ScannedAt, Skips: n, Denied: denied[a.ID], LastError: a.LastError})
		if a.ScannedAt.After(o.ScannedAt) {
			o.ScannedAt = a.ScannedAt
		}
	}
	runRank := map[string]int{model.StatusFailed: 0, model.StatusPartial: 1}
	sort.SliceStable(o.Runs, func(i, j int) bool {
		ri, ok := runRank[o.Runs[i].Status]
		if !ok {
			ri = 2
		}
		rj, ok := runRank[o.Runs[j].Status]
		if !ok {
			rj = 2
		}
		if ri != rj {
			return ri < rj
		}
		return o.Runs[i].Name < o.Runs[j].Name
	})

	// Networks.
	regions := map[string]bool{}
	for _, v := range e.VPCs {
		o.Tiles.Networks++
		if v.Region != "" {
			regions[v.Region] = true
		}
	}
	o.Tiles.Subnets = len(e.Subnets)
	o.Tiles.Regions = len(regions)
	o.Tiles.TransitHubs = len(e.TGWs)
	o.Tiles.Attachments = len(e.TGWAttachments)

	// Findings.
	rep := findings.Build(e)
	o.Counts = rep.Counts
	for _, f := range rep.Findings {
		if routeRules[f.Rule] {
			o.Tiles.RouteProblems++
		}
	}
	top := rep.Findings
	if len(top) > 5 {
		top = top[:5]
	}
	o.Top = append([]findings.Finding{}, top...)

	// Firewalls and DNS.
	fw := FirewallInsights(e)
	o.Tiles.Firewalls = fw.Counts.Firewalls
	o.Tiles.RulesRead = fw.Counts.RulesRead
	o.Tiles.RuleIssues = fw.Counts.Shadowed + fw.Counts.Broad + fw.Counts.Drift
	dns := DNSHealth(e)
	o.Tiles.Zones = dns.Counts.PrivateZones + dns.Counts.PublicZones
	o.Tiles.DNSIssues = dns.Counts.Issues
	o.Tiles.DNSHigh = dns.Counts.MissingHub

	o.Deps = dependencies(e)
	o.posture(e)
	return o
}

// posture traces each workload network to its usual destinations and counts
// the reachable ones per stage and region.
func (o *Overview) posture(e *model.Estate) {
	type dest struct {
		label string
		ep    trace.Endpoint
		pre   trace.Preset
		prov  string // only for networks of this provider; "" for all
	}
	var dests []dest
	// The sites from the client file, like the findings use; the sites
	// learned from BGP or VPN settings only when the client file has none.
	fromFile := false
	for _, s := range e.OnPrem {
		fromFile = fromFile || (s.Source == "client-file" && len(s.CIDRs) > 0)
	}
	for _, s := range e.OnPrem {
		if len(s.CIDRs) == 0 || (fromFile && s.Source != "client-file") {
			continue
		}
		ep, err := trace.ParseEndpoint(e, "", "", s.Name)
		if err != nil {
			continue
		}
		dests = append(dests, dest{label: s.Name, ep: ep, pre: trace.Preset{To: ep.IP, ToSite: s.Name}})
	}
	// The inbound resolver of each provider (one is enough: the hub's).
	seenRes := map[string]bool{}
	for _, r := range e.ResolverEndpoints {
		if r.Direction != "inbound" || len(r.IPs) == 0 || seenRes[r.Provider] {
			continue
		}
		ep, err := trace.ParseEndpoint(e, r.IPs[0], r.VPCID, "")
		if err != nil {
			continue
		}
		seenRes[r.Provider] = true
		dests = append(dests, dest{label: "DNS resolver (" + vpcName(e, r.VPCID) + ")", ep: ep, prov: r.Provider,
			pre: trace.Preset{To: ep.IP, ToVPC: r.VPCID}})
	}
	if hasEgress(e) {
		ep, err := trace.ParseEndpoint(e, InternetProbe, "", "")
		if err == nil {
			dests = append(dests, dest{label: "internet", ep: ep, pre: trace.Preset{To: InternetProbe}})
		}
	}

	opts := trace.Options(e)
	examples := map[string]string{}
	for _, p := range opts.Clouds {
		examples[p.ID] = p.Example
	}
	stageOf := map[string]string{}
	infra := map[string]bool{}
	for _, a := range e.Accounts {
		stageOf[a.ID] = a.Stage
		infra[a.ID] = a.IsInfra()
	}

	cells := map[[2]string]*PostureCell{}
	present := []string{}
	seenStage := map[string]bool{}
	regionSet := map[string]bool{}
	all := Ratio{}
	for _, v := range e.VPCs {
		if infra[v.Account] || isInfraVPC(e, v) {
			continue
		}
		stage := stageOf[v.Account]
		key := [2]string{stage, v.Region}
		c := cells[key]
		if c == nil {
			c = &PostureCell{Stage: stage, Region: v.Region}
			cells[key] = c
		}
		c.Networks++
		if !seenStage[stage] {
			seenStage[stage] = true
			present = append(present, stage)
		}
		regionSet[v.Region] = true
		ex := examples[v.ID]
		if ex == "" {
			continue
		}
		from, err := trace.ParseEndpoint(e, ex, v.ID, "")
		if err != nil {
			continue
		}
		for _, d := range dests {
			if d.prov != "" && d.prov != v.Provider {
				continue
			}
			if d.ep.VPCID == v.ID {
				continue
			}
			r := trace.Trace(e, from, d.ep)
			c.Total++
			all.Total++
			if r.Verdict == trace.Reachable {
				c.Healthy++
				all.Healthy++
				continue
			}
			if len(c.Failing) < 5 {
				p := d.pre
				p.Label = refName(v.Ref) + " → " + d.label
				p.From, p.FromVPC = from.IP, v.ID
				c.Failing = append(c.Failing, FailingPath{From: refName(v.Ref), To: d.label, Verdict: r.Verdict, Summary: r.Forward.Reason, Trace: p})
				if c.Failing[len(c.Failing)-1].Summary == "" {
					c.Failing[len(c.Failing)-1].Summary = r.Summary
				}
			}
		}
	}
	for _, s := range e.Profile.StageOrder(present) {
		o.Stages = append(o.Stages, StageCol{Stage: s, Label: e.Profile.StageLabel(s)})
	}
	for r := range regionSet {
		o.Regions = append(o.Regions, r)
	}
	sort.Strings(o.Regions)
	for _, s := range o.Stages {
		for _, r := range o.Regions {
			if c := cells[[2]string{s.Stage, r}]; c != nil {
				c.Percent = percent(c.Healthy, c.Total)
				o.Posture = append(o.Posture, *c)
			}
		}
	}
	all.Percent = percent(all.Healthy, all.Total)
	o.Healthy = all
}

func percent(n, total int) int {
	if total == 0 {
		return -1
	}
	return n * 100 / total
}

// hasEgress reports whether any network reaches the internet through a NAT
// gateway or an internet gateway route.
func hasEgress(e *model.Estate) bool {
	if len(e.NATs) > 0 {
		return true
	}
	for _, rt := range e.RouteTables {
		for _, r := range rt.Routes {
			if r.Destination == "0.0.0.0/0" && (r.TargetKind == "igw" || r.TargetKind == "nat") {
				return true
			}
		}
	}
	return false
}

func dependencies(e *model.Estate) Dependencies {
	d := Dependencies{Sites: len(e.OnPrem), VPNs: len(e.VPNs), Circuits: len(e.DXConnections),
		Egress: len(e.NATs), Peerings: len(e.Peerings), Endpoints: len(e.Endpoints)}
	for _, r := range e.ResolverRules {
		if strings.EqualFold(r.Type, "forward") {
			d.ForwardRules++
		}
	}
	for _, f := range e.Firewalls {
		if strings.Contains(strings.ToLower(f.Name+" "+f.ID), "egress") {
			d.Egress++
		}
	}
	provs := map[string]bool{}
	for _, v := range e.VPCs {
		provs[v.Provider] = true
	}
	d.CrossCloud = len(provs) > 1
	return d
}

// resourcesByAccount counts the network resources read in each account.
func resourcesByAccount(e *model.Estate) map[string]int {
	n := map[string]int{}
	add := func(acct string) { n[acct]++ }
	for _, x := range e.VPCs {
		add(x.Account)
	}
	for _, x := range e.Subnets {
		add(x.Account)
	}
	for _, x := range e.RouteTables {
		add(x.Account)
	}
	for _, x := range e.TGWs {
		add(x.Account)
	}
	for _, x := range e.TGWAttachments {
		add(x.Account)
	}
	for _, x := range e.Firewalls {
		add(x.Account)
	}
	for _, x := range e.HostedZones {
		add(x.Account)
	}
	for _, x := range e.ResolverEndpoints {
		add(x.Account)
	}
	for _, x := range e.ResolverRules {
		add(x.Account)
	}
	for _, x := range e.Instances {
		add(x.Account)
	}
	for _, x := range e.NATs {
		add(x.Account)
	}
	for _, x := range e.VPNs {
		add(x.Account)
	}
	return n
}

func providerOf(e *model.Estate, acct string) string {
	for _, v := range e.VPCs {
		if v.Account == acct {
			return v.Provider
		}
	}
	if len(acct) == 12 && strings.Trim(acct, "0123456789") == "" {
		return model.ProviderAWS
	}
	if strings.Count(acct, "-") == 4 {
		return model.ProviderAzure
	}
	return e.Provider
}
