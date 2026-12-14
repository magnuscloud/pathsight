// Package resolve works out how a DNS name is resolved from a VPC or VNet:
// which DNS server the VPC uses, which Resolver rule, forwarding rule or
// private zone decides, the endpoint a forwarded query leaves through and the
// network path to the target server. It reads only the scanned configuration,
// so every answer is calculated, and a DNS server outside the scan is "not
// checked", never "working".
package resolve

import (
	"fmt"
	"sort"
	"strings"

	"github.com/magnuscloud/pathsight/internal/model"
	"github.com/magnuscloud/pathsight/internal/trace"
)

// Tones for a step's result.
const (
	ToneOK    = "ok"
	ToneMatch = "match"
	ToneWarn  = "warn"
	ToneBad   = "bad"
	ToneMuted = "muted"
	ToneNone  = ""
)

// Verdicts.
const (
	Answered  = "answered"   // a private zone in the scan holds the record
	NoRecord  = "no-record"  // a private zone decides but has no such record (NXDOMAIN)
	Forwarded = "forwarded"  // a forwarding rule sends the query to other DNS servers
	CustomDNS = "custom-dns" // the VPC uses DNS servers outside the scan
	Public    = "public"     // resolved on the internet, not checked
	NoDNS     = "no-dns"     // DNS resolution is off for the VPC
	Unknown   = "unknown"
)

// Step is one row of "how the name is decided".
type Step struct {
	Step   string `json:"step"`
	Detail string `json:"detail"`
	Result string `json:"result"`
	Tone   string `json:"tone,omitempty"`
}

// Answer is the calculated resolution.
type Answer struct {
	VPC        string   `json:"vpc"`
	VPCName    string   `json:"vpcName"`
	Provider   string   `json:"provider"`
	Name       string   `json:"name"`
	Type       string   `json:"type"`
	Verdict    string   `json:"verdict"`
	Summary    string   `json:"summary"`
	DecidedBy  string   `json:"decidedBy,omitempty"`
	Values     []string `json:"values,omitempty"`
	Targets    []string `json:"targets,omitempty"`
	Steps      []Step   `json:"steps"`
	Gaps       []string `json:"gaps,omitempty"`
	Calculated bool     `json:"calculated"`
}

// Source is a VPC or VNet that names can be resolved from.
type Source struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Account  string `json:"account"`
	Region   string `json:"region"`
	Provider string `json:"provider"`
}

// Choices are what the DNS Explorer offers: the VPCs and VNets to resolve
// from and a few names worth trying (a host under each forwarded domain and
// the first records of each private zone).
type Choices struct {
	Sources  []Source `json:"sources"`
	Examples []string `json:"examples"`
}

// Options returns the sources and example names of an estate.
func Options(e *model.Estate) Choices {
	c := Choices{Sources: Sources(e), Examples: []string{}}
	seen := map[string]bool{}
	add := func(n string) {
		n = strings.TrimSuffix(strings.ToLower(n), ".")
		if n != "" && !seen[n] && len(c.Examples) < 8 {
			seen[n] = true
			c.Examples = append(c.Examples, n)
		}
	}
	for _, r := range e.ResolverRules {
		if r.Type == "forward" {
			add("db01." + r.Domain)
		}
	}
	for _, z := range e.HostedZones {
		if z.Private && len(z.RecordSets) > 0 {
			add(z.RecordSets[0].Name)
		}
	}
	return c
}

// Sources lists the VPCs and VNets of an estate.
func Sources(e *model.Estate) []Source {
	acct := map[string]string{}
	for _, a := range e.Accounts {
		acct[a.ID] = a.Name
	}
	out := []Source{}
	for _, v := range e.VPCs {
		name := v.Name
		if name == "" {
			name = v.ID
		}
		if a := acct[v.Account]; a != "" {
			name = a + " · " + name
		}
		out = append(out, Source{ID: v.ID, Name: name, Account: v.Account, Region: v.Region, Provider: v.Provider})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// azureDNS is the address of Azure's own resolver in every VNet.
const azureDNS = "168.63.129.16"

// Resolve works out how name resolves from the VPC or VNet vpcID.
func Resolve(e *model.Estate, vpcID, name, qtype string) (Answer, error) {
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	if qtype == "" {
		qtype = "A"
	}
	if name == "" || strings.ContainsAny(name, " /\\") {
		return Answer{}, fmt.Errorf("enter a DNS name such as app.corp.example.com")
	}
	vpc := findVPC(e, vpcID)
	if vpc == nil {
		return Answer{}, fmt.Errorf("VPC or VNet %q is not in this scan", vpcID)
	}
	r := &resolver{e: e, names: names(e)}
	a := Answer{VPC: vpc.ID, VPCName: label(vpc.Ref), Provider: vpc.Provider, Name: name, Type: strings.ToUpper(qtype), Calculated: true, Steps: []Step{}}
	r.from(&a, vpc, 0)
	return a, nil
}

type resolver struct {
	e     *model.Estate
	names map[string]string
}

func (r *resolver) name(id string) string {
	if n := r.names[strings.ToLower(id)]; n != "" {
		return n
	}
	return id
}

func (r *resolver) add(a *Answer, step, detail, result, tone string) {
	a.Steps = append(a.Steps, Step{Step: step, Detail: detail, Result: result, Tone: tone})
}

// from resolves the name as seen from vpc; hop counts custom-DNS hand-offs
// to a resolver inbound endpoint in another VNet.
func (r *resolver) from(a *Answer, vpc *model.VPC, hop int) {
	azure := vpc.Provider == model.ProviderAzure
	servers := r.dnsServers(vpc)

	// 1. The VPC's DNS settings.
	switch {
	case !azure && !vpc.DNSSupport:
		r.add(a, "VPC DNS settings", "enableDnsSupport off", "no DNS from AWS", ToneBad)
		a.Verdict, a.Summary = NoDNS, "DNS resolution is turned off for "+label(vpc.Ref)+", so the Route 53 Resolver does not answer."
		return
	case len(servers) == 0 && azure:
		r.add(a, "VNet DNS settings", "DNS servers: default (Azure-provided)", "uses Azure DNS ("+azureDNS+")", ToneOK)
	case len(servers) == 0:
		r.add(a, "VPC DNS settings", "enableDnsSupport on · DHCP options: AmazonProvidedDNS", "uses Route 53 Resolver", ToneOK)
	default:
		what := "VPC DNS settings"
		if azure {
			what = "VNet DNS settings"
		}
		r.add(a, what, "custom DNS servers: "+strings.Join(servers, ", "), "queries go to these servers", ToneWarn)
		r.customDNS(a, vpc, servers, hop)
		return
	}

	// 2. Rules and private zones; the most specific domain wins, a rule on a tie.
	rule, ruleWhy := r.matchRule(vpc)(a.Name)
	zone := r.matchZone(vpc, a.Name)
	zoneStep, ruleStep := "Private hosted zones", "Resolver rules"
	if azure {
		zoneStep, ruleStep = "Private DNS zones", "Forwarding rulesets"
	}
	if zone != nil {
		r.add(a, zoneStep, zone.Domain+" associated with "+label(vpc.Ref), "match", ToneMatch)
	} else {
		r.add(a, zoneStep, "no zone matches "+a.Name+" for this "+kind(vpc), "no match", ToneNone)
	}
	if rule != nil {
		r.add(a, ruleStep, rule.Domain+" ("+rule.Type+")"+ruleWhy, "match", ToneMatch)
	} else {
		r.add(a, ruleStep, "no rule for "+a.Name+" is associated with "+label(vpc.Ref), "no match", ToneNone)
	}
	switch {
	case rule != nil && (zone == nil || len(rule.Domain) >= len(zone.Domain)) && rule.Type == "forward":
		if zone != nil {
			a.Steps[len(a.Steps)-2].Result, a.Steps[len(a.Steps)-2].Tone = "overridden by the rule", ToneWarn
		}
		r.forward(a, rule)
		r.ruleGaps(a, vpc, rule)
		return
	case zone != nil:
		r.answerFromZone(a, zone)
		return
	}
	// 3. Nothing private decides: public DNS.
	for _, z := range r.e.HostedZones {
		if !z.Private && within(a.Name, z.Domain) {
			r.add(a, "Public hosted zone", z.Domain+" is in the scan", "answered from the scanned zone", ToneOK)
			r.answerFromZone(a, &z)
			if a.Verdict == NoRecord {
				a.Summary = "The public zone " + z.Domain + " in the scan has no " + a.Type + " record for " + a.Name + ", so public DNS answers NXDOMAIN (calculated)."
			}
			a.Verdict = Public
			r.zoneGaps(a, vpc)
			return
		}
	}
	r.add(a, "Public DNS", "no private zone or rule decides", "resolved on the internet: not checked", ToneMuted)
	a.Verdict, a.Summary = Public, "Resolved on the internet (calculated): nothing private in the scan decides "+a.Name+"."
	r.zoneGaps(a, vpc)
}

func (r *resolver) answerFromZone(a *Answer, z *model.HostedZone) {
	a.DecidedBy = z.Domain
	var hit []model.DNSRecord
	for _, rec := range z.RecordSets {
		if strings.EqualFold(strings.TrimSuffix(rec.Name, "."), a.Name) && (rec.Type == a.Type || rec.Type == "CNAME") {
			hit = append(hit, rec)
		}
	}
	switch {
	case len(hit) > 0:
		v := hit[0].Values
		if hit[0].Alias != "" {
			v = []string{"alias " + hit[0].Alias}
		}
		a.Values = v
		r.add(a, "Record", hit[0].Type+" "+hit[0].Name, strings.Join(v, ", "), ToneOK)
		a.Verdict, a.Summary = Answered, fmt.Sprintf("Answered by the zone %s (calculated): %s %s.", z.Domain, hit[0].Type, strings.Join(v, ", "))
	case len(z.RecordSets) == 0 && z.Records > 0:
		r.add(a, "Record", "record sets of "+z.Domain+" were not read", "unknown", ToneMuted)
		a.Verdict, a.Summary = Unknown, "Decided by the zone "+z.Domain+", but its records were not read."
	default:
		r.add(a, "Record", "no "+a.Type+" record "+a.Name+" in "+z.Domain, "NXDOMAIN", ToneBad)
		a.Verdict, a.Summary = NoRecord, "The zone "+z.Domain+" decides, and it has no "+a.Type+" record for "+a.Name+", so the answer is NXDOMAIN (calculated). A private zone does not fall through to public DNS."
	}
}

func (r *resolver) forward(a *Answer, rule *model.ResolverRule) {
	a.Verdict, a.DecidedBy, a.Targets = Forwarded, rule.Domain, rule.Targets
	a.Summary = fmt.Sprintf("Forwarded to %s (calculated): the rule %s → %s decides.", r.targetSite(rule.Targets), rule.Domain, strings.Join(rule.Targets, ", "))
	var ep *model.ResolverEndpoint
	for i := range r.e.ResolverEndpoints {
		if strings.EqualFold(r.e.ResolverEndpoints[i].ID, rule.EndpointID) {
			ep = &r.e.ResolverEndpoints[i]
		}
	}
	if ep == nil {
		r.add(a, "Outbound endpoint", "the rule's outbound endpoint is not in the scan", "unknown", ToneMuted)
	} else {
		detail := label(ep.Ref)
		if len(ep.IPs) > 0 {
			detail += fmt.Sprintf(" · %d IPs", len(ep.IPs))
		}
		if len(ep.AZs) > 0 {
			detail += ", " + strings.Join(ep.AZs, " and ")
		}
		res, tone := "OK", ToneOK
		if ep.Provider == model.ProviderAWS && len(ep.AZs) == 1 {
			res, tone = "one AZ only", ToneWarn
		}
		if s := strings.ToUpper(ep.Status); s != "" && s != "OPERATIONAL" && s != "SUCCEEDED" {
			res, tone = strings.ToLower(ep.Status), ToneBad
		}
		r.add(a, "Outbound endpoint", detail, res, tone)
		if len(rule.Targets) > 0 {
			sub := ""
			if len(ep.SubnetIDs) > 0 {
				sub = ep.SubnetIDs[0]
			}
			if sub == "" {
				sub = trace.FirstSubnet(r.e, ep.VPCID)
			}
			r.pathTo(a, "Network path to target", sub, hostOf(rule.Targets[0]))
		}
	}
	if len(rule.Targets) > 0 {
		r.add(a, "Target DNS server", strings.Join(rule.Targets, ", "), "not checked: PathSight only reads the cloud side", ToneMuted)
	}
}

// pathTo describes the first hops from a subnet to an IP.
func (r *resolver) pathTo(a *Answer, step, subnetID, ip string) {
	routes, table := trace.SubnetRoutes(r.e, subnetID)
	rt, ok := trace.Match(routes, ip)
	switch {
	case subnetID == "" || table == "":
		r.add(a, step, ip+": no route table found", "unknown", ToneMuted)
	case !ok || rt.State == "blackhole" || rt.TargetKind == "blackhole":
		r.add(a, step, fmt.Sprintf("%s: no route in %s", ip, table), "no route", ToneBad)
	default:
		hop := r.hop(rt)
		res, tone := "route found", ToneOK
		if site := r.siteOf(ip); site != "" {
			hop += " → on-prem " + site
		}
		if rt.Origin == "assumed" {
			res, tone = "route assumed from the client file", ToneWarn
		}
		r.add(a, step, fmt.Sprintf("%s via %s (%s; see Path Analyzer)", ip, hop, table), res, tone)
	}
}

func (r *resolver) hop(rt model.Route) string {
	switch rt.TargetKind {
	case "local":
		return "the local network"
	case "tgw":
		return r.name(rt.TargetID)
	case "vgw":
		return r.name(rt.TargetID) + " (gateway)"
	case "peering":
		return "peering to " + r.name(rt.TargetID)
	case "appliance":
		return "firewall or appliance " + rt.TargetID
	case "igw":
		return "the internet"
	}
	if rt.TargetID != "" {
		return rt.TargetKind + " " + r.name(rt.TargetID)
	}
	return rt.TargetKind
}

// customDNS follows a VPC's own DNS servers: an Azure DNS Private Resolver
// inbound endpoint (or AWS Resolver inbound endpoint) is followed into its
// VNet; anything else is outside the scan.
func (r *resolver) customDNS(a *Answer, vpc *model.VPC, servers []string, hop int) {
	ip := servers[0]
	r.pathTo(a, "Network path to DNS server", trace.FirstSubnet(r.e, vpc.ID), ip)
	if a.Steps[len(a.Steps)-1].Tone == ToneBad {
		a.Verdict, a.Summary = CustomDNS, fmt.Sprintf("%s sends DNS to %s, and there is no route to it (calculated), so names do not resolve.", label(vpc.Ref), ip)
		a.Gaps = append(a.Gaps, fmt.Sprintf("%s has no route to its DNS server %s.", label(vpc.Ref), ip))
		return
	}
	for _, ep := range r.e.ResolverEndpoints {
		if ep.Direction != "inbound" {
			continue
		}
		for _, x := range ep.IPs {
			if x == ip && hop < 3 {
				next := findVPC(r.e, ep.VPCID)
				r.add(a, "Inbound endpoint", label(ep.Ref)+" in "+r.name(ep.VPCID), "resolves as from "+r.name(ep.VPCID), ToneOK)
				if next != nil {
					r.from(a, next, hop+1)
					return
				}
			}
		}
	}
	site := r.siteOf(ip)
	where := "a DNS server outside the scan"
	if site != "" {
		where = "on-prem DNS at " + site
	}
	r.add(a, "DNS server", ip, "not checked: "+where, ToneMuted)
	a.Verdict, a.Summary = CustomDNS, fmt.Sprintf("%s uses %s (%s), so the answer is decided there and not checked.", label(vpc.Ref), ip, where)
}

func (r *resolver) dnsServers(vpc *model.VPC) []string {
	if vpc.DHCPOptionsID == "" {
		return nil
	}
	for _, d := range r.e.DHCP {
		if strings.EqualFold(d.ID, vpc.DHCPOptionsID) && (d.Account == vpc.Account || d.Provider == model.ProviderAzure) {
			var out []string
			for _, s := range d.DNSServers {
				if s != "" && !strings.EqualFold(s, "AmazonProvidedDNS") && s != azureDNS {
					out = append(out, s)
				}
			}
			return out
		}
	}
	return nil
}

// matchRule returns a function that finds the most specific rule associated
// with vpc for a name, with a note on where it comes from.
func (r *resolver) matchRule(vpc *model.VPC) func(string) (*model.ResolverRule, string) {
	assoc := map[string]bool{}
	for _, x := range r.e.RuleAssocs {
		if strings.EqualFold(x.VPCID, vpc.ID) {
			assoc[strings.ToLower(x.RuleID)] = true
		}
	}
	return func(name string) (*model.ResolverRule, string) {
		var best *model.ResolverRule
		for i := range r.e.ResolverRules {
			rr := &r.e.ResolverRules[i]
			if !assoc[strings.ToLower(rr.ID)] || !within(name, rr.Domain) {
				continue
			}
			if best == nil || len(rr.Domain) > len(best.Domain) {
				best = rr
			}
		}
		if best == nil {
			return nil, ""
		}
		why := ", associated with " + label(vpc.Ref)
		if best.Shared && best.Owner != vpc.Account {
			why = " shared from " + r.acct(best.Owner) + why
		}
		return best, why
	}
}

func (r *resolver) matchZone(vpc *model.VPC, name string) *model.HostedZone {
	var best *model.HostedZone
	for i := range r.e.HostedZones {
		z := &r.e.HostedZones[i]
		if !z.Private || !within(name, z.Domain) {
			continue
		}
		linked := false
		for _, v := range z.VPCs {
			linked = linked || strings.EqualFold(v.VPCID, vpc.ID)
		}
		if linked && (best == nil || len(z.Domain) > len(best.Domain)) {
			best = z
		}
	}
	return best
}

// ruleGaps lists other VPCs of the same cloud where the same name gets no
// forwarding rule.
func (r *resolver) ruleGaps(a *Answer, vpc *model.VPC, rule *model.ResolverRule) {
	for i := range r.e.VPCs {
		v := &r.e.VPCs[i]
		if v.ID == vpc.ID || v.Provider != vpc.Provider || !r.scanned(v.Account) || len(r.dnsServers(v)) > 0 {
			continue
		}
		if rr, _ := r.matchRule(v)(a.Name); rr == nil {
			a.Gaps = append(a.Gaps, fmt.Sprintf("%s has no rule for %s, so %s names do not resolve there.", label(v.Ref), rule.Domain, r.targetSite(rule.Targets)))
		}
	}
	if len(a.Gaps) > 5 {
		a.Gaps = append(a.Gaps[:5], fmt.Sprintf("and %d more", len(a.Gaps)-5))
	}
}

// zoneGaps lists private zones for the name that exist but are not
// associated with this VPC.
func (r *resolver) zoneGaps(a *Answer, vpc *model.VPC) {
	for _, z := range r.e.HostedZones {
		if z.Private && z.Provider == vpc.Provider && within(a.Name, z.Domain) {
			a.Gaps = append(a.Gaps, fmt.Sprintf("The private zone %s exists but is not linked to %s.", z.Domain, label(vpc.Ref)))
		}
	}
	seen := map[string]bool{}
	for _, rr := range r.e.ResolverRules {
		d := strings.ToLower(rr.Domain)
		if rr.Type != "forward" || rr.Provider != vpc.Provider || seen[d] || !within(a.Name, rr.Domain) {
			continue
		}
		seen[d] = true
		a.Gaps = append(a.Gaps, fmt.Sprintf("A forwarding rule for %s (to %s) exists but is not associated with %s, so this %s does not reach it.", rr.Domain, r.targetSite(rr.Targets), label(vpc.Ref), kind(vpc)))
	}
}

func (r *resolver) targetSite(targets []string) string {
	for _, t := range targets {
		if s := r.siteOf(hostOf(t)); s != "" {
			return "on-prem DNS at " + s
		}
	}
	return "other DNS servers"
}

func (r *resolver) siteOf(ip string) string {
	for _, s := range r.e.OnPrem {
		for _, c := range s.CIDRs {
			if trace.Contains(c, ip) {
				return s.Name
			}
		}
	}
	return ""
}

func (r *resolver) scanned(acct string) bool {
	for _, a := range r.e.Accounts {
		if a.ID == acct {
			return a.Scanned
		}
	}
	return true
}

func (r *resolver) acct(id string) string {
	for _, a := range r.e.Accounts {
		if a.ID == id && a.Name != "" {
			return a.Name
		}
	}
	return id
}

func names(e *model.Estate) map[string]string {
	m := map[string]string{}
	add := func(x model.Ref) {
		if x.Name != "" {
			m[strings.ToLower(x.ID)] = x.Name
		}
	}
	for _, x := range e.VPCs {
		add(x.Ref)
	}
	for _, x := range e.TGWs {
		add(x.Ref)
	}
	for _, x := range e.VGWs {
		add(x.Ref)
	}
	for _, x := range e.Peerings {
		add(x.Ref)
	}
	return m
}

func findVPC(e *model.Estate, id string) *model.VPC {
	for i := range e.VPCs {
		if strings.EqualFold(e.VPCs[i].ID, id) {
			return &e.VPCs[i]
		}
	}
	return nil
}

// within reports whether name is domain or a name under it.
func within(name, domain string) bool {
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")
	return domain != "" && (name == domain || strings.HasSuffix(name, "."+domain))
}

func hostOf(target string) string {
	if i := strings.LastIndex(target, ":"); i > 0 && strings.Count(target, ":") == 1 {
		return target[:i]
	}
	return target
}

func kind(v *model.VPC) string {
	if v.Provider == model.ProviderAzure {
		return "VNet"
	}
	return "VPC"
}

func label(r model.Ref) string {
	if r.Name != "" {
		return r.Name
	}
	return r.ID
}
