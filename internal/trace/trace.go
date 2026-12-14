package trace

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/magnuscloud/pathsight/internal/model"
)

// Endpoint kinds.
const (
	KindCloud    = "cloud"
	KindOnPrem   = "onprem"
	KindInternet = "internet"
)

// Hop statuses. A hop behind an account that could not be read is unknown,
// never passed; a hop decided by the client file or on-prem routing is
// assumed.
const (
	StatusOK      = "ok"
	StatusWarn    = "warn"
	StatusBlocked = "blocked"
	StatusUnknown = "unknown"
	StatusAssumed = "assumed"
)

// Path verdicts.
const (
	Reached     = "reached"
	Blocked     = "blocked"
	Unknown     = "unknown"
	Loop        = "loop"
	NotComputed = "not-computed"
)

// Endpoint is one end of a flow: an IP in a VPC or VNet, at an on-prem site,
// or on the internet.
type Endpoint struct {
	Kind     string `json:"kind"`
	IP       string `json:"ip"`
	VPCID    string `json:"vpcId,omitempty"`
	SubnetID string `json:"subnetId,omitempty"`
	Site     string `json:"site,omitempty"`
	Provider string `json:"provider,omitempty"`
	Account  string `json:"account,omitempty"`
	// Instance is the EC2 instance or Azure VM network interface that has the
	// address, when one does; its security groups are then checked.
	Instance string `json:"instance,omitempty"`
	Label    string `json:"label"`
}

// Hop is one step of a path.
type Hop struct {
	Title    string `json:"title"`
	Where    string `json:"where"`
	Decided  string `json:"decidedBy"`
	Firewall string `json:"firewall,omitempty"`
	Status   string `json:"status"`
	Note     string `json:"note,omitempty"`
	Provider string `json:"provider,omitempty"`
	// Ref is the resource the hop is about (for findings and links).
	Ref string `json:"ref,omitempty"`
}

// Path is a forward or return path.
type Path struct {
	Hops    []Hop  `json:"hops"`
	Verdict string `json:"verdict"`
	Reason  string `json:"reason,omitempty"`
	// Firewalls are the firewalls the path goes through, by name.
	Firewalls []string `json:"firewalls,omitempty"`
	// Links are the hybrid connections the path crosses (VPN, Direct Connect,
	// ExpressRoute), by name.
	Links []string `json:"links,omitempty"`
	// Unknown lists the accounts or resources that could not be judged.
	Unknown []string `json:"unknown,omitempty"`
}

// Result is a calculated flow.
type Result struct {
	From       Endpoint `json:"from"`
	To         Endpoint `json:"to"`
	Flow       string   `json:"flow"`
	Forward    Path     `json:"forward"`
	Return     Path     `json:"return"`
	Verdict    string   `json:"verdict"` // reachable, not-reachable, unknown
	Summary    string   `json:"summary"`
	Asymmetric bool     `json:"asymmetric"`
	// Bypass names a firewall one direction goes through and the other skips.
	Bypass     string   `json:"bypass,omitempty"`
	Notes      []string `json:"notes,omitempty"`
	Calculated bool     `json:"calculated"`
	// Ports is the port check, when a port was asked for.
	Ports *PortCheck `json:"ports,omitempty"`
}

// Flow verdicts.
const (
	Reachable    = "reachable"
	NotReachable = "not-reachable"
)

// ParseEndpoint finds where an IP lives: in a scanned VPC or VNet (its
// subnet when one contains it), at an on-prem site, or on the internet. vpc
// and site, when given, pin the choice (an on-prem range can overlap a VPC).
func ParseEndpoint(e *model.Estate, ip, vpc, site string) (Endpoint, error) {
	ip = strings.TrimSpace(ip)
	if ip == "" && vpc != "" {
		ip = firstHost(vpcCIDR(e, vpc))
	}
	if ip == "" && site != "" {
		for _, s := range e.OnPrem {
			if strings.EqualFold(s.Name, site) && len(s.CIDRs) > 0 {
				ip = hostIn(s.CIDRs[0], 10)
			}
		}
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return Endpoint{}, fmt.Errorf("%q is not an IP address", ip)
	}
	ip = a.String()
	if site != "" {
		for _, s := range e.OnPrem {
			if strings.EqualFold(s.Name, site) {
				return Endpoint{Kind: KindOnPrem, IP: ip, Site: s.Name, Label: "on-prem " + s.Name + " · " + ip}, nil
			}
		}
		return Endpoint{}, fmt.Errorf("unknown on-prem site %q", site)
	}
	if vpc == "" {
		vpc = vpcOf(e, ip)
	}
	if vpc != "" {
		v := findVPC(e, vpc)
		if v == nil {
			return Endpoint{}, fmt.Errorf("unknown VPC or VNet %q", vpc)
		}
		sn := subnetOf(e, v.ID, ip)
		if sn == "" {
			sn = FirstSubnet(e, v.ID)
		}
		ep := Endpoint{Kind: KindCloud, IP: ip, VPCID: v.ID, SubnetID: sn, Provider: v.Provider, Account: v.Account,
			Label: acctName(e, v.Account) + " · " + name(v.Ref) + " · " + ip}
		if in := instanceByIP(e, v.ID, ip); in != nil {
			ep.Instance = in.ID
			if in.SubnetID != "" {
				ep.SubnetID = in.SubnetID
			}
			ep.Label = acctName(e, v.Account) + " · " + name(v.Ref) + " · " + name(in.Ref) + " · " + ip
		}
		return ep, nil
	}
	if s := siteOf(e, ip); s != "" {
		return Endpoint{Kind: KindOnPrem, IP: ip, Site: s, Label: "on-prem " + s + " · " + ip}, nil
	}
	if a.IsPrivate() || isShared(a) {
		return Endpoint{Kind: KindOnPrem, IP: ip, Label: "unknown private network · " + ip}, nil
	}
	return Endpoint{Kind: KindInternet, IP: ip, Label: "internet · " + ip}, nil
}

// Forward calculates the forward path only.
func Forward(e *model.Estate, from, to Endpoint) Path { return walk(e, from, to) }

// Trace calculates the forward and return path between two endpoints.
func Trace(e *model.Estate, from, to Endpoint) Result {
	r := Result{From: from, To: to, Calculated: true, Flow: flow(from, to)}
	r.Forward = walk(e, from, to)
	switch {
	case to.Kind == KindInternet:
		r.Return = Path{Verdict: NotComputed, Reason: "Return traffic from the internet follows the connection state back through the same NAT gateway or internet gateway."}
	case from.Kind == KindInternet:
		r.Return = Path{Verdict: NotComputed}
	default:
		r.Return = walk(e, to, from)
	}
	r.judge()
	return r
}

func flow(from, to Endpoint) string {
	label := map[string]string{KindCloud: "Cloud", KindOnPrem: "On-prem", KindInternet: "Internet"}
	f := label[from.Kind] + " → " + strings.ToLower(label[to.Kind])
	if from.Kind == KindCloud && to.Kind == KindCloud {
		switch {
		case from.Provider != to.Provider:
			f = "Cross-cloud (" + providerName(from.Provider) + " → " + providerName(to.Provider) + ")"
		case from.Account != to.Account:
			f = "Cross-account"
		default:
			f = "Within an account"
		}
	}
	return strings.Replace(f, "→ on-prem", "→ on-prem", 1)
}

func providerName(p string) string {
	if p == model.ProviderAzure {
		return "Azure"
	}
	return "AWS"
}

func (r *Result) judge() {
	f, b := r.Forward, r.Return
	switch {
	case f.Verdict == Blocked || f.Verdict == Loop:
		r.Verdict = NotReachable
		r.Summary = "Not reachable (calculated): the forward path stops. " + f.Reason
	case f.Verdict == Unknown:
		r.Verdict = Unknown
		r.Summary = "Unknown (calculated): " + f.Reason
	case b.Verdict == Blocked || b.Verdict == Loop:
		r.Verdict = NotReachable
		r.Summary = "Not reachable (calculated): the forward path arrives, but the return path stops. " + b.Reason
	case b.Verdict == Unknown:
		r.Verdict = Unknown
		r.Summary = "Unknown (calculated): the forward path arrives, but the return path cannot be judged. " + b.Reason
	default:
		r.Verdict = Reachable
		r.Summary = "Reachable (calculated): forward path OK"
		if b.Verdict == Reached {
			r.Summary += ", return path OK"
		}
	}
	if b.Verdict == Reached && f.Verdict == Reached {
		if !same(f.Links, b.Links) {
			r.Asymmetric = true
			r.Notes = append(r.Notes, fmt.Sprintf("Asymmetric: forward goes over %s, return comes back over %s.", orNone(f.Links), orNone(b.Links)))
		}
		for _, fw := range f.Firewalls {
			if !has(b.Firewalls, fw) {
				r.Asymmetric, r.Bypass = true, fw
				r.Notes = append(r.Notes, fmt.Sprintf("The forward path goes through %s but the return path skips it. A stateful firewall that sees only one direction drops the flow.", fw))
			}
		}
		for _, fw := range b.Firewalls {
			if !has(f.Firewalls, fw) {
				r.Asymmetric, r.Bypass = true, fw
				r.Notes = append(r.Notes, fmt.Sprintf("The return path goes through %s but the forward path skips it. A stateful firewall that sees only one direction drops the flow.", fw))
			}
		}
		for fw, az := range f.firewallAZs() {
			if baz, ok := b.firewallAZs()[fw]; ok && baz != az {
				r.Asymmetric = true
				r.Notes = append(r.Notes, fmt.Sprintf("Forward and return go through %s in different AZs (%s and %s). Without appliance mode on the inspection attachment, the firewall's state does not follow the flow across AZs.", fw, az, baz))
			}
		}
		if r.Asymmetric && r.Verdict == Reachable {
			r.Summary += ", but the return path takes a different route"
		}
	}
	if r.Verdict == Reachable {
		r.Summary += "."
	}
	for _, p := range []Path{f, b} {
		for _, u := range p.Unknown {
			if !has(r.Notes, u) {
				r.Notes = append(r.Notes, u)
			}
		}
	}
}

// firewallAZs maps each AWS firewall on the path to the AZ of its endpoint.
func (p Path) firewallAZs() map[string]string {
	out := map[string]string{}
	for _, h := range p.Hops {
		if h.Firewall != "" && h.Provider == model.ProviderAWS {
			if i := strings.LastIndex(h.Where, " · "); i >= 0 {
				out[h.Firewall] = h.Where[i+len(" · "):]
			}
		}
	}
	return out
}

func orNone(xs []string) string {
	if len(xs) == 0 {
		return "no hybrid link"
	}
	return strings.Join(xs, " and ")
}

func same(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for _, x := range a {
		if !has(b, x) {
			return false
		}
	}
	return true
}

func has(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

// ---- the walk ---------------------------------------------------------------

type walker struct {
	e      *model.Estate
	dst    netip.Addr
	to     Endpoint
	p      Path
	visits map[string]int
	az     string // the AZ the flow is in, for TGW attachment subnets
	// fromLink is the hybrid link the flow arrived on from on-prem, so on-prem
	// transit does not send it straight back.
	fromLink string
	// site is the on-prem site the flow starts at.
	site string
}

const maxHops = 40

func walk(e *model.Estate, from, to Endpoint) Path {
	w := &walker{e: e, to: to, visits: map[string]int{}}
	w.dst, _ = netip.ParseAddr(to.IP)
	switch from.Kind {
	case KindCloud:
		w.az = subnetAZ(e, from.SubnetID)
		w.subnet(from.SubnetID, true)
	case KindOnPrem:
		w.site = from.Site
		where := "on-prem"
		if from.Site != "" {
			where = "on-prem " + from.Site
		}
		w.fromOnPrem(where, "")
	default:
		w.p.Verdict, w.p.Reason = NotComputed, "Paths that start on the internet need load balancer and public IP data, which this version does not trace."
	}
	if w.p.Verdict == "" {
		w.p.Verdict = Unknown
	}
	return w.p
}

func (w *walker) add(h Hop) {
	if w.done() {
		return
	}
	w.p.Hops = append(w.p.Hops, h)
}

func (w *walker) stop(verdict, reason string) {
	if w.p.Verdict == "" {
		w.p.Verdict, w.p.Reason = verdict, reason
	}
}

func (w *walker) unknown(h Hop, why string) {
	h.Status = StatusUnknown
	w.add(h)
	w.p.Unknown = append(w.p.Unknown, why)
	w.stop(Unknown, why)
}

func (w *walker) visit(key string) bool {
	w.visits[key]++
	if w.visits[key] > 2 || len(w.p.Hops) > maxHops {
		w.add(Hop{Title: "Routing loop", Where: key, Decided: "the path comes back to the same place", Status: StatusBlocked})
		w.stop(Loop, "The calculated path loops.")
		return false
	}
	return true
}

func (w *walker) done() bool { return w.p.Verdict != "" }

// subnet routes the flow from a subnet by its route table or effective routes.
func (w *walker) subnet(subnetID string, first bool) {
	if w.done() || !w.visit("subnet "+subnetID) {
		return
	}
	sn := findSubnet(w.e, subnetID)
	if sn == nil {
		w.unknown(Hop{Title: "Subnet", Where: subnetID, Decided: "not in the scan"}, "The subnet "+subnetID+" is not in the scan.")
		return
	}
	vpc := findVPC(w.e, sn.VPCID)
	routes, table := SubnetRoutes(w.e, sn.ID)
	title := "Subnet route table"
	if sn.Provider == model.ProviderAzure {
		title = "Effective routes"
	}
	where := acctName(w.e, sn.Account) + " · " + vpcName(w.e, sn.VPCID) + " · " + name(sn.Ref)
	rt, alts, ok := w.pick(routes)
	if !ok {
		w.add(Hop{Title: title, Where: where, Decided: "no route to " + w.dst.String() + " in " + table, Status: StatusBlocked, Provider: sn.Provider, Ref: sn.ID})
		w.stop(Blocked, "No route to "+w.dst.String()+" in "+table+" of "+where+".")
		return
	}
	h := Hop{Title: title, Where: where, Decided: w.describe(rt, table, alts), Status: StatusOK, Provider: sn.Provider, Ref: sn.ID}
	if rt.Origin == "assumed" {
		h.Status, h.Note = StatusAssumed, "route assumed from the client file"
	}
	// A route to the VPC's own range: the flow arrives in this VPC.
	if rt.TargetKind == "local" {
		w.add(h)
		w.arrive(vpc, sn)
		return
	}
	if rt.State == "blackhole" || rt.TargetKind == "blackhole" {
		h.Status = StatusBlocked
		w.add(h)
		w.stop(Blocked, "The route "+dst(rt)+" in "+table+" of "+where+" drops the traffic (blackhole).")
		return
	}
	w.add(h)
	w.target(rt, sn, vpc)
}

// pick returns the route the cloud would use for the destination, with the
// other routes of the same prefix it beat.
func (w *walker) pick(routes []model.Route) (model.Route, []model.Route, bool) {
	var best []model.Route
	bestBits := -1
	for _, r := range routes {
		if r.State != "" && r.State != "active" && r.State != "blackhole" {
			continue
		}
		dsts := r.Expanded
		if r.Destination != "" {
			dsts = []string{r.Destination}
		}
		for _, d := range dsts {
			p, err := netip.ParsePrefix(d)
			if err != nil || !p.Contains(w.dst) {
				continue
			}
			switch {
			case p.Bits() > bestBits:
				best, bestBits = []model.Route{r}, p.Bits()
			case p.Bits() == bestBits:
				best = append(best, r)
			}
		}
	}
	if len(best) == 0 {
		return model.Route{}, nil, false
	}
	sort.SliceStable(best, func(i, j int) bool { return w.rank(best[i]) < w.rank(best[j]) })
	return best[0], best[1:], true
}

// rank orders routes of the same prefix: on a Transit Gateway static routes
// beat propagated ones, then VPC, Direct Connect gateway, Connect, VPN and
// peering attachments; in Azure a UDR beats a gateway route, and ExpressRoute
// beats VPN.
func (w *walker) rank(r model.Route) int {
	n := 0
	switch r.Origin {
	case "static", "user", "create-route-table":
		n = 0
	case "propagated", "gateway", "hub":
		n = 10
	case "assumed":
		n = 15
	default:
		n = 20
	}
	switch r.AttachmentType {
	case model.AttVPC:
		n += 1
	case model.AttDXGW:
		n += 2
	case model.AttConnect:
		n += 3
	case model.AttVPN:
		n += 4
	case model.AttPeering:
		n += 5
	}
	if r.TargetKind == "vgw" {
		if g := findVGW(w.e, r.TargetID); g != nil && g.Kind == model.GatewayExpressRoute {
			n -= 6 // ExpressRoute wins over VPN for the same prefix, even when assumed
		}
	}
	return n
}

func (w *walker) describe(rt model.Route, table string, alts []model.Route) string {
	s := dst(rt) + " → " + w.targetName(rt)
	if rt.Origin != "" && rt.Origin != "create-route-table" && rt.Origin != "local" {
		s += " (" + rt.Origin + ")"
	}
	s += " · " + table
	if len(alts) > 0 {
		var o []string
		for _, a := range alts {
			o = append(o, w.targetName(a)+" ("+a.Origin+")")
		}
		s += " · beats " + strings.Join(o, ", ")
	}
	return s
}

func dst(r model.Route) string {
	if r.Destination != "" {
		return r.Destination
	}
	return r.DestinationPrefixList
}

func (w *walker) targetName(r model.Route) string {
	switch r.TargetKind {
	case "local":
		return "local"
	case "blackhole":
		return "blackhole"
	case "appliance":
		if fw := firewallByIP(w.e, r.TargetID); fw != nil {
			return name(fw.Ref) + " (" + r.TargetID + ")"
		}
		return "appliance " + r.TargetID
	case "igw":
		if r.TargetID == "Internet" || r.TargetID == "" {
			return "Internet"
		}
	}
	return refName(w.e, r.TargetID)
}

func (w *walker) target(rt model.Route, sn *model.Subnet, vpc *model.VPC) {
	switch rt.TargetKind {
	case "tgw":
		if t := findTGW(w.e, rt.TargetID); t != nil && t.Kind == model.TGWKindVirtualHub {
			w.hubFromVNet(t, sn.VPCID)
			return
		}
		w.tgwFromVPC(rt.TargetID, sn.VPCID)
	case "endpoint":
		w.vpce(rt.TargetID)
	case "appliance":
		w.appliance(rt.TargetID)
	case "nat":
		w.nat(rt.TargetID)
	case "igw", "egress-igw":
		w.internet(rt.TargetID, sn)
	case "peering":
		w.peering(rt.TargetID, sn.VPCID)
	case "vgw":
		w.vgw(rt.TargetID)
	default:
		w.unknown(Hop{Title: "Next hop", Where: rt.TargetKind + " " + rt.TargetID, Decided: "PathSight does not follow this kind of next hop"},
			"The next hop "+rt.TargetKind+" "+rt.TargetID+" is not followed (calculated paths cover route tables, gateways, firewalls and peerings).")
	}
}

// arrive handles a flow that reached a VPC's own range.
func (w *walker) arrive(vpc *model.VPC, from *model.Subnet) {
	if vpc == nil {
		w.stop(Unknown, "The VPC is not in the scan.")
		return
	}
	if !inCIDRs(vpc.CIDRs, w.dst) {
		w.stop(Blocked, "The local route does not cover "+w.dst.String()+".")
		return
	}
	if !scanned(w.e, vpc.Account) {
		w.unknown(Hop{Title: kindOf(vpc), Where: acctName(w.e, vpc.Account) + " · " + name(vpc.Ref), Decided: "account not scanned", Provider: vpc.Provider, Ref: vpc.ID},
			acctName(w.e, vpc.Account)+" could not be scanned, so the hop into "+name(vpc.Ref)+" is unknown, never reachable or not reachable.")
		return
	}
	sn := subnetOf(w.e, vpc.ID, w.dst.String())
	where := acctName(w.e, vpc.Account) + " · " + name(vpc.Ref)
	if sn != "" {
		if s := findSubnet(w.e, sn); s != nil {
			where += " · " + name(s.Ref)
		}
	}
	w.add(Hop{Title: "Destination", Where: where, Decided: w.dst.String() + " in " + strings.Join(vpc.CIDRs, ", "), Status: StatusOK, Provider: vpc.Provider, Ref: vpc.ID})
	if w.to.Kind == KindCloud && !strings.EqualFold(w.to.VPCID, vpc.ID) {
		w.stop(Blocked, "The traffic ends in "+name(vpc.Ref)+", which also uses "+w.dst.String()+" (overlapping ranges), not in "+vpcName(w.e, w.to.VPCID)+".")
		return
	}
	if w.to.Kind == KindOnPrem {
		w.stop(Blocked, "The traffic for on-prem "+w.dst.String()+" ends in "+name(vpc.Ref)+", whose range overlaps the on-prem range.")
		return
	}
	w.stop(Reached, "")
}

// ---- AWS ----------------------------------------------------------------------

func (w *walker) tgwFromVPC(tgwID, vpcID string) {
	var att *model.TGWAttachment
	for i := range w.e.TGWAttachments {
		a := &w.e.TGWAttachments[i]
		if strings.EqualFold(a.TGWID, tgwID) && strings.EqualFold(a.ResourceID, vpcID) && a.Type == model.AttVPC {
			att = a
		}
	}
	if att == nil {
		w.unknown(Hop{Title: "Transit Gateway", Where: refName(w.e, tgwID), Decided: "no attachment for " + vpcName(w.e, vpcID) + " in the scan"},
			"The VPC's Transit Gateway attachment is not in the scan.")
		return
	}
	w.tgw(att)
}

// tgw routes a flow that enters a Transit Gateway through an attachment.
func (w *walker) tgw(in *model.TGWAttachment) {
	if w.done() || !w.visit("tgw-in "+in.ID) {
		return
	}
	t := findTGW(w.e, in.TGWID)
	where := refName(w.e, in.TGWID)
	if t != nil {
		where = acctName(w.e, t.Owner) + " · " + name(t.Ref)
	}
	if in.Association == "" {
		w.add(Hop{Title: "TGW attachment", Where: where, Decided: name(in.Ref) + " is not associated with a route table", Status: StatusBlocked, Ref: in.ID})
		w.stop(Blocked, "The attachment "+name(in.Ref)+" has no route table association, so the Transit Gateway drops its traffic.")
		return
	}
	var rtb *model.TGWRouteTable
	for i := range w.e.TGWRouteTables {
		if w.e.TGWRouteTables[i].ID == in.Association {
			rtb = &w.e.TGWRouteTables[i]
		}
	}
	if rtb == nil {
		w.unknown(Hop{Title: "TGW route table", Where: where, Decided: in.Association + " was not read"}, "The Transit Gateway route table "+in.Association+" was not read.")
		return
	}
	rt, alts, ok := w.pick(rtb.Routes)
	title := "TGW route table"
	tw := where + " · " + name(rtb.Ref)
	if !ok {
		w.add(Hop{Title: title, Where: tw, Decided: "no route to " + w.dst.String(), Status: StatusBlocked, Ref: rtb.ID})
		w.stop(Blocked, "The Transit Gateway route table "+name(rtb.Ref)+" has no route to "+w.dst.String()+".")
		return
	}
	h := Hop{Title: title, Where: tw, Decided: w.describe(rt, "from "+name(in.Ref), alts), Status: StatusOK, Ref: rtb.ID}
	if rt.State == "blackhole" || rt.TargetKind == "blackhole" {
		h.Status = StatusBlocked
		w.add(h)
		w.stop(Blocked, "The Transit Gateway route "+dst(rt)+" in "+name(rtb.Ref)+" is a blackhole.")
		return
	}
	var out *model.TGWAttachment
	for i := range w.e.TGWAttachments {
		if w.e.TGWAttachments[i].ID == rt.TargetID {
			out = &w.e.TGWAttachments[i]
		}
	}
	if out == nil {
		w.add(h)
		w.unknown(Hop{Title: "TGW attachment", Where: rt.TargetID, Decided: "not in the scan"}, "The attachment "+rt.TargetID+" is not in the scan.")
		return
	}
	w.add(h)
	w.tgwOut(out)
}

func (w *walker) tgwOut(out *model.TGWAttachment) {
	switch out.Type {
	case model.AttVPC:
		vpc := findVPC(w.e, out.ResourceID)
		if vpc == nil || !scanned(w.e, out.ResourceOwner) {
			w.unknown(Hop{Title: "TGW attachment → VPC", Where: acctName(w.e, out.ResourceOwner) + " · " + out.ResourceID, Decided: "account not scanned", Ref: out.ID},
				acctName(w.e, out.ResourceOwner)+" could not be scanned, so the hop into "+out.ResourceID+" is unknown, never reachable or not reachable.")
			return
		}
		sn := w.attachmentSubnet(out)
		h := Hop{Title: "TGW attachment → VPC", Where: acctName(w.e, vpc.Account) + " · " + name(vpc.Ref), Decided: name(out.Ref) + " enters through " + subnetName(w.e, sn), Status: StatusOK, Ref: out.ID}
		if isInspection(w.e, vpc) && !out.ApplianceMode {
			h.Status, h.Note = StatusWarn, "appliance mode off: return traffic can reach the firewall in another AZ"
		}
		w.add(h)
		if inCIDRs(vpc.CIDRs, w.dst) {
			w.arrive(vpc, nil)
			return
		}
		w.subnet(sn, false)
	case model.AttVPN:
		w.vpnLink(out.ResourceID, out)
	case model.AttDXGW:
		w.dxLink(out.ResourceID)
	case model.AttPeering:
		peer := out.PeerTGW
		if peer == "" {
			peer = out.ResourceID
		}
		h := Hop{Title: "TGW peering", Where: refName(w.e, peer) + " (" + out.ResourceRegion + ")", Decided: "peering attachment " + name(out.Ref), Ref: out.ID}
		// The peer's route tables decide what happens next; follow them only
		// when the scan read them.
		for i := range w.e.TGWAttachments {
			a := &w.e.TGWAttachments[i]
			if strings.EqualFold(a.TGWID, peer) && a.Type == model.AttPeering && a.Association != "" && hasRouteTable(w.e, a.Association) {
				h.Status = StatusOK
				w.add(h)
				w.tgw(a)
				return
			}
		}
		w.unknown(h, "The peer Transit Gateway "+refName(w.e, peer)+"'s route tables were not read, so the path beyond the peering is unknown.")
	default:
		w.unknown(Hop{Title: "TGW attachment", Where: name(out.Ref), Decided: out.Type + " attachments are not followed"}, "The "+out.Type+" attachment "+name(out.Ref)+" is not followed.")
	}
}

// attachmentSubnet picks the attachment's subnet in the flow's AZ.
func (w *walker) attachmentSubnet(a *model.TGWAttachment) string {
	for _, s := range a.SubnetIDs {
		if w.az != "" && subnetAZ(w.e, s) == w.az {
			return s
		}
	}
	if len(a.SubnetIDs) > 0 {
		w.az = subnetAZ(w.e, a.SubnetIDs[0])
		return a.SubnetIDs[0]
	}
	return FirstSubnet(w.e, a.ResourceID)
}

func (w *walker) vpce(id string) {
	for _, f := range w.e.Firewalls {
		for _, ep := range f.Endpoints {
			if ep.EndpointID == id {
				w.firewall(&f, ep)
				return
			}
		}
	}
	for _, ep := range w.e.Endpoints {
		if ep.ID == id && strings.EqualFold(ep.Type, "GatewayLoadBalancer") {
			w.unknown(Hop{Title: "Appliance", Where: name(ep.Ref), Decided: "Gateway Load Balancer endpoint " + ep.ServiceName, Ref: ep.ID},
				"The appliance behind "+name(ep.Ref)+" is not scanned, so what it does with the traffic is unknown.")
			return
		}
	}
	w.unknown(Hop{Title: "VPC endpoint", Where: id, Decided: "not a firewall endpoint in the scan"}, "The endpoint "+id+" is not a firewall endpoint PathSight read.")
}

func (w *walker) firewall(f *model.Firewall, ep model.FirewallEndpoint) {
	if !w.visit("fw " + f.ID + " " + ep.SubnetID) {
		return
	}
	kind := "Network Firewall"
	if f.Provider == model.ProviderAzure {
		kind = "Azure Firewall"
	}
	where := acctName(w.e, f.Account) + " · " + name(f.Ref)
	if ep.AZ != "" && f.Provider == model.ProviderAWS {
		where += " · " + ep.AZ
	}
	h := Hop{Title: "Firewall", Where: where, Decided: kind + " (rules are not evaluated)", Firewall: name(f.Ref), Status: StatusOK, Provider: f.Provider, Ref: f.ID}
	if s := strings.ToUpper(ep.Status); s != "" && s != "READY" && s != "SUCCEEDED" {
		h.Status, h.Note = StatusWarn, "endpoint "+strings.ToLower(ep.Status)
	}
	w.add(h)
	if !has(w.p.Firewalls, name(f.Ref)) {
		w.p.Firewalls = append(w.p.Firewalls, name(f.Ref))
	}
	w.subnet(ep.SubnetID, false)
}

func (w *walker) nat(id string) {
	for _, n := range w.e.NATs {
		if n.ID == id {
			w.add(Hop{Title: "NAT gateway", Where: acctName(w.e, n.Account) + " · " + name(n.Ref), Decided: "source address translated", Status: StatusOK, Provider: n.Provider, Ref: n.ID})
			w.subnet(n.SubnetID, false)
			return
		}
	}
	w.unknown(Hop{Title: "NAT gateway", Where: id, Decided: "not in the scan"}, "The NAT gateway "+id+" is not in the scan.")
}

func (w *walker) internet(id string, sn *model.Subnet) {
	where := "Internet"
	if id != "" && id != "Internet" {
		where = refName(w.e, id)
	}
	if w.dst.IsPrivate() || isShared(w.dst) {
		w.add(Hop{Title: "Internet gateway", Where: where, Decided: "a private address cannot be reached over the internet", Status: StatusBlocked, Provider: sn.Provider})
		w.stop(Blocked, "The best route for "+w.dst.String()+" goes to the internet, where a private address is dropped.")
		return
	}
	w.add(Hop{Title: "Internet", Where: where, Decided: w.dst.String() + " is a public address", Status: StatusOK, Provider: sn.Provider})
	if w.to.Kind != KindInternet {
		w.stop(Blocked, "The traffic leaves for the internet.")
		return
	}
	w.stop(Reached, "")
}

func (w *walker) peering(id, fromVPC string) {
	// AWS: a pcx ID. Azure: the remote VNet ID.
	other := ""
	label := refName(w.e, id)
	for _, p := range w.e.Peerings {
		switch {
		case strings.EqualFold(p.ID, id) && strings.EqualFold(p.RequesterVPC, fromVPC):
			other = p.AccepterVPC
		case strings.EqualFold(p.ID, id):
			other = p.RequesterVPC
		}
	}
	if other == "" {
		other, label = id, "peering to "+vpcName(w.e, id)
	} else {
		label = "peering " + label
	}
	if !w.visit("peer " + other) {
		return
	}
	vpc := findVPC(w.e, other)
	if vpc == nil {
		acct := ""
		for _, p := range w.e.Peerings {
			if strings.EqualFold(p.AccepterVPC, other) {
				acct = p.AccepterAccount
			}
		}
		w.unknown(Hop{Title: "Peering", Where: acctName(w.e, acct) + " · " + lastPart(other), Decided: label + " · account not scanned", Ref: other},
			acctName(w.e, acct)+" could not be scanned, so the hop into "+lastPart(other)+" is unknown, never reachable or not reachable.")
		return
	}
	w.add(Hop{Title: "Peering", Where: acctName(w.e, vpc.Account) + " · " + name(vpc.Ref), Decided: label, Status: StatusOK, Provider: vpc.Provider, Ref: vpc.ID})
	if inCIDRs(vpc.CIDRs, w.dst) {
		w.arrive(vpc, nil)
		return
	}
	w.stop(Blocked, "Peering only delivers to addresses inside "+name(vpc.Ref)+"; it does not carry traffic on to "+w.dst.String()+".")
}

// vgw is an AWS virtual private gateway or an Azure VNet gateway.
func (w *walker) vgw(id string) {
	g := findVGW(w.e, id)
	if g == nil {
		w.unknown(Hop{Title: "Gateway", Where: id, Decided: "not in the scan"}, "The gateway "+id+" is not in the scan.")
		return
	}
	kind := "Virtual private gateway"
	switch g.Kind {
	case model.GatewayVPN:
		kind = "VPN gateway"
	case model.GatewayExpressRoute:
		kind = "ExpressRoute gateway"
	}
	w.add(Hop{Title: kind, Where: acctName(w.e, g.Account) + " · " + name(g.Ref), Decided: gatewayDetail(g), Status: StatusOK, Provider: g.Provider, Ref: g.ID})
	// VPN connections on this gateway whose ranges cover the destination.
	if g.Kind != model.GatewayExpressRoute {
		var best *model.VPNConnection
		bestBits := -1
		for i := range w.e.VPNs {
			v := &w.e.VPNs[i]
			if !strings.EqualFold(v.VGWID, g.ID) {
				continue
			}
			if b := coverBits(vpnRanges(w.e, v), w.dst); b > bestBits {
				best, bestBits = v, b
			}
		}
		if best != nil {
			w.vpnConn(best)
			return
		}
	}
	// ExpressRoute (or Direct Connect on a VGW): the circuit or VIFs.
	for _, v := range w.e.VIFs {
		if strings.EqualFold(v.VGWID, g.ID) || has(lower(v.Gateways), strings.ToLower(g.ID)) {
			w.vifLink(v)
			return
		}
	}
	w.add(Hop{Title: "Gateway", Where: name(g.Ref), Decided: "no connection on this gateway reaches " + w.dst.String(), Status: StatusBlocked, Ref: g.ID})
	w.stop(Blocked, "No connection on "+name(g.Ref)+" reaches "+w.dst.String()+".")
}

func gatewayDetail(g *model.VGW) string {
	var p []string
	if g.SKU != "" {
		p = append(p, g.SKU)
	}
	if g.ActiveActive {
		p = append(p, "active-active")
	}
	if g.BGP {
		p = append(p, "BGP")
	}
	if len(p) == 0 {
		return "gateway"
	}
	return strings.Join(p, ", ")
}

func (w *walker) vpnLink(id string, att *model.TGWAttachment) {
	for i := range w.e.VPNs {
		if strings.EqualFold(w.e.VPNs[i].ID, id) {
			w.vpnConn(&w.e.VPNs[i])
			return
		}
	}
	w.unknown(Hop{Title: "VPN", Where: id, Decided: "not in the scan"}, "The VPN connection "+id+" is not in the scan.")
}

func (w *walker) vpnConn(v *model.VPNConnection) {
	up := 0
	for _, t := range v.Tunnels {
		if strings.EqualFold(t.Status, "UP") {
			up++
		}
	}
	title := "Site-to-Site VPN"
	where := acctName(w.e, v.Account) + " · " + name(v.Ref)
	detail := fmt.Sprintf("%d of %d tunnels up", up, len(v.Tunnels))
	if v.StaticRoutesOnly {
		detail += ", static routes"
	} else {
		detail += ", BGP"
	}
	h := Hop{Title: title, Where: where, Decided: detail, Status: StatusOK, Provider: v.Provider, Ref: v.ID}
	if len(v.Tunnels) > 0 && up == 0 {
		h.Status = StatusBlocked
		w.add(h)
		w.stop(Blocked, "Every tunnel of "+name(v.Ref)+" is down.")
		return
	}
	if len(v.Tunnels) > 1 && up < len(v.Tunnels) {
		h.Status, h.Note = StatusWarn, "no tunnel redundancy"
	}
	w.add(h)
	w.link(name(v.Ref))
	site := ""
	for _, c := range w.e.CGWs {
		if strings.EqualFold(c.ID, v.CustomerGatewayID) {
			site = name(c.Ref)
		}
	}
	w.onprem(site, name(v.Ref))
}

func (w *walker) dxLink(dxgwID string) {
	g := refName(w.e, dxgwID)
	w.add(Hop{Title: "Direct Connect gateway", Where: acctName(w.e, ownerOfDXGW(w.e, dxgwID)) + " · " + g, Decided: "advertised on-prem routes", Status: StatusOK, Provider: model.ProviderAWS, Ref: dxgwID})
	var vifs []model.VIF
	for _, v := range w.e.VIFs {
		if strings.EqualFold(v.DXGatewayID, dxgwID) {
			vifs = append(vifs, v)
		}
	}
	if len(vifs) == 0 {
		w.unknown(Hop{Title: "Direct Connect", Where: g, Decided: "no virtual interface on this gateway was read"}, "No virtual interface on "+g+" was read.")
		return
	}
	// Prefer the interface whose BGP session is up.
	sort.SliceStable(vifs, func(i, j int) bool { return bgpUp(vifs[i]) && !bgpUp(vifs[j]) })
	w.vifLink(vifs[0])
}

func bgpUp(v model.VIF) bool {
	for _, p := range v.Peers {
		if p.BGPStatus == "up" {
			return true
		}
	}
	return false
}

func (w *walker) vifLink(v model.VIF) {
	conn := v.ConnectionID
	loc := ""
	for _, c := range w.e.DXConnections {
		if c.ID == v.ConnectionID {
			conn, loc = name(c.Ref), c.Location
		}
	}
	for _, l := range w.e.DXLags {
		if l.ID == v.ConnectionID {
			conn, loc = name(l.Ref), l.Location
		}
	}
	title := "Direct Connect"
	if v.Provider == model.ProviderAzure {
		title = "ExpressRoute"
	}
	bgp := "BGP unknown"
	status := StatusOK
	switch {
	case bgpUp(v):
		bgp = "BGP established"
	case len(v.Peers) > 0 && v.Peers[0].BGPStatus == "down":
		bgp, status = "BGP down", StatusBlocked
	default:
		status = StatusWarn
	}
	where := conn
	if loc != "" {
		where += " · " + loc
	}
	h := Hop{Title: title, Where: where, Decided: "VIF " + name(v.Ref) + " · " + bgp, Status: status, Provider: v.Provider, Ref: v.ID}
	if v.Provider == model.ProviderAzure {
		h.Decided = "peering " + name(v.Ref) + " · " + bgp
		if bgp == "BGP unknown" {
			h.Note = "BGP status needs a POST call PathSight never makes"
		}
	}
	w.add(h)
	if status == StatusBlocked {
		w.stop(Blocked, "The BGP session on "+name(v.Ref)+" is down.")
		return
	}
	w.link(conn)
	w.onprem("", conn)
}

func (w *walker) link(n string) {
	if !has(w.p.Links, n) {
		w.p.Links = append(w.p.Links, n)
	}
}

// onprem is the on-prem boundary. On-prem routing is not scanned: an
// on-prem destination counts as reached there, and a cloud destination is
// assumed to be routed on by on-prem to the link that advertises it.
func (w *walker) onprem(hint, via string) {
	site := siteOf(w.e, w.dst.String())
	if site == "" {
		site = hint
	}
	cloud := vpcOf(w.e, w.dst.String())
	if w.to.Kind == KindOnPrem || (cloud == "" && site != "") {
		where := "on-prem"
		if w.to.Site != "" {
			where += " " + w.to.Site
		} else if site != "" {
			where += " " + site
		}
		w.add(Hop{Title: "On-prem", Where: where, Decided: w.dst.String() + " is beyond the boundary; on-prem routing is not scanned", Status: StatusAssumed})
		w.stop(Reached, "")
		return
	}
	if cloud == "" {
		w.add(Hop{Title: "On-prem", Where: "on-prem", Decided: "no scanned network or on-prem site has " + w.dst.String(), Status: StatusUnknown})
		w.stop(Unknown, "Nothing in the scan or the client file has "+w.dst.String()+".")
		return
	}
	w.fromLink = via
	w.fromOnPrem("on-prem (transit)", via)
}

// fromOnPrem picks the link on-prem uses toward a cloud destination: the one
// that advertises the most specific range, Direct Connect or ExpressRoute
// before VPN (assumed, as on-prem routing is not scanned).
func (w *walker) fromOnPrem(where, avoid string) {
	if w.done() || !w.visit("onprem "+avoid) {
		return
	}
	links := w.advertised()
	var pick *entry
	only := w.siteLinks()
	for i := range links {
		l := &links[i]
		if l.name == avoid || (only != "" && !has(l.keys, strings.ToLower(only))) {
			continue
		}
		if pick == nil || l.bits > pick.bits || (l.bits == pick.bits && l.pref < pick.pref) {
			pick = l
		}
	}
	if pick == nil {
		w.add(Hop{Title: "On-prem", Where: where, Decided: "no link advertises a route to " + w.dst.String(), Status: StatusBlocked})
		w.stop(Blocked, "No Direct Connect, ExpressRoute or VPN link advertises "+w.dst.String()+" to on-prem.")
		return
	}
	why := pick.prefix + " learned over " + pick.name
	if len(links) > 1 {
		why += " (assumed: on-prem prefers the most specific route, then Direct Connect or ExpressRoute over VPN)"
	}
	w.add(Hop{Title: "On-prem", Where: where, Decided: why, Status: StatusAssumed})
	w.link(pick.name)
	pick.enter(w)
}

// siteLinks returns the one connection a site found through a VPN or
// Direct Connect (rather than named in the client file) is reached over.
func (w *walker) siteLinks() string {
	for _, s := range w.e.OnPrem {
		if s.Name == w.site && s.Source != "client-file" {
			if i, j := strings.LastIndex(s.Name, "("), strings.LastIndex(s.Name, ")"); i >= 0 && j > i {
				return s.Name[i+1 : j]
			}
		}
	}
	return ""
}

type entry struct {
	keys   []string // names and IDs of the link, its gateway and its customer gateway
	name   string
	prefix string
	bits   int
	pref   int // 0 private line, 1 VPN
	enter  func(w *walker)
}

// advertised lists the hybrid links that advertise the destination to
// on-prem.
func (w *walker) advertised() []entry {
	var out []entry
	add := func(n, prefix string, pref int, keys []string, enter func(*walker)) {
		p, err := netip.ParsePrefix(prefix)
		if err != nil || !p.Contains(w.dst) {
			return
		}
		out = append(out, entry{name: n, prefix: prefix, bits: p.Bits(), pref: pref, keys: lower(append(keys, n)), enter: enter})
	}
	cgw := func(id string) []string {
		for _, c := range w.e.CGWs {
			if strings.EqualFold(c.ID, id) {
				return []string{c.ID, name(c.Ref), lastPart(c.ID)}
			}
		}
		return nil
	}
	// AWS Direct Connect gateway → TGW: the allowed prefixes.
	for _, a := range w.e.DXAssocs {
		if a.Pending || a.AssociatedKind != "tgw" {
			continue
		}
		var att *model.TGWAttachment
		for i := range w.e.TGWAttachments {
			x := &w.e.TGWAttachments[i]
			if x.Type == model.AttDXGW && strings.EqualFold(x.ResourceID, a.DXGatewayID) && strings.EqualFold(x.TGWID, a.AssociatedID) {
				att = x
			}
		}
		if att == nil {
			continue
		}
		n := w.dxName(a.DXGatewayID)
		for _, pfx := range a.AllowedPrefixes {
			att := att
			dxgw := a.DXGatewayID
			add(n, pfx, 0, []string{dxgw, refName(w.e, dxgw)}, func(w *walker) {
				w.add(Hop{Title: "Direct Connect", Where: n, Decided: "advertised by " + refName(w.e, dxgw) + " (allowed prefix " + pfx + ")", Status: StatusOK, Provider: model.ProviderAWS, Ref: dxgw})
				w.tgw(att)
			})
		}
	}
	// AWS VPN on a TGW: the routes of the VPN attachment's route table (BGP),
	// or anything with static routes (on-prem routes it by hand).
	for i := range w.e.TGWAttachments {
		att := &w.e.TGWAttachments[i]
		if t := findTGW(w.e, att.TGWID); att.Type != model.AttVPN || (t != nil && t.Kind == model.TGWKindVirtualHub) {
			continue
		}
		var vpn *model.VPNConnection
		for j := range w.e.VPNs {
			if strings.EqualFold(w.e.VPNs[j].ID, att.ResourceID) {
				vpn = &w.e.VPNs[j]
			}
		}
		if vpn == nil {
			continue
		}
		for _, rtb := range w.e.TGWRouteTables {
			if rtb.ID != att.Association {
				continue
			}
			for _, r := range rtb.Routes {
				if r.State != "active" || r.TargetID == att.ID {
					continue
				}
				vpn, att := vpn, att
				add(name(vpn.Ref), r.Destination, 1, append([]string{vpn.ID}, cgw(vpn.CustomerGatewayID)...), func(w *walker) {
					w.vpnIn(vpn)
					w.tgw(att)
				})
			}
		}
	}
	// Azure gateways: the gateway VNet and the VNets that use it.
	for i := range w.e.VGWs {
		g := &w.e.VGWs[i]
		if g.Provider != model.ProviderAzure || g.VPCID == "" || g.SubnetID == "" {
			continue
		}
		var ranges []string
		if v := findVPC(w.e, g.VPCID); v != nil {
			ranges = append(ranges, v.CIDRs...)
		}
		for _, p := range w.e.Peerings {
			if strings.EqualFold(p.AccepterVPC, g.VPCID) && p.UseRemoteGateways {
				ranges = append(ranges, p.RequesterCIDRs...)
			}
		}
		type link struct {
			n    string
			keys []string
			vpn  *model.VPNConnection
		}
		var ls []link
		pref := 1
		if g.Kind == model.GatewayExpressRoute {
			pref = 0
			for _, c := range g.Circuits {
				ls = append(ls, link{n: refName(w.e, c), keys: []string{c}})
			}
		} else {
			for j := range w.e.VPNs {
				v := &w.e.VPNs[j]
				if strings.EqualFold(v.VGWID, g.ID) {
					ls = append(ls, link{n: name(v.Ref), keys: append([]string{v.ID}, cgw(v.CustomerGatewayID)...), vpn: v})
				}
			}
			// an up connection is the one on-prem uses
			sort.SliceStable(ls, func(a, b int) bool {
				return ls[a].vpn != nil && tunnelsUp(*ls[a].vpn) && !(ls[b].vpn != nil && tunnelsUp(*ls[b].vpn))
			})
		}
		for _, r := range ranges {
			for _, l := range ls {
				g, l := g, l
				add(l.n, r, pref, append(l.keys, g.ID, name(g.Ref)), func(w *walker) {
					if l.vpn != nil {
						w.vpnIn(l.vpn)
					}
					kind := "VPN gateway"
					if g.Kind == model.GatewayExpressRoute {
						kind = "ExpressRoute gateway"
					}
					w.add(Hop{Title: kind, Where: acctName(w.e, g.Account) + " · " + name(g.Ref), Decided: "enters " + vpcName(w.e, g.VPCID) + " through " + subnetName(w.e, g.SubnetID), Status: StatusOK, Provider: g.Provider, Ref: g.ID})
					w.subnet(g.SubnetID, false)
				})
			}
		}
	}
	// Azure Virtual WAN hubs: VNet connections, reached from VPN sites.
	for i := range w.e.TGWAttachments {
		a := &w.e.TGWAttachments[i]
		hub := findTGW(w.e, a.TGWID)
		if hub == nil || hub.Kind != model.TGWKindVirtualHub || a.Type != model.AttVPN {
			continue
		}
		var vpn *model.VPNConnection
		for j := range w.e.VPNs {
			if strings.EqualFold(w.e.VPNs[j].ID, a.ResourceID) {
				vpn = &w.e.VPNs[j]
			}
		}
		for _, b := range w.e.TGWAttachments {
			if !strings.EqualFold(b.TGWID, hub.ID) || b.Type != model.AttVPC {
				continue
			}
			for _, c := range vpcCIDRsOf(w.e, b.ResourceID) {
				a, hub, vpn := a, hub, vpn
				n := name(a.Ref)
				var keys []string
				if vpn != nil {
					keys = append([]string{vpn.ID}, cgw(vpn.CustomerGatewayID)...)
				}
				add(n, c, 1, keys, func(w *walker) {
					if vpn != nil {
						w.vpnIn(vpn)
					}
					w.hub(hub, a)
				})
			}
		}
	}
	return out
}

func (w *walker) dxName(dxgwID string) string {
	for _, v := range w.e.VIFs {
		if strings.EqualFold(v.DXGatewayID, dxgwID) && bgpUp(v) {
			for _, c := range w.e.DXConnections {
				if c.ID == v.ConnectionID {
					return name(c.Ref)
				}
			}
			for _, l := range w.e.DXLags {
				if l.ID == v.ConnectionID {
					return name(l.Ref)
				}
			}
		}
	}
	return refName(w.e, dxgwID)
}

func tunnelsUp(v model.VPNConnection) bool {
	for _, t := range v.Tunnels {
		if strings.EqualFold(t.Status, "UP") {
			return true
		}
	}
	return false
}

// vpnIn is the VPN hop of a flow coming in from on-prem.
func (w *walker) vpnIn(v *model.VPNConnection) {
	up := 0
	for _, t := range v.Tunnels {
		if strings.EqualFold(t.Status, "UP") {
			up++
		}
	}
	h := Hop{Title: "Site-to-Site VPN", Where: acctName(w.e, v.Account) + " · " + name(v.Ref), Decided: fmt.Sprintf("%d of %d tunnels up", up, len(v.Tunnels)), Status: StatusOK, Provider: v.Provider, Ref: v.ID}
	if len(v.Tunnels) > 0 && up == 0 {
		h.Status = StatusBlocked
		w.add(h)
		w.stop(Blocked, "Every tunnel of "+name(v.Ref)+" is down.")
		return
	}
	if len(v.Tunnels) > 1 && up < len(v.Tunnels) {
		h.Status, h.Note = StatusWarn, "no tunnel redundancy"
	}
	w.add(h)
}

// ---- Azure Virtual WAN ---------------------------------------------------------

func (w *walker) hubFromVNet(hub *model.TransitGateway, vnetID string) {
	for i := range w.e.TGWAttachments {
		a := &w.e.TGWAttachments[i]
		if strings.EqualFold(a.TGWID, hub.ID) && strings.EqualFold(a.ResourceID, vnetID) {
			w.hub(hub, a)
			return
		}
	}
	w.unknown(Hop{Title: "Virtual WAN hub", Where: name(hub.Ref), Decided: "no connection for " + vpcName(w.e, vnetID)}, "The VNet's hub connection is not in the scan.")
}

func (w *walker) hub(hub *model.TransitGateway, in *model.TGWAttachment) {
	if w.done() || !w.visit("hub "+in.ID) {
		return
	}
	for _, ri := range hub.RoutingIntent {
		if ri.Traffic == "private" && w.dst.IsPrivate() || ri.Traffic == "internet" && !w.dst.IsPrivate() {
			w.add(Hop{Title: "Virtual WAN hub", Where: acctName(w.e, hub.Owner) + " · " + name(hub.Ref), Decided: "routing intent sends " + ri.Traffic + " traffic to " + refName(w.e, ri.NextHop), Status: StatusOK, Provider: hub.Provider, Ref: hub.ID, Firewall: refName(w.e, ri.NextHop)})
			if !has(w.p.Firewalls, refName(w.e, ri.NextHop)) {
				w.p.Firewalls = append(w.p.Firewalls, refName(w.e, ri.NextHop))
			}
			break
		}
	}
	var rtb *model.TGWRouteTable
	for i := range w.e.TGWRouteTables {
		if strings.EqualFold(w.e.TGWRouteTables[i].ID, in.Association) {
			rtb = &w.e.TGWRouteTables[i]
		}
	}
	where := acctName(w.e, hub.Owner) + " · " + name(hub.Ref)
	if rtb == nil {
		w.unknown(Hop{Title: "Virtual WAN hub", Where: where, Decided: "the connection's route table was not read"}, "The hub route table of "+name(in.Ref)+" was not read.")
		return
	}
	rt, alts, ok := w.pick(rtb.Routes)
	if !ok {
		w.add(Hop{Title: "Hub route table", Where: where + " · " + name(rtb.Ref), Decided: "no route to " + w.dst.String(), Status: StatusBlocked, Ref: rtb.ID})
		w.stop(Blocked, "The hub route table "+name(rtb.Ref)+" has no route to "+w.dst.String()+".")
		return
	}
	w.add(Hop{Title: "Hub route table", Where: where + " · " + name(rtb.Ref), Decided: w.describe(rt, "from "+name(in.Ref), alts), Status: StatusOK, Provider: hub.Provider, Ref: rtb.ID})
	for i := range w.e.TGWAttachments {
		out := &w.e.TGWAttachments[i]
		if !strings.EqualFold(out.ID, rt.TargetID) {
			continue
		}
		switch out.Type {
		case model.AttVPC:
			vpc := findVPC(w.e, out.ResourceID)
			if vpc == nil || !scanned(w.e, out.ResourceOwner) {
				w.unknown(Hop{Title: "Hub connection", Where: name(out.Ref), Decided: "account not scanned"}, acctName(w.e, out.ResourceOwner)+" could not be scanned.")
				return
			}
			w.add(Hop{Title: "Hub connection → VNet", Where: acctName(w.e, vpc.Account) + " · " + name(vpc.Ref), Decided: name(out.Ref), Status: StatusOK, Provider: vpc.Provider, Ref: out.ID})
			if inCIDRs(vpc.CIDRs, w.dst) {
				w.arrive(vpc, nil)
				return
			}
			w.stop(Blocked, "A hub connection only delivers to the VNet's own range.")
		case model.AttVPN:
			w.vpnLink(out.ResourceID, out)
		default:
			w.unknown(Hop{Title: "Hub connection", Where: name(out.Ref), Decided: out.Type + " connections are not followed"}, "The hub connection "+name(out.Ref)+" is not followed.")
		}
		return
	}
	w.unknown(Hop{Title: "Hub connection", Where: rt.TargetID, Decided: "not in the scan"}, "The hub connection "+rt.TargetID+" is not in the scan.")
}

// appliance is an Azure next hop of type virtual appliance.
func (w *walker) appliance(ip string) {
	if f := firewallByIP(w.e, ip); f != nil {
		for _, ep := range f.Endpoints {
			if ep.IP == ip {
				w.firewall(f, ep)
				return
			}
		}
	}
	w.unknown(Hop{Title: "Network virtual appliance", Where: ip, Decided: "the appliance's own routing is not scanned"},
		"The virtual appliance at "+ip+" is not an Azure Firewall PathSight read, so what it does with the traffic is unknown.")
}

// ---- helpers -----------------------------------------------------------------

func findSubnet(e *model.Estate, id string) *model.Subnet {
	for i := range e.Subnets {
		if strings.EqualFold(e.Subnets[i].ID, id) {
			return &e.Subnets[i]
		}
	}
	return nil
}

func findVPC(e *model.Estate, id string) *model.VPC {
	for i := range e.VPCs {
		if strings.EqualFold(e.VPCs[i].ID, id) {
			return &e.VPCs[i]
		}
	}
	return nil
}

func findTGW(e *model.Estate, id string) *model.TransitGateway {
	for i := range e.TGWs {
		if strings.EqualFold(e.TGWs[i].ID, id) {
			return &e.TGWs[i]
		}
	}
	return nil
}

func findVGW(e *model.Estate, id string) *model.VGW {
	for i := range e.VGWs {
		if strings.EqualFold(e.VGWs[i].ID, id) {
			return &e.VGWs[i]
		}
	}
	return nil
}

func hasRouteTable(e *model.Estate, id string) bool {
	for _, r := range e.TGWRouteTables {
		if r.ID == id {
			return true
		}
	}
	return false
}

func firewallByIP(e *model.Estate, ip string) *model.Firewall {
	for i := range e.Firewalls {
		for _, ep := range e.Firewalls[i].Endpoints {
			if ep.IP == ip {
				return &e.Firewalls[i]
			}
		}
	}
	return nil
}

func ownerOfDXGW(e *model.Estate, id string) string {
	for _, g := range e.DXGateways {
		if g.ID == id {
			return g.Owner
		}
	}
	return ""
}

func isInspection(e *model.Estate, v *model.VPC) bool {
	for _, f := range e.Firewalls {
		if strings.EqualFold(f.VPCID, v.ID) {
			return true
		}
	}
	return false
}

func scanned(e *model.Estate, acct string) bool {
	for _, a := range e.Accounts {
		if strings.EqualFold(a.ID, acct) {
			return a.Scanned
		}
	}
	return false
}

func acctName(e *model.Estate, id string) string {
	for _, a := range e.Accounts {
		if strings.EqualFold(a.ID, id) {
			if a.Name != "" {
				return a.Name
			}
			return a.ID
		}
	}
	if id == "" {
		return "unknown account"
	}
	return id
}

func vpcName(e *model.Estate, id string) string {
	if v := findVPC(e, id); v != nil {
		return name(v.Ref)
	}
	return lastPart(id)
}

func subnetName(e *model.Estate, id string) string {
	if s := findSubnet(e, id); s != nil {
		return name(s.Ref)
	}
	return lastPart(id)
}

func subnetAZ(e *model.Estate, id string) string {
	if s := findSubnet(e, id); s != nil {
		return s.AZ
	}
	return ""
}

// refName finds a resource's name by its ID anywhere in the estate.
func refName(e *model.Estate, id string) string {
	if id == "" {
		return ""
	}
	for _, r := range refs(e) {
		if strings.EqualFold(r.ID, id) {
			return name(r)
		}
	}
	return lastPart(id)
}

func refs(e *model.Estate) []model.Ref {
	var out []model.Ref
	for _, x := range e.VPCs {
		out = append(out, x.Ref)
	}
	for _, x := range e.TGWs {
		out = append(out, x.Ref)
	}
	for _, x := range e.TGWAttachments {
		out = append(out, x.Ref)
	}
	for _, x := range e.IGWs {
		out = append(out, x.Ref)
	}
	for _, x := range e.NATs {
		out = append(out, x.Ref)
	}
	for _, x := range e.Peerings {
		out = append(out, x.Ref)
	}
	for _, x := range e.VGWs {
		out = append(out, x.Ref)
	}
	for _, x := range e.DXGateways {
		out = append(out, x.Ref)
	}
	for _, x := range e.DXConnections {
		out = append(out, x.Ref)
	}
	for _, x := range e.Firewalls {
		out = append(out, x.Ref)
	}
	for _, x := range e.Endpoints {
		out = append(out, x.Ref)
	}
	return out
}

func name(r model.Ref) string {
	if r.Name != "" {
		return r.Name
	}
	return lastPart(r.ID)
}

func lastPart(id string) string {
	if i := strings.LastIndex(id, "/"); i >= 0 {
		return id[i+1:]
	}
	return id
}

func lower(xs []string) []string {
	out := make([]string, len(xs))
	for i, x := range xs {
		out[i] = strings.ToLower(x)
	}
	return out
}

func kindOf(v *model.VPC) string {
	if v.Provider == model.ProviderAzure {
		return "VNet"
	}
	return "VPC"
}

func inCIDRs(cidrs []string, a netip.Addr) bool {
	for _, c := range cidrs {
		if p, err := netip.ParsePrefix(c); err == nil && p.Contains(a) {
			return true
		}
	}
	return false
}

func coverBits(cidrs []string, a netip.Addr) int {
	best := -1
	for _, c := range cidrs {
		if p, err := netip.ParsePrefix(c); err == nil && p.Contains(a) && p.Bits() > best {
			best = p.Bits()
		}
	}
	return best
}

func vpnRanges(e *model.Estate, v *model.VPNConnection) []string {
	out := append([]string(nil), v.StaticRoutes...)
	for _, c := range e.CGWs {
		if strings.EqualFold(c.ID, v.CustomerGatewayID) {
			out = append(out, c.CIDRs...)
		}
	}
	return out
}

func vpcCIDRsOf(e *model.Estate, id string) []string {
	if v := findVPC(e, id); v != nil {
		return v.CIDRs
	}
	return nil
}

func vpcCIDR(e *model.Estate, id string) string {
	if c := vpcCIDRsOf(e, id); len(c) > 0 {
		return c[0]
	}
	return ""
}

// vpcOf returns the scanned VPC or VNet whose range holds ip (the most
// specific one).
func vpcOf(e *model.Estate, ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	best, bits := "", -1
	for _, v := range e.VPCs {
		if b := coverBits(v.CIDRs, a); b > bits {
			best, bits = v.ID, b
		}
	}
	return best
}

// subnetOf returns the subnet of a VPC that holds ip.
func subnetOf(e *model.Estate, vpcID, ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	for _, s := range e.Subnets {
		if strings.EqualFold(s.VPCID, vpcID) && inCIDRs([]string{s.CIDR}, a) {
			return s.ID
		}
	}
	return ""
}

// siteOf returns the client-file on-prem site that holds ip, else any site.
func siteOf(e *model.Estate, ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	found := ""
	for _, s := range e.OnPrem {
		if inCIDRs(s.CIDRs, a) {
			if s.Source == "client-file" {
				return s.Name
			}
			if found == "" {
				found = s.Name
			}
		}
	}
	return found
}

func firstHost(cidr string) string { return hostIn(cidr, 10) }

// hostIn returns the n-th address of a range in its first /24.
func hostIn(cidr string, n int) string {
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return ""
	}
	a := p.Masked().Addr()
	for i := 0; i < n; i++ {
		a = a.Next()
	}
	if !p.Contains(a) {
		return p.Addr().String()
	}
	return a.String()
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

func isShared(a netip.Addr) bool { return cgnat.Contains(a) }
