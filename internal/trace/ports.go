package trace

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/magnuscloud/pathsight/internal/fwrules"
	"github.com/magnuscloud/pathsight/internal/model"
)

// Port is the protocol and port a flow is checked on.
type Port struct {
	Proto string `json:"proto"` // tcp, udp, icmp
	Port  int    `json:"port,omitempty"`
	// Host is the name the client asks for (TLS SNI or HTTP Host), when the
	// destination was given as a name; firewall domain rules use it.
	Host string `json:"host,omitempty"`
}

func (p Port) String() string {
	if p.Proto == "icmp" {
		return "icmp"
	}
	return fmt.Sprintf("%s/%d", p.Proto, p.Port)
}

// ParsePort reads a protocol and a port, such as ("tcp", "443"), ("", "udp/53")
// or ("icmp", ""). It returns nil when no port was asked for.
func ParsePort(proto, port string) (*Port, error) {
	proto, port = strings.ToLower(strings.TrimSpace(proto)), strings.TrimSpace(port)
	if a, b, ok := strings.Cut(port, "/"); ok {
		proto, port = strings.ToLower(strings.TrimSpace(a)), strings.TrimSpace(b)
	}
	if proto == "icmp" || proto == "ping" {
		return &Port{Proto: "icmp"}, nil
	}
	if port == "" {
		return nil, nil
	}
	if proto == "" {
		proto = "tcp"
	}
	if proto != "tcp" && proto != "udp" {
		return nil, fmt.Errorf("protocol %q: use tcp, udp or icmp", proto)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return nil, fmt.Errorf("port %q: use a number from 1 to 65535", port)
	}
	return &Port{Proto: proto, Port: n}, nil
}

// Port check results. A check whose data was not read is skipped, never
// allowed.
const (
	Allowed    = "allowed"
	Denied     = "blocked"
	Skipped    = "skipped"
	NotChecked = "not-checked"
)

// Check is one filter the flow passes: a security group, network ACL or
// network security group at one end, in one direction.
type Check struct {
	Side      string `json:"side"`      // source, destination
	What      string `json:"what"`      // security groups, network ACL, network security group (subnet or NIC)
	Name      string `json:"name"`      // the resource(s), by name
	Direction string `json:"direction"` // outbound, inbound, return
	Result    string `json:"result"`    // allowed, blocked, unknown, skipped
	Detail    string `json:"detail"`
	Provider  string `json:"provider,omitempty"`
}

// PortCheck is what the security groups, network ACLs and network security
// groups at both ends say about one port.
type PortCheck struct {
	Port       string   `json:"port"`
	Result     string   `json:"result"` // allowed, blocked, unknown, not-checked
	Summary    string   `json:"summary"`
	Checks     []Check  `json:"checks"`
	NotChecked []string `json:"notChecked,omitempty"`
	// Firewalls is the rule evaluation of each firewall on the path whose
	// rules were read.
	Firewalls []fwrules.Result `json:"firewalls,omitempty"`
}

// TracePort is Trace with a port: the filters at both ends are checked, and
// a port they block makes the flow not reachable. A filter that could not be
// read makes the verdict unknown, never reachable.
func TracePort(e *model.Estate, from, to Endpoint, p *Port) Result {
	r := Trace(e, from, to)
	if p == nil {
		return r
	}
	pc := CheckPorts(e, from, to, *p, r)
	r.Ports = &pc
	for _, fr := range pc.Firewalls {
		for _, path := range []*Path{&r.Forward, &r.Return} {
			for i := range path.Hops {
				h := &path.Hops[i]
				if h.Firewall != fr.Firewall || !strings.Contains(h.Decided, "rules") {
					continue
				}
				h.Decided = firewallKind(fr.Provider) + ": " + fr.Summary
				switch fr.Verdict {
				case fwrules.Blocked:
					h.Status = StatusBlocked
				case fwrules.Unknown:
					if h.Status == StatusOK {
						h.Status = StatusWarn
					}
				}
			}
		}
	}
	if r.Verdict != Reachable {
		return r
	}
	switch pc.Result {
	case Denied:
		r.Verdict = NotReachable
		r.Summary = "Not reachable (calculated) on " + pc.Port + ": the routes connect, but " + pc.Summary
	case Unknown:
		r.Verdict = Unknown
		r.Summary = "Unknown (calculated) on " + pc.Port + ": the routes connect, but " + pc.Summary
	case Allowed:
		r.Summary = strings.TrimSuffix(r.Summary, ".") + "; " + pc.Summary
	}
	return r
}

// CheckPorts checks a port against the filters at both ends of a flow and the
// rules of the firewalls on the path, where they were read. Filters on subnets
// in between (Transit Gateway attachment or firewall subnets), firewalls whose
// rules were not read and on-prem are listed as not checked.
func CheckPorts(e *model.Estate, from, to Endpoint, p Port, r Result) PortCheck {
	c := &checker{e: e, p: p}
	pc := PortCheck{Port: p.String(), Checks: []Check{}}
	if from.Kind == KindCloud {
		pc.Checks = append(pc.Checks, c.end(from, to, "source")...)
	}
	if to.Kind == KindCloud {
		pc.Checks = append(pc.Checks, c.end(to, from, "destination")...)
	}
	pc.NotChecked = c.notChecked
	for _, k := range []Endpoint{from, to} {
		switch k.Kind {
		case KindOnPrem:
			pc.NotChecked = append(pc.NotChecked, "On-prem firewalls and ACLs at "+orDefault(k.Site, "the on-prem end")+" are not known to PathSight.")
		case KindInternet:
			if k.IP == to.IP {
				listens := "listens on " + p.String()
				if p.Proto == "icmp" {
					listens = "answers ping"
				}
				pc.NotChecked = append(pc.NotChecked, "Whether "+k.IP+" "+listens+" is not known; the return traffic is not traced.")
			}
		}
	}
	fws := append(append([]string(nil), r.Forward.Firewalls...), r.Return.Firewalls...)
	seen := map[string]bool{}
	for _, f := range fws {
		if seen[f] {
			continue
		}
		seen[f] = true
		fw := firewallByName(e, f, r)
		if fw == nil || !fwrules.HasRules(e, fw) {
			pc.NotChecked = append(pc.NotChecked, "The rules of firewall "+f+" are not read, so whether it allows "+p.String()+" is not known.")
			continue
		}
		src, err1 := netip.ParseAddr(from.IP)
		dst, err2 := netip.ParseAddr(to.IP)
		if err1 != nil || err2 != nil {
			pc.NotChecked = append(pc.NotChecked, "The rules of firewall "+f+" were not evaluated: the flow has no address at one end.")
			continue
		}
		// A stateful firewall decides on the first packet; the replies of an
		// allowed connection are let through, so the forward flow is evaluated.
		res := fwrules.Evaluate(e, fw, fwrules.Flow{Src: src, Dst: dst, Proto: p.Proto, Port: p.Port, Host: p.Host})
		pc.Firewalls = append(pc.Firewalls, res)
		k := Check{Side: "path", What: firewallKind(fw.Provider), Name: f, Direction: "forward", Detail: res.Summary, Provider: fw.Provider}
		switch res.Verdict {
		case fwrules.Allowed:
			k.Result = Allowed
		case fwrules.Blocked:
			k.Result = Denied
		default:
			k.Result = Unknown
		}
		pc.Checks = append(pc.Checks, k)
	}
	if (from.Kind == KindCloud && from.Provider == model.ProviderAWS) || (to.Kind == KindCloud && to.Provider == model.ProviderAWS) {
		pc.NotChecked = append(pc.NotChecked, "Network ACLs are checked on the source and destination subnets only, not on subnets the path crosses in between.")
	}

	// Order the checks the way the packet meets them: source, path, destination.
	sideOrder := map[string]int{"source": 0, "path": 1, "destination": 2}
	sort.SliceStable(pc.Checks, func(i, j int) bool { return sideOrder[pc.Checks[i].Side] < sideOrder[pc.Checks[j].Side] })
	blocked, unknown := []Check{}, []Check{}
	for _, k := range pc.Checks {
		switch k.Result {
		case Denied:
			blocked = append(blocked, k)
		case Unknown, Skipped:
			unknown = append(unknown, k)
		}
	}
	switch {
	case len(blocked) > 0:
		pc.Result = Denied
		b := blocked[0]
		pc.Summary = fmt.Sprintf("it is blocked by the %s %s at the %s (%s): %s", b.What, b.Name, b.Side, b.Direction, b.Detail)
		if b.Side == "path" {
			pc.Summary = fmt.Sprintf("it is blocked by the %s %s on the path: %s", b.What, b.Name, b.Detail)
		}
	case len(unknown) > 0:
		pc.Result = Unknown
		u := unknown[0]
		pc.Summary = fmt.Sprintf("the %s %s at the %s (%s) could not be checked: %s", u.What, u.Name, u.Side, u.Direction, u.Detail)
		if u.Side == "path" {
			pc.Summary = fmt.Sprintf("what the %s %s does is not known: %s", u.What, u.Name, u.Detail)
		}
	case len(pc.Checks) == 0:
		pc.Result = NotChecked
		pc.Summary = "no security groups, network ACLs or network security groups were checked for " + p.String() + "."
	default:
		pc.Result = Allowed
		var ends, path []Check
		for _, k := range pc.Checks {
			if k.Side == "path" {
				path = append(path, k)
			} else {
				ends = append(ends, k)
			}
		}
		switch {
		case len(ends) == 0:
			pc.Summary = p.String() + " is allowed by the " + whatList(path) + " on the path."
		case len(path) == 0:
			pc.Summary = p.String() + " is allowed by the " + whatList(ends) + " at the ends."
		default:
			pc.Summary = p.String() + " is allowed by the " + whatList(ends) + " at the ends and the " + whatList(path) + " on the path."
		}
	}
	return pc
}

type checker struct {
	e          *model.Estate
	p          Port
	notChecked []string
}

// end checks the filters at one end. self is the end, peer the other one;
// side is "source" or "destination".
func (c *checker) end(self, peer Endpoint, side string) []Check {
	out := []Check{}
	outbound := side == "source"
	dir, back := "inbound", "return, outbound"
	if outbound {
		dir, back = "outbound", "return, inbound"
	}
	in := findInstance(c.e, self.Instance)
	if !scanned(c.e, self.Account) {
		return []Check{{Side: side, What: "filters", Name: acctName(c.e, self.Account), Direction: dir, Result: Skipped, Provider: self.Provider,
			Detail: "the account or subscription was not scanned, so its filters are not known"}}
	}
	if self.Provider == model.ProviderAzure {
		subnetNSG, ok := c.subnetNSG(self)
		nicCheck := func() {
			if in == nil && readFailed(c.e, self.Account, "list network interfaces") {
				out = append(out, Check{Side: side, What: "network security group (NIC)", Name: "network interfaces", Direction: dir, Result: Skipped, Provider: self.Provider,
					Detail: "network interfaces were not read in this subscription, so the NSG on the VM's network interface is not known"})
				return
			}
			if in == nil {
				c.notChecked = append(c.notChecked, "No VM was chosen at the "+side+", so the network security group on its network interface was not checked.")
				return
			}
			if len(in.SecurityGroups) == 0 {
				return
			}
			out = append(out, c.nsg(side, "network security group (NIC)", in.SecurityGroups[0], self, peer, in, outbound, dir))
		}
		subnetCheck := func() {
			switch {
			case !ok:
				out = append(out, Check{Side: side, What: "network security group (subnet)", Name: subnetName(c.e, self.SubnetID), Direction: dir, Result: Skipped, Provider: self.Provider,
					Detail: "network security groups were not read in this subscription (call refused or failed, or the scan is older than PathSight reading them); rescan to check"})
			case subnetNSG != "":
				out = append(out, c.nsg(side, "network security group (subnet)", subnetNSG, self, peer, in, outbound, dir))
			}
		}
		// Inbound: the subnet's NSG first, then the NIC's; outbound the other way round.
		if outbound {
			nicCheck()
			subnetCheck()
		} else {
			subnetCheck()
			nicCheck()
		}
		return out
	}

	// AWS: the instance's security groups (stateful) and the subnet's network ACL
	// (stateless, so the return traffic is checked too).
	switch {
	case in == nil && readFailed(c.e, self.Account, "DescribeInstances"):
		out = append(out, Check{Side: side, What: "security groups", Name: "instances", Direction: dir, Result: Skipped, Provider: self.Provider,
			Detail: "instances were not read in this account, so the security groups at this end are not known"})
	case in == nil:
		c.notChecked = append(c.notChecked, "No instance was chosen at the "+side+", so its security groups were not checked.")
	default:
		out = append(out, c.securityGroups(side, in, self, peer, outbound, dir))
	}
	acl := c.aclOf(self)
	if acl == nil {
		out = append(out, Check{Side: side, What: "network ACL", Name: subnetName(c.e, self.SubnetID), Direction: dir, Result: Skipped, Provider: self.Provider,
			Detail: "the subnet's network ACL was not read (call refused or failed, or the scan is older than PathSight reading them); rescan to check"})
		return out
	}
	res, why := c.nacl(acl, !outbound, peer.IP, c.p.Port)
	out = append(out, Check{Side: side, What: "network ACL", Name: name(acl.Ref), Direction: dir, Result: res, Detail: why, Provider: self.Provider})
	// The reply comes back to the source on an ephemeral port, and leaves the
	// destination to one.
	if c.p.Proto == "icmp" {
		res, why = c.nacl(acl, outbound, peer.IP, 0)
	} else {
		res, why = c.ephemeral(acl, outbound, peer.IP)
	}
	out = append(out, Check{Side: side, What: "network ACL", Name: name(acl.Ref), Direction: back, Result: res, Detail: why, Provider: self.Provider})
	return out
}

// ---- AWS security groups -------------------------------------------------------

func (c *checker) securityGroups(side string, in *model.Instance, self, peer Endpoint, outbound bool, dir string) Check {
	k := Check{Side: side, What: "security groups", Direction: dir, Provider: self.Provider}
	var names []string
	var possible, missing []string
	for _, id := range in.SecurityGroups {
		g := findGroup(c.e, id)
		if g == nil {
			missing = append(missing, id)
			names = append(names, id)
			continue
		}
		names = append(names, groupLabel(g.Ref))
		for _, r := range g.Rules {
			if r.Inbound == outbound {
				continue
			}
			switch m, why := c.sgRuleMatch(r, peer); m {
			case yes:
				k.Name, k.Result = strings.Join(namesOf(c.e, in.SecurityGroups), ", "), Allowed
				k.Detail = "allowed by " + groupLabel(g.Ref) + ": " + ruleText(r)
				return k
			case maybe:
				possible = append(possible, groupLabel(g.Ref)+": "+ruleText(r)+" ("+why+")")
			}
		}
	}
	k.Name = strings.Join(names, ", ")
	switch {
	case len(possible) > 0:
		k.Result, k.Detail = Unknown, "only a rule that may apply: "+possible[0]
	case len(missing) > 0:
		k.Result, k.Detail = Skipped, "security group "+strings.Join(missing, ", ")+" was not read (call refused or failed, or the scan is older than PathSight reading them); rescan to check"
	case len(in.SecurityGroups) == 0:
		k.Result, k.Detail = Skipped, "the instance's security groups are not known"
	default:
		k.Result, k.Detail = Denied, "no rule allows "+c.p.String()+" "+towards(outbound)+" "+peer.IP
	}
	return k
}

func (c *checker) sgRuleMatch(r model.FilterRule, peer Endpoint) (tri, string) {
	if !c.protoMatch(r.Protocol) || !portIn(r.Ports, c.p) {
		return no, ""
	}
	a, err := netip.ParseAddr(peer.IP)
	if err != nil {
		return no, ""
	}
	best := no
	why := ""
	if inCIDRs(r.Peers, a) {
		return yes, ""
	}
	for _, pl := range r.PrefixLists {
		l := findPrefixList(c.e, pl)
		if l == nil {
			best, why = maybe, "prefix list "+pl+" is AWS-managed or was not read"
			continue
		}
		if inCIDRs(l.Entries, a) {
			return yes, ""
		}
	}
	if len(r.Groups) > 0 {
		if pi := findInstance(c.e, peer.Instance); pi != nil {
			for _, g := range r.Groups {
				if has(pi.SecurityGroups, g) {
					return yes, ""
				}
			}
		} else if peer.Kind == KindCloud && peer.Provider == model.ProviderAWS {
			best, why = maybe, "it allows members of "+strings.Join(r.Groups, ", ")+" and no instance was chosen at the other end"
		}
	}
	return best, why
}

// ---- AWS network ACLs ------------------------------------------------------------

func (c *checker) aclOf(ep Endpoint) *model.NetworkACL {
	var def *model.NetworkACL
	for i := range c.e.NetworkACLs {
		a := &c.e.NetworkACLs[i]
		if has(a.Subnets, ep.SubnetID) {
			return a
		}
		if a.Default && strings.EqualFold(a.VPCID, ep.VPCID) {
			def = a
		}
	}
	return def
}

// nacl evaluates a network ACL in rule-number order for traffic to or from
// peer on port (0 for icmp or the flow's own protocol without a port).
func (c *checker) nacl(a *model.NetworkACL, inbound bool, peer string, port int) (string, string) {
	addr, err := netip.ParseAddr(peer)
	if err != nil {
		return Unknown, "the other end's address is not known"
	}
	rules := append([]model.FilterRule(nil), a.Rules...)
	sort.SliceStable(rules, func(i, j int) bool { return rules[i].Priority < rules[j].Priority })
	p := Port{Proto: c.p.Proto, Port: port}
	for _, r := range rules {
		if r.Inbound != inbound || !c.protoMatch(r.Protocol) || !portIn(r.Ports, p) || !inCIDRs(r.Peers, addr) {
			continue
		}
		rule := "rule " + ruleNumber(r.Priority) + " " + strings.ToLower(verb(r.Allow)) + "s " + ruleText(r)
		if r.Allow {
			return Allowed, rule
		}
		return Denied, rule
	}
	return Denied, "no rule matches " + p.String() + " " + towards(!inbound) + " " + peer + ", so the final deny applies"
}

// ephemeral checks the return traffic of a stateless ACL on the ephemeral
// ports clients use (Linux 32768-60999, Windows 49152-65535).
func (c *checker) ephemeral(a *model.NetworkACL, inbound bool, peer string) (string, string) {
	r1, w1 := c.nacl(a, inbound, peer, 32768)
	r2, w2 := c.nacl(a, inbound, peer, 65535)
	switch {
	case r1 == Allowed && r2 == Allowed:
		return Allowed, "replies on ephemeral ports 32768-65535: " + w1
	case r1 == Denied && r2 == Denied:
		return Denied, "replies on ephemeral ports 32768-65535 are not allowed: " + w1
	case r1 == Denied:
		return Unknown, "replies on some ephemeral ports are blocked (port 32768: " + w1 + "); whether this works depends on the client's operating system"
	default:
		return Unknown, "replies on some ephemeral ports are blocked (port 65535: " + w2 + "); whether this works depends on the client's operating system"
	}
}

// ---- Azure network security groups ---------------------------------------------

func (c *checker) subnetNSG(ep Endpoint) (string, bool) {
	for _, g := range c.e.SecurityGroups {
		if g.Kind != model.GroupNSG {
			continue
		}
		for _, s := range g.Subnets {
			if strings.EqualFold(s, ep.SubnetID) {
				return g.ID, true
			}
		}
	}
	// No NSG on the subnet is a real answer only if NSGs were read at all.
	read := !readFailed(c.e, ep.Account, "list network security groups")
	if read {
		read = false
		for _, g := range c.e.SecurityGroups {
			if g.Kind == model.GroupNSG && g.Account == ep.Account {
				read = true
			}
		}
		// A subscription with no NSG at all and no failed call: also a real answer,
		// unless the scan predates PathSight reading NSGs (then nothing says so).
		if !read && c.anyNICs(ep.Account) {
			read = true
		}
	}
	return "", read
}

func (c *checker) anyNICs(account string) bool {
	for _, in := range c.e.Instances {
		if in.Account == account {
			return true
		}
	}
	return false
}

func (c *checker) nsg(side, what, id string, self, peer Endpoint, in *model.Instance, outbound bool, dir string) Check {
	k := Check{Side: side, What: what, Name: lastPart(id), Direction: dir, Provider: self.Provider}
	g := findGroup(c.e, id)
	if g == nil {
		k.Result, k.Detail = Skipped, "the network security group was not read"
		return k
	}
	k.Name = name(g.Ref)
	rules := append([]model.FilterRule(nil), g.Rules...)
	sort.SliceStable(rules, func(i, j int) bool { return rules[i].Priority < rules[j].Priority })
	var pi *model.Instance
	if peer.Instance != "" {
		pi = findInstance(c.e, peer.Instance)
	}
	for _, r := range rules {
		if r.Inbound == outbound {
			continue
		}
		m, why := c.nsgRuleMatch(r, self, peer, in, pi)
		if m == no {
			continue
		}
		rule := "rule " + r.Name + " (priority " + strconv.Itoa(r.Priority) + ") " + strings.ToLower(verb(r.Allow)) + "s " + ruleText(r)
		if m == maybe {
			k.Result, k.Detail = Unknown, rule+" may apply: "+why
			return k
		}
		if r.Allow {
			k.Result, k.Detail = Allowed, rule
		} else {
			k.Result, k.Detail = Denied, rule
		}
		return k
	}
	k.Result, k.Detail = Denied, "no rule matches"
	return k
}

func (c *checker) nsgRuleMatch(r model.FilterRule, self, peer Endpoint, in, pi *model.Instance) (tri, string) {
	if !c.protoMatch(r.Protocol) || !portIn(r.Ports, c.p) {
		return no, ""
	}
	result, why := yes, ""
	worse := func(t tri, w string) {
		if t < result {
			result, why = t, w
		}
	}
	// The peer side: addresses and tags, or application security groups.
	if len(r.Peers) > 0 || len(r.Groups) == 0 {
		t, w := c.azMatch(r.Peers, peer.IP)
		worse(t, w)
	}
	if len(r.Groups) > 0 {
		switch {
		case pi != nil && overlap(pi.AppGroups, r.Groups):
		case pi != nil:
			worse(no, "")
		default:
			worse(maybe, "it names application security groups and no VM was chosen at the other end")
		}
	}
	if len(r.Locals) > 0 {
		t, w := c.azMatch(r.Locals, self.IP)
		worse(t, w)
	}
	if len(r.LocalGroups) > 0 {
		switch {
		case in != nil && overlap(in.AppGroups, r.LocalGroups):
		case in != nil:
			worse(no, "")
		default:
			worse(maybe, "it names application security groups and no VM was chosen at this end")
		}
	}
	if r.SourcePorts && result == yes {
		worse(maybe, "it only matches some source ports")
	}
	return result, why
}

// azMatch matches an address against Azure prefixes and service tags. The
// VirtualNetwork tag is taken as the scanned networks, on-prem sites and
// private ranges; Internet as any other address.
func (c *checker) azMatch(prefixes []string, ip string) (tri, string) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return maybe, "the address is not known"
	}
	result, why := no, ""
	for _, p := range prefixes {
		switch strings.ToLower(p) {
		case "*", "any", "0.0.0.0/0":
			return yes, ""
		case "virtualnetwork":
			if c.inVirtualNetwork(a) {
				return yes, ""
			}
		case "internet":
			if !c.inVirtualNetwork(a) {
				return yes, ""
			}
		case "azureloadbalancer":
		default:
			if pr, err := netip.ParsePrefix(p); err == nil {
				if pr.Contains(a) {
					return yes, ""
				}
			} else if ad, err := netip.ParseAddr(p); err == nil {
				if ad == a {
					return yes, ""
				}
			} else {
				result, why = maybe, "service tag "+p+" is not resolved by PathSight"
			}
		}
	}
	return result, why
}

func (c *checker) inVirtualNetwork(a netip.Addr) bool {
	if a.IsPrivate() || isShared(a) {
		return true
	}
	for _, v := range c.e.VPCs {
		if inCIDRs(v.CIDRs, a) {
			return true
		}
	}
	for _, s := range c.e.OnPrem {
		if inCIDRs(s.CIDRs, a) {
			return true
		}
	}
	return false
}

// ---- shared ---------------------------------------------------------------------

type tri int

const (
	no tri = iota
	maybe
	yes
)

func (c *checker) protoMatch(proto string) bool {
	return proto == "all" || proto == "*" || proto == c.p.Proto
}

func portIn(ranges []model.PortRange, p Port) bool {
	if len(ranges) == 0 || p.Proto == "icmp" || p.Port == 0 {
		return true
	}
	for _, r := range ranges {
		if p.Port >= r.From && p.Port <= r.To {
			return true
		}
	}
	return false
}

func ruleText(r model.FilterRule) string {
	proto := r.Protocol
	if proto == "all" {
		proto = "all traffic"
	}
	var ports []string
	for _, p := range r.Ports {
		if p.From == p.To {
			ports = append(ports, strconv.Itoa(p.From))
		} else {
			ports = append(ports, fmt.Sprintf("%d-%d", p.From, p.To))
		}
	}
	s := proto
	if len(ports) > 0 {
		s += " " + strings.Join(ports, ",")
	}
	peers := append(append(append([]string(nil), r.Peers...), r.PrefixLists...), r.Groups...)
	if len(peers) > 0 {
		dir := "from"
		if !r.Inbound {
			dir = "to"
		}
		s += " " + dir + " " + strings.Join(peers, ", ")
	}
	return s
}

func ruleNumber(n int) string {
	if n == 32767 {
		return "*"
	}
	return strconv.Itoa(n)
}

func verb(allow bool) string {
	if allow {
		return "Allow"
	}
	return "Deny"
}

func towards(outbound bool) string {
	if outbound {
		return "to"
	}
	return "from"
}

func whatList(cs []Check) string {
	seen := map[string]bool{}
	var out []string
	for _, k := range cs {
		w := k.What
		if strings.HasPrefix(w, "network security group") {
			w = "network security groups"
		} else if w == "network ACL" {
			w = "network ACLs"
		}
		if !seen[w] {
			seen[w] = true
			out = append(out, w)
		}
	}
	if len(out) <= 1 {
		return strings.Join(out, "")
	}
	return strings.Join(out[:len(out)-1], ", ") + " and " + out[len(out)-1]
}

func namesOf(e *model.Estate, ids []string) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if g := findGroup(e, id); g != nil {
			out = append(out, groupLabel(g.Ref))
		} else {
			out = append(out, id)
		}
	}
	return out
}

// groupLabel names a security group with its ID, such as "web (sg-0abc)".
func groupLabel(r model.Ref) string {
	if r.Name == "" || r.Name == r.ID || r.Provider == model.ProviderAzure {
		return name(r)
	}
	return r.Name + " (" + r.ID + ")"
}

func overlap(a, b []string) bool {
	for _, x := range a {
		for _, y := range b {
			if strings.EqualFold(x, y) {
				return true
			}
		}
	}
	return false
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// readFailed reports whether a call was skipped in an account.
func readFailed(e *model.Estate, account, call string) bool {
	for _, s := range e.Skipped {
		if s.Account == account && s.Call == call {
			return true
		}
	}
	return false
}

func findInstance(e *model.Estate, id string) *model.Instance {
	if id == "" {
		return nil
	}
	for i := range e.Instances {
		if strings.EqualFold(e.Instances[i].ID, id) {
			return &e.Instances[i]
		}
	}
	return nil
}

// InstanceEnd returns the first address and the network of an instance or VM.
func InstanceEnd(e *model.Estate, id string) (ip, vpc string, err error) {
	in := findInstance(e, id)
	if in == nil {
		return "", "", fmt.Errorf("unknown instance %q", id)
	}
	if len(in.PrivateIPs) == 0 {
		return "", "", fmt.Errorf("instance %s has no private address", name(in.Ref))
	}
	return in.PrivateIPs[0], in.VPCID, nil
}

// instanceByIP finds the instance in a VPC or VNet that has an address.
func instanceByIP(e *model.Estate, vpcID, ip string) *model.Instance {
	for i := range e.Instances {
		in := &e.Instances[i]
		if strings.EqualFold(in.VPCID, vpcID) && has(in.PrivateIPs, ip) {
			return in
		}
	}
	return nil
}

func findGroup(e *model.Estate, id string) *model.SecurityGroup {
	for i := range e.SecurityGroups {
		if strings.EqualFold(e.SecurityGroups[i].ID, id) {
			return &e.SecurityGroups[i]
		}
	}
	return nil
}

func findPrefixList(e *model.Estate, id string) *model.PrefixList {
	for i := range e.PrefixLists {
		if e.PrefixLists[i].ID == id {
			return &e.PrefixLists[i]
		}
	}
	return nil
}

func firewallKind(provider string) string {
	if provider == model.ProviderAzure {
		return "Azure Firewall"
	}
	return "Network Firewall"
}

// firewallByName finds a firewall the path names, preferring the one a hop
// refers to.
func firewallByName(e *model.Estate, n string, r Result) *model.Firewall {
	refs := map[string]bool{}
	for _, path := range []Path{r.Forward, r.Return} {
		for _, h := range path.Hops {
			if h.Firewall == n {
				refs[strings.ToLower(h.Ref)] = true
			}
		}
	}
	var byName *model.Firewall
	for i := range e.Firewalls {
		f := &e.Firewalls[i]
		if refs[strings.ToLower(f.ID)] {
			return f
		}
		if byName == nil && (name(f.Ref) == n || strings.EqualFold(f.ID, n)) {
			byName = f
		}
	}
	return byName
}
