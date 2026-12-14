// Package topology lays the estate out as a hub-and-spoke map: networks,
// hubs, inspection and egress, gateways, hybrid links, and on-prem sites and
// the internet, in that order from left to right. AWS and Azure share the
// same columns, so a combined scan shows both clouds meeting on-prem.
//
// Everything is calculated from the saved scan; nothing here calls AWS or
// Azure.
package topology

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/magnuscloud/pathsight/internal/model"
)

// Columns, left to right.
const (
	ColNetworks = iota
	ColHubs
	ColInspection
	ColGateways
	ColLinks
	ColOutside
)

// ColumnNames label the columns in the UI.
var ColumnNames = []string{"Networks", "Hubs", "Inspection and egress", "Gateways", "Hybrid links", "On-prem and internet"}

// Node kinds.
const (
	KindNetwork   = "network"
	KindUnscanned = "unscanned"
	KindHidden    = "hidden" // scanned, but left out by the stage or region filter
	KindHub       = "hub"
	KindFirewall  = "firewall"
	KindEgress    = "egress"
	KindGateway   = "gateway"
	KindLink      = "link"
	KindSite      = "site"
	KindInternet  = "internet"
)

// Node and edge states. Unknown is never shown as passed.
const (
	StatusOK      = "ok"
	StatusWarn    = "warn"
	StatusDown    = "down"
	StatusUnknown = "unknown"
)

// Edge kinds, as in the legend.
const (
	EdgeRouted   = "routed"
	EdgeFirewall = "firewall"
	EdgeDown     = "down"
	EdgeUnknown  = "unknown"
)

// Detail is one labelled fact shown when a node or edge is clicked.
type Detail struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

// Node is one box on the map.
type Node struct {
	ID       string   `json:"id"`
	Label    string   `json:"label"`
	Sub      string   `json:"sub,omitempty"`
	Kind     string   `json:"kind"`
	Provider string   `json:"provider,omitempty"`
	Column   int      `json:"column"`
	Status   string   `json:"status"`
	Details  []Detail `json:"details,omitempty"`
	// Refs are the resource IDs the node stands for (used to place a traced
	// path on the map); they are not sent to the UI.
	Refs []string `json:"-"`
	// cidrs of a site, for placing on-prem endpoints.
	cidrs []netip.Prefix
}

// Edge joins two nodes.
type Edge struct {
	ID      string   `json:"id"`
	From    string   `json:"from"`
	To      string   `json:"to"`
	Kind    string   `json:"kind"`
	Label   string   `json:"label,omitempty"`
	Details []Detail `json:"details,omitempty"`
	Refs    []string `json:"-"`
}

// Counts sum up the map for its footer.
type Counts struct {
	Accounts  int `json:"accounts"`
	Scanned   int `json:"scanned"`
	Networks  int `json:"networks"`
	Hubs      int `json:"hubs"`
	Firewalls int `json:"firewalls"`
	Links     int `json:"links"`
	Down      int `json:"down"`
	Unknown   int `json:"unknown"`
}

// Graph is the whole map.
type Graph struct {
	Columns []string `json:"columns"`
	Nodes   []Node   `json:"nodes"`
	Edges   []Edge   `json:"edges"`
	Counts  Counts   `json:"counts"`
	Notes   []string `json:"notes,omitempty"`
}

type builder struct {
	e     *model.Estate
	g     Graph
	byRef map[string]string // resource ID → node ID
	pairs map[string]int    // "a|b" → edge index, to merge duplicates
	sites []int             // node indexes of client-file sites
}

// Build lays out an estate.
func Build(e *model.Estate) Graph {
	b := &builder{e: e, byRef: map[string]string{}, pairs: map[string]int{}}
	b.g.Columns = ColumnNames
	b.networks()
	b.hubs()
	b.siteNodes()
	b.gateways()
	b.links()
	b.vpns()
	b.peerings()
	b.internet()
	b.unscanned()
	b.sortNodes()
	b.count()
	if len(b.g.Nodes) == 0 {
		b.g.Notes = append(b.g.Notes, "The scan has no networks to draw.")
	}
	return b.g
}

// ---- nodes ----------------------------------------------------------------

func (b *builder) add(n Node, refs ...string) string {
	n.ID = fmt.Sprintf("n%d", len(b.g.Nodes))
	if n.Status == "" {
		n.Status = StatusOK
	}
	for _, r := range refs {
		if r == "" {
			continue
		}
		n.Refs = append(n.Refs, r)
		if _, ok := b.byRef[r]; !ok {
			b.byRef[r] = n.ID
		}
	}
	b.g.Nodes = append(b.g.Nodes, n)
	return n.ID
}

func (b *builder) node(id string) *Node {
	for i := range b.g.Nodes {
		if b.g.Nodes[i].ID == id {
			return &b.g.Nodes[i]
		}
	}
	return nil
}

func (b *builder) alias(ref, nodeID string) {
	if ref == "" || nodeID == "" {
		return
	}
	if _, ok := b.byRef[ref]; !ok {
		b.byRef[ref] = nodeID
		if n := b.node(nodeID); n != nil {
			n.Refs = append(n.Refs, ref)
		}
	}
}

func (b *builder) acct(id string) model.Account {
	for _, a := range b.e.Accounts {
		if a.ID == id {
			return a
		}
	}
	return model.Account{ID: id}
}

func (b *builder) acctLabel(id string) string {
	a := b.acct(id)
	if a.Name != "" {
		return a.Name
	}
	return id
}

func hasFirewall(e *model.Estate, vpc string) *model.Firewall {
	for i := range e.Firewalls {
		if e.Firewalls[i].VPCID == vpc {
			return &e.Firewalls[i]
		}
	}
	return nil
}

func hasNAT(e *model.Estate, vpc string) bool {
	for _, n := range e.NATs {
		if n.VPCID == vpc {
			return true
		}
	}
	return false
}

func hasGateway(e *model.Estate, vpc string) bool {
	for _, g := range e.VGWs {
		if g.VPCID == vpc {
			return true
		}
	}
	return false
}

func onTGW(e *model.Estate, vpc string) bool {
	for _, a := range e.TGWAttachments {
		if a.Type == model.AttVPC && a.ResourceID == vpc {
			return true
		}
	}
	return false
}

func networkWord(provider string) string {
	if provider == model.ProviderAzure {
		return "VNet"
	}
	return "VPC"
}

// networks adds VPCs and VNets. An AWS VPC that holds a Network Firewall is
// drawn as the firewall (inspection VPC); an AWS VPC with NAT gateways on a
// transit gateway is drawn as egress; an Azure VNet with a firewall or a
// gateway is a hub.
func (b *builder) networks() {
	for _, v := range b.e.VPCs {
		a := b.acct(v.Account)
		refs := []string{v.ID}
		for _, s := range b.e.Subnets {
			if s.VPCID == v.ID {
				refs = append(refs, s.ID)
			}
		}
		for _, rt := range b.e.RouteTables {
			if rt.VPCID == v.ID {
				refs = append(refs, rt.ID)
			}
		}
		for _, n := range b.e.NATs {
			if n.VPCID == v.ID {
				refs = append(refs, n.ID)
			}
		}
		for _, g := range b.e.IGWs {
			if g.VPCID == v.ID {
				refs = append(refs, g.ID)
			}
		}
		details := []Detail{
			{networkWord(v.Provider), v.ID},
			{"Account", accountText(a)},
			{"Region", v.Region},
			{"Address space", strings.Join(v.CIDRs, ", ")},
		}
		if a.Stage != "" {
			details = append(details, Detail{"Stage", a.Stage})
		}
		if fw := hasFirewall(b.e, v.ID); fw != nil && v.Provider != model.ProviderAzure {
			fwID := b.add(Node{
				Label: nameOr(v.Name, v.ID), Sub: firewallSub(fw), Kind: KindFirewall, Provider: v.Provider,
				Column: ColInspection, Status: firewallStatus(fw),
				Details: append(details, firewallDetails(fw)...),
			}, append([]string{fw.ID}, refs...)...)
			_ = fwID
			continue
		}
		n := Node{Label: nameOr(v.Name, v.ID), Kind: KindNetwork, Provider: v.Provider, Column: ColNetworks, Details: details}
		sub := strings.Join(v.CIDRs, ", ")
		if a.Stage != "" {
			sub += " · " + a.Stage
		}
		n.Sub = sub
		switch {
		case v.Provider != model.ProviderAzure && hasNAT(b.e, v.ID) && onTGW(b.e, v.ID):
			n.Kind, n.Column, n.Sub = KindEgress, ColInspection, "egress "+networkWord(v.Provider)+" · NAT · "+sub
		case v.Provider == model.ProviderAzure && (hasFirewall(b.e, v.ID) != nil || hasGateway(b.e, v.ID)):
			n.Kind, n.Column, n.Sub = KindHub, ColHubs, "hub VNet · "+sub
		case a.Role == model.RoleHub && v.Provider == model.ProviderAzure:
			n.Kind, n.Column, n.Sub = KindHub, ColHubs, "hub VNet · "+sub
		}
		id := b.add(n, refs...)
		// Azure Firewall sits in the hub VNet; draw it beside the hub.
		if fw := hasFirewall(b.e, v.ID); fw != nil {
			var fwRefs []string
			fwRefs = append(fwRefs, fw.ID)
			for _, ep := range fw.Endpoints {
				fwRefs = append(fwRefs, ep.SubnetID, ep.EndpointID)
			}
			for _, s := range b.e.Subnets {
				if s.VPCID == v.ID && strings.EqualFold(lastSegment(s.ID), "AzureFirewallSubnet") {
					fwRefs = append(fwRefs, s.ID)
				}
			}
			fwID := b.add(Node{
				Label: nameOr(fw.Name, fw.ID), Sub: firewallSub(fw), Kind: KindFirewall, Provider: fw.Provider,
				Column: ColInspection, Status: firewallStatus(fw), Details: firewallDetails(fw),
			}, fwRefs...)
			// The firewall's subnets belong to the firewall, not the hub.
			for _, r := range fwRefs {
				b.byRef[r] = fwID
			}
			b.edge(id, fwID, EdgeFirewall, "hosts", nil)
		}
	}
}

func accountText(a model.Account) string {
	if a.Name != "" && a.Name != a.ID {
		return a.Name + " (" + a.ID + ")"
	}
	return a.ID
}

func firewallSub(fw *model.Firewall) string {
	if fw.Provider == model.ProviderAzure {
		s := "Azure Firewall"
		if fw.SKU != "" {
			s += " · " + fw.SKU
		}
		return s
	}
	azs := map[string]bool{}
	for _, ep := range fw.Endpoints {
		azs[ep.AZ] = true
	}
	return fmt.Sprintf("Network Firewall · %d AZ", len(azs))
}

func firewallStatus(fw *model.Firewall) string {
	for _, ep := range fw.Endpoints {
		if s := strings.ToLower(ep.Status); s != "" && s != "ready" && s != "succeeded" && s != "ok" {
			return StatusWarn
		}
	}
	return StatusOK
}

func firewallDetails(fw *model.Firewall) []Detail {
	d := []Detail{{"Firewall", fw.ID}}
	if fw.Policy.Name != "" {
		d = append(d, Detail{"Policy", fw.Policy.Name})
	}
	var eps []string
	for _, ep := range fw.Endpoints {
		s := ep.AZ
		if ep.IP != "" {
			s = strings.TrimSpace(s + " " + ep.IP)
		}
		if s != "" {
			eps = append(eps, s)
		}
	}
	if len(eps) > 0 {
		d = append(d, Detail{"Endpoints", strings.Join(eps, ", ")})
	}
	if len(fw.LogDestinations) == 0 {
		d = append(d, Detail{"Logging", "none found"})
	}
	return d
}

// hubs adds transit gateways and Virtual WAN hubs, and joins them to the
// networks attached to them.
func (b *builder) hubs() {
	for _, t := range b.e.TGWs {
		refs := []string{t.ID}
		for _, rt := range b.e.TGWRouteTables {
			if rt.TGWID == t.ID {
				refs = append(refs, rt.ID)
			}
		}
		sub := "Transit Gateway · " + b.acctLabel(t.Account)
		if t.Kind == model.TGWKindVirtualHub {
			sub = "Virtual WAN hub"
			if t.WAN != "" {
				sub += " · " + lastSegment(t.WAN)
			}
		}
		status := StatusOK
		if s := strings.ToLower(t.State); s != "" && s != "available" && s != "succeeded" {
			status = StatusWarn
		}
		d := []Detail{{"ID", t.ID}, {"Account", accountText(b.acct(t.Account))}, {"Region", t.Region}}
		if t.ASN != 0 {
			d = append(d, Detail{"ASN", fmt.Sprint(t.ASN)})
		}
		if len(t.CIDRBlocks) > 0 {
			d = append(d, Detail{"Address space", strings.Join(t.CIDRBlocks, ", ")})
		}
		for _, p := range t.RoutingIntent {
			d = append(d, Detail{"Routing intent", p.Traffic + " → " + lastSegment(p.NextHop)})
		}
		b.add(Node{Label: nameOr(t.Name, t.ID), Sub: sub, Kind: KindHub, Provider: t.Provider, Column: ColHubs, Status: status, Details: d}, refs...)
	}
	for _, a := range b.e.TGWAttachments {
		hub := b.byRef[a.TGWID]
		if hub == "" {
			continue
		}
		b.alias(a.ID, hub)
		kind := EdgeRouted
		if s := strings.ToLower(a.State); s != "" && s != "available" && s != "succeeded" {
			kind = EdgeDown
		}
		d := []Detail{{"Attachment", a.ID}, {"State", a.State}}
		if a.Association != "" {
			d = append(d, Detail{"Route table", lastSegment(a.Association)})
		}
		if a.Type == model.AttVPC && len(a.AZs) > 0 {
			d = append(d, Detail{"AZs", strings.Join(a.AZs, ", ")})
			if a.ApplianceMode {
				d = append(d, Detail{"Appliance mode", "on"})
			}
		}
		switch a.Type {
		case model.AttVPC:
			n := b.byRef[a.ResourceID]
			if n == "" {
				n = b.placeholder(a.ResourceID, a.ResourceOwner, b.providerOf(a.ResourceOwner, a.Provider))
			}
			if b.node(n).Kind == KindUnscanned {
				kind = EdgeUnknown
			}
			b.edge(n, hub, kind, nameOr(a.Name, "attachment"), d, a.ID)
		case model.AttPeering:
			peer := a.PeerTGW
			if peer == "" {
				peer = a.ResourceID
			}
			n := b.byRef[peer]
			if n == "" {
				n = b.add(Node{Label: lastSegment(peer), Sub: "peer hub · not scanned", Kind: KindUnscanned, Provider: a.Provider, Column: ColHubs, Status: StatusUnknown}, peer)
				kind = EdgeUnknown
			}
			b.edge(hub, n, kind, "hub peering", d, a.ID)
		}
	}
}

// placeholder is a network the scan knows of but could not read.
func (b *builder) placeholder(id, account, provider string) string {
	if n := b.byRef[id]; n != "" {
		return n
	}
	label := lastSegment(id)
	if a := b.acct(account); a.Scanned {
		return b.add(Node{
			Label: label, Sub: b.acctLabel(account) + " · outside the filters", Kind: KindHidden, Provider: provider, Column: ColNetworks, Status: StatusOK,
			Details: []Detail{{networkWord(provider), id}, {"Account", accountText(a)}, {"Note", "Scanned, but left out by the stage or region filter."}},
		}, id)
	}
	sub := "not scanned"
	if account != "" {
		sub = b.acctLabel(account) + " · not scanned"
	}
	return b.add(Node{
		Label: label, Sub: sub, Kind: KindUnscanned, Provider: provider, Column: ColNetworks, Status: StatusUnknown,
		Details: []Detail{{networkWord(provider), id}, {"Account", accountText(b.acct(account))}, {"Why unknown", "This account was not scanned, so its routes are not known."}},
	}, id)
}

func (b *builder) providerOf(account, fallback string) string {
	if len(account) == 12 && strings.Trim(account, "0123456789") == "" {
		return model.ProviderAWS
	}
	if strings.Count(account, "-") == 4 {
		return model.ProviderAzure
	}
	return fallback
}

// ---- on-prem sites --------------------------------------------------------

func (b *builder) siteNodes() {
	for _, s := range b.e.OnPrem {
		if s.Source != "client-file" {
			continue
		}
		b.sites = append(b.sites, len(b.g.Nodes))
		b.addSite(s.Name, s.CIDRs, "from the client file")
	}
}

func (b *builder) addSite(name string, cidrs []string, from string) string {
	n := Node{Label: name, Sub: strings.Join(cidrs, ", "), Kind: KindSite, Column: ColOutside, Status: StatusOK,
		Details: []Detail{{"Site", name}, {"Ranges", strings.Join(cidrs, ", ")}, {"Source", from}}}
	for _, c := range cidrs {
		if p, err := netip.ParsePrefix(c); err == nil {
			n.cidrs = append(n.cidrs, p.Masked())
		}
	}
	return b.add(n, "site:"+strings.ToLower(name))
}

// site finds the node for an on-prem end: a client-file site by name, by
// overlapping ranges or by a word of the name, else a site of its own.
func (b *builder) site(name string, cidrs []string) string {
	if name != "" {
		if n := b.byRef["site:"+strings.ToLower(name)]; n != "" {
			return n
		}
	}
	for _, c := range cidrs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			continue
		}
		for _, i := range b.sites {
			for _, q := range b.g.Nodes[i].cidrs {
				if p.Overlaps(q) {
					return b.g.Nodes[i].ID
				}
			}
		}
	}
	for _, w := range strings.FieldsFunc(strings.ToLower(name), func(r rune) bool { return r == '-' || r == '_' || r == ' ' || r == '.' }) {
		for _, i := range b.sites {
			if strings.EqualFold(b.g.Nodes[i].Label, w) {
				return b.g.Nodes[i].ID
			}
		}
	}
	if name == "" {
		name = "On-prem"
	}
	return b.addSite(name, cidrs, "seen on the link")
}

// ---- gateways and links ----------------------------------------------------

func (b *builder) gateways() {
	for _, g := range b.e.DXGateways {
		d := []Detail{{"ID", g.ID}, {"Account", accountText(b.acct(g.Account))}, {"State", g.State}}
		if g.ASN != 0 {
			d = append(d, Detail{"ASN", fmt.Sprint(g.ASN)})
		}
		b.add(Node{Label: nameOr(g.Name, g.ID), Sub: "Direct Connect gateway", Kind: KindGateway, Provider: g.Provider, Column: ColGateways, Details: d}, g.ID)
	}
	for _, g := range b.e.VGWs {
		sub := "Virtual private gateway"
		switch g.Kind {
		case model.GatewayVPN:
			sub = "VPN gateway"
		case model.GatewayExpressRoute:
			sub = "ExpressRoute gateway"
		}
		if g.SKU != "" {
			sub += " · " + g.SKU
		}
		d := []Detail{{"ID", g.ID}, {"Account", accountText(b.acct(g.Account))}, {"State", g.State}}
		if g.ASN != 0 {
			d = append(d, Detail{"ASN", fmt.Sprint(g.ASN)})
		}
		if g.Kind != "" {
			d = append(d, Detail{"BGP", onOff(g.BGP)}, Detail{"Active-active", onOff(g.ActiveActive)})
		}
		id := b.add(Node{Label: nameOr(g.Name, g.ID), Sub: sub, Kind: KindGateway, Provider: g.Provider, Column: ColGateways, Details: d}, g.ID, g.SubnetID)
		if g.VPCID != "" {
			n := b.byRef[g.VPCID]
			if n == "" {
				n = b.placeholder(g.VPCID, g.Account, g.Provider)
			}
			b.edge(n, id, EdgeRouted, "gateway", nil)
		}
	}
	for _, a := range b.e.DXAssocs {
		gw, to := b.byRef[a.DXGatewayID], b.byRef[a.AssociatedID]
		if gw == "" || to == "" {
			continue
		}
		kind, label := EdgeRouted, "association"
		if a.Pending || !strings.EqualFold(a.State, "associated") {
			kind, label = EdgeDown, "proposed, not accepted"
		}
		d := []Detail{{"Association", a.ID}, {"State", a.State}}
		if len(a.AllowedPrefixes) > 0 {
			d = append(d, Detail{"Allowed prefixes", strings.Join(a.AllowedPrefixes, ", ")})
		}
		b.edge(to, gw, kind, label, d, a.ID)
	}
	// A TGW attachment to a Direct Connect gateway is the same link as the
	// association; add it only when the association was not read.
	for _, a := range b.e.TGWAttachments {
		if a.Type == model.AttDXGW && b.byRef[a.ResourceID] != "" && b.byRef[a.TGWID] != "" {
			b.edge(b.byRef[a.TGWID], b.byRef[a.ResourceID], EdgeRouted, "association", nil, a.ID)
		}
	}
}

func onOff(v bool) string {
	if v {
		return "on"
	}
	return "off"
}

// links adds Direct Connect links (a LAG is one box) and ExpressRoute
// circuits, joined to their gateways by the virtual interfaces or circuit
// peerings on them, and to the site they land at.
func (b *builder) links() {
	lags := map[string]model.DXLag{}
	for _, l := range b.e.DXLags {
		lags[l.ID] = l
	}
	box := map[string]string{} // connection or LAG ID → node
	for _, l := range b.e.DXLags {
		var conns []model.DXConnection
		for _, c := range b.e.DXConnections {
			if c.LagID == l.ID {
				conns = append(conns, c)
			}
		}
		status := StatusOK
		switch {
		case l.MinimumLinks > 0 && l.ConnectionsUp < l.MinimumLinks:
			status = StatusDown
		case len(l.ConnectionIDs) > 0 && l.ConnectionsUp < len(l.ConnectionIDs):
			status = StatusWarn
		}
		refs := []string{l.ID}
		site := ""
		for _, c := range conns {
			refs = append(refs, c.ID)
			if site == "" {
				site = c.Site
			}
		}
		d := []Detail{{"LAG", l.ID}, {"Location", l.Location}, {"Bandwidth", l.Bandwidth},
			{"Links up", fmt.Sprintf("%d of %d (minimum %d)", l.ConnectionsUp, len(l.ConnectionIDs), l.MinimumLinks)}}
		id := b.add(Node{Label: nameOr(l.Name, l.ID), Sub: fmt.Sprintf("Direct Connect LAG · %s · %d links", l.Location, len(l.ConnectionIDs)),
			Kind: KindLink, Provider: l.Provider, Column: ColLinks, Status: status, Details: d}, refs...)
		box[l.ID] = id
		for _, c := range conns {
			box[c.ID] = id
		}
		b.toSite(id, site, nil, "lands at")
	}
	for _, c := range b.e.DXConnections {
		if box[c.ID] != "" {
			continue
		}
		status := StatusOK
		if s := strings.ToLower(c.State); s == "down" || s == "deleted" || s == "rejected" {
			status = StatusDown
		}
		sub := "Direct Connect · " + c.Location
		d := []Detail{{"Link", c.ID}, {"Location", c.Location}, {"Bandwidth", c.Bandwidth}, {"State", c.State}}
		if c.Provider == model.ProviderAzure {
			sub = "ExpressRoute · " + c.Location
			d = []Detail{{"Circuit", c.ID}, {"Peering location", c.Location}, {"Bandwidth", c.Bandwidth}, {"Provider", c.ServiceProvider}, {"SKU", c.SKU}, {"State", c.State}}
		}
		id := b.add(Node{Label: nameOr(c.Name, c.ID), Sub: sub, Kind: KindLink, Provider: c.Provider, Column: ColLinks, Status: status, Details: compact(d)}, c.ID)
		box[c.ID] = id
		b.toSite(id, c.Site, nil, "lands at")
	}
	// Virtual interfaces and circuit peerings join gateways to links.
	worst := map[string]string{}
	for _, v := range b.e.VIFs {
		link := box[v.ConnectionID]
		if link == "" {
			continue
		}
		b.alias(v.ID, link)
		bgp := bgpState(v.Peers)
		kind := EdgeRouted
		switch bgp {
		case "down":
			kind = EdgeDown
		case "unknown":
			kind = EdgeUnknown
		}
		worst[link] = worse(worst[link], bgp)
		label := nameOr(v.Name, v.ID) + " · BGP " + bgp
		d := []Detail{{"Interface", v.ID}, {"Type", v.Type}, {"BGP", bgp}}
		if v.VLAN != 0 {
			d = append(d, Detail{"VLAN", fmt.Sprint(v.VLAN)})
		}
		if bgp == "unknown" && v.Provider == model.ProviderAzure {
			d = append(d, Detail{"Why unknown", "Azure returns BGP state only through a POST call, which PathSight does not make."})
		}
		var gws []string
		gws = append(gws, v.DXGatewayID, v.VGWID)
		gws = append(gws, v.Gateways...)
		for _, g := range gws {
			if n := b.byRef[g]; n != "" && g != "" {
				b.edge(n, link, kind, label, d, v.ID)
			}
		}
	}
	for id, bgp := range worst {
		n := b.node(id)
		switch {
		case bgp == "down" && n.Status != StatusDown:
			// Every interface on the link has BGP down.
			n.Status = StatusDown
		case bgp == "mixed" && n.Status == StatusOK:
			n.Status = StatusWarn
		case bgp == "unknown" && n.Status == StatusOK:
			n.Status = StatusUnknown
		}
	}
}

// worse folds BGP states of the interfaces on one link: all down → down,
// some down → mixed, none known → unknown.
func worse(acc, s string) string {
	switch {
	case acc == "":
		return s
	case acc == s:
		return acc
	case acc == "down" || s == "down" || acc == "mixed":
		return "mixed"
	case acc == "unknown":
		return s
	}
	return acc
}

func bgpState(peers []model.BGPPeer) string {
	up, down := 0, 0
	for _, p := range peers {
		switch strings.ToLower(p.BGPStatus) {
		case "up":
			up++
		case "down":
			down++
		}
	}
	switch {
	case up > 0:
		return "up"
	case down > 0:
		return "down"
	}
	return "unknown"
}

func (b *builder) toSite(from, name string, cidrs []string, label string) {
	b.edge(from, b.site(name, cidrs), EdgeRouted, label, nil)
}

func (b *builder) vpns() {
	cgws := map[string]model.CustomerGateway{}
	for _, c := range b.e.CGWs {
		cgws[c.ID] = c
	}
	for _, v := range b.e.VPNs {
		up := 0
		for _, t := range v.Tunnels {
			if strings.EqualFold(t.Status, "UP") {
				up++
			}
		}
		status, kind := StatusOK, EdgeRouted
		switch {
		case len(v.Tunnels) > 0 && up == 0:
			status, kind = StatusDown, EdgeDown
		case up < len(v.Tunnels):
			status = StatusWarn
		}
		routing := "static"
		if !v.StaticRoutesOnly {
			routing = "BGP"
		}
		c := cgws[v.CustomerGatewayID]
		d := []Detail{{"Connection", v.ID}, {"State", v.State}, {"Tunnels up", fmt.Sprintf("%d of %d", up, len(v.Tunnels))}, {"Routing", routing}}
		if c.ID != "" {
			d = append(d, Detail{"Peer", nameOr(c.Name, c.ID)}, Detail{"Peer IP", c.IP})
		}
		id := b.add(Node{Label: nameOr(v.Name, v.ID), Sub: fmt.Sprintf("VPN · %d of %d tunnels up", up, len(v.Tunnels)),
			Kind: KindLink, Provider: v.Provider, Column: ColLinks, Status: status, Details: compact(d)}, v.ID, v.CustomerGatewayID)
		gw := b.byRef[v.VGWID]
		if gw == "" {
			gw = b.byRef[v.TGWID]
		}
		if gw != "" {
			b.edge(gw, id, kind, "tunnels", nil)
		}
		siteName := c.Site
		if siteName == "" {
			siteName = c.Name
		}
		b.edge(id, b.site(siteName, c.CIDRs), kind, "", nil)
	}
}

// peerings joins peered networks once, whichever side the peering was read
// from.
func (b *builder) peerings() {
	for _, p := range b.e.Peerings {
		from := b.byRef[p.RequesterVPC]
		if from == "" {
			from = b.placeholder(p.RequesterVPC, p.RequesterAccount, b.providerOf(p.RequesterAccount, p.Provider))
		}
		to := b.byRef[p.AccepterVPC]
		if to == "" {
			to = b.placeholder(p.AccepterVPC, p.AccepterAccount, b.providerOf(p.AccepterAccount, p.Provider))
		}
		kind := EdgeRouted
		if s := strings.ToLower(p.State); s != "active" && s != "connected" {
			kind = EdgeDown
		}
		if b.node(from).Kind == KindUnscanned || b.node(to).Kind == KindUnscanned {
			kind = EdgeUnknown
		}
		d := []Detail{{"Peering", p.ID}, {"State", p.State}}
		if p.UseRemoteGateways {
			d = append(d, Detail{"Uses remote gateways", "yes"})
		}
		if p.AllowGatewayTransit {
			d = append(d, Detail{"Gateway transit", "allowed"})
		}
		b.edge(from, to, kind, "peering", d, p.ID)
	}
}

// internet joins networks with an internet gateway, and Azure Firewalls, to
// the internet.
func (b *builder) internet() {
	var from []string
	label := map[string]string{}
	for _, g := range b.e.IGWs {
		if n := b.byRef[g.VPCID]; n != "" {
			from = append(from, n)
			label[n] = "internet gateway"
			if hasNAT(b.e, g.VPCID) {
				label[n] = "NAT · internet gateway"
			}
		}
	}
	for _, fw := range b.e.Firewalls {
		if fw.Provider == model.ProviderAzure {
			if n := b.byRef[fw.ID]; n != "" {
				from = append(from, n)
				label[n] = "public IP"
			}
		}
	}
	if len(from) == 0 {
		return
	}
	inet := b.add(Node{Label: "Internet", Kind: KindInternet, Column: ColOutside, Status: StatusOK}, "internet")
	for _, n := range from {
		b.edge(n, inet, EdgeRouted, label[n], nil)
	}
}

// unscanned adds a box for each account that could not be read and has no
// network on the map yet.
func (b *builder) unscanned() {
	seen := map[string]bool{}
	for _, n := range b.g.Nodes {
		for _, d := range n.Details {
			if d.Label == "Account" {
				seen[d.Value] = true
			}
		}
	}
	for _, a := range b.e.Accounts {
		if a.Scanned || seen[accountText(a)] {
			continue
		}
		b.add(Node{
			Label: nameOr(a.Name, a.ID), Sub: "account not scanned", Kind: KindUnscanned, Provider: b.providerOf(a.ID, b.e.Provider),
			Column: ColNetworks, Status: StatusUnknown,
			Details: compact([]Detail{{"Account", accountText(a)}, {"Why unknown", nameOr(a.LastError, "This account was not scanned, so paths through it are unknown.")}}),
		}, "account:"+a.ID)
	}
}

// ---- edges ----------------------------------------------------------------

func (b *builder) edge(from, to, kind, label string, d []Detail, refs ...string) {
	if from == "" || to == "" || from == to {
		return
	}
	if kind == EdgeRouted && (b.node(from).Kind == KindFirewall || b.node(to).Kind == KindFirewall) {
		kind = EdgeFirewall
	}
	key := from + "|" + to
	if from > to {
		key = to + "|" + from
	}
	if i, ok := b.pairs[key]; ok {
		e := &b.g.Edges[i]
		e.Refs = append(e.Refs, refs...)
		if rank(kind) > rank(e.Kind) {
			e.Kind = kind
		}
		if len(e.Details) == 0 {
			e.Details = d
		}
		return
	}
	b.pairs[key] = len(b.g.Edges)
	b.g.Edges = append(b.g.Edges, Edge{ID: fmt.Sprintf("e%d", len(b.g.Edges)), From: from, To: to, Kind: kind, Label: label, Details: compact(d), Refs: refs})
}

func rank(kind string) int {
	switch kind {
	case EdgeDown:
		return 3
	case EdgeUnknown:
		return 2
	case EdgeFirewall:
		return 1
	}
	return 0
}

// ---- finishing ------------------------------------------------------------

// sortNodes orders each column by provider and name, so AWS and Azure form
// bands; node IDs stay as they are.
func (b *builder) sortNodes() {
	kindRank := map[string]int{KindNetwork: 0, KindHub: 0, KindFirewall: 0, KindEgress: 1, KindGateway: 0, KindLink: 0, KindSite: 0, KindInternet: 2, KindUnscanned: 3, KindHidden: 4}
	sort.SliceStable(b.g.Nodes, func(i, j int) bool {
		x, y := b.g.Nodes[i], b.g.Nodes[j]
		if x.Column != y.Column {
			return x.Column < y.Column
		}
		if kindRank[x.Kind] != kindRank[y.Kind] {
			return kindRank[x.Kind] < kindRank[y.Kind]
		}
		if x.Provider != y.Provider {
			return x.Provider < y.Provider
		}
		return strings.ToLower(x.Label) < strings.ToLower(y.Label)
	})
}

func (b *builder) count() {
	c := &b.g.Counts
	c.Accounts = len(b.e.Accounts)
	for _, a := range b.e.Accounts {
		if a.Scanned {
			c.Scanned++
		}
	}
	for _, n := range b.g.Nodes {
		switch n.Kind {
		case KindNetwork, KindEgress:
			c.Networks++
		case KindHub:
			c.Hubs++
		case KindFirewall:
			c.Firewalls++
		case KindLink:
			c.Links++
		}
	}
	for _, e := range b.g.Edges {
		switch e.Kind {
		case EdgeDown:
			c.Down++
		case EdgeUnknown:
			c.Unknown++
		}
	}
}

func compact(d []Detail) []Detail {
	var out []Detail
	for _, x := range d {
		if x.Value != "" {
			out = append(out, x)
		}
	}
	return out
}

func nameOr(n, id string) string {
	if n != "" {
		return n
	}
	return lastSegment(id)
}

func lastSegment(id string) string {
	if i := strings.LastIndex(id, "/"); i >= 0 && i < len(id)-1 {
		return id[i+1:]
	}
	return id
}
