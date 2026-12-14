// Package hybrid builds the Hybrid Connectivity view: how resilient each
// private link into the cloud is, the virtual interfaces or circuit peerings
// and their BGP state, VPN tunnels, gateways and on-prem sites, for AWS and
// Azure alike. Everything is calculated from what the scan read; nothing is
// measured.
package hybrid

import (
	"fmt"
	"sort"
	"strings"

	"github.com/magnuscloud/pathsight/internal/model"
)

// Resilience tiers, after the AWS Direct Connect resiliency models and the
// ExpressRoute resiliency guidance.
const (
	TierNone    = "none"    // one link at one location
	TierSingle  = "single"  // two or more links, all at one location
	TierHigh    = "high"    // links at two or more locations, one at some
	TierMaximum = "maximum" // two or more links at each of two or more locations
)

// Location is one place where links land.
type Location struct {
	Name  string `json:"name"`
	Links int    `json:"links"`
}

// Resilience is one entry point from on-prem: an AWS Direct Connect gateway
// (or VGW with private VIFs) or an Azure ExpressRoute gateway.
type Resilience struct {
	Provider  string     `json:"provider"`
	Gateway   string     `json:"gateway"`
	Name      string     `json:"name"`
	Locations []Location `json:"locations"`
	Links     int        `json:"links"`
	Tier      string     `json:"tier"`
	// Target is the published availability of the tier (AWS only), as text.
	Target string `json:"target,omitempty"`
	Next   string `json:"next,omitempty"` // what the next tier needs
}

// VIF is a virtual interface (AWS) or circuit peering (Azure).
type VIF struct {
	Provider string   `json:"provider"`
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Type     string   `json:"type"`
	Link     string   `json:"link"`
	VLAN     int32    `json:"vlan"`
	BGP      string   `json:"bgp"` // up, down, unknown
	Gateway  string   `json:"gateway,omitempty"`
	Prefixes []string `json:"prefixes,omitempty"` // allowed prefixes (AWS) or route filter (Azure)
	Note     string   `json:"note,omitempty"`
}

// VPN is one VPN connection.
type VPN struct {
	Provider string            `json:"provider"`
	ID       string            `json:"id"`
	Name     string            `json:"name"`
	Gateway  string            `json:"gateway"`
	Peer     string            `json:"peer"`
	PeerIP   string            `json:"peerIp,omitempty"`
	Routing  string            `json:"routing"` // BGP, static
	State    string            `json:"state"`
	Tunnels  []model.VPNTunnel `json:"tunnels"`
	Ranges   []string          `json:"ranges,omitempty"`
}

// Gateway is an Azure virtual network gateway, a Virtual WAN gateway or an AWS VGW.
type Gateway struct {
	Provider     string   `json:"provider"`
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Kind         string   `json:"kind"`
	SKU          string   `json:"sku,omitempty"`
	In           string   `json:"in,omitempty"` // VNet, hub or VPC
	BGP          bool     `json:"bgp"`
	ActiveActive bool     `json:"activeActive"`
	PublicIPs    []string `json:"publicIps,omitempty"`
	ASN          int64    `json:"asn,omitempty"`
}

// Hub is an Azure Virtual WAN hub.
type Hub struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	WAN           string   `json:"wan"`
	Region        string   `json:"region"`
	Prefix        string   `json:"prefix"`
	VNets         int      `json:"vnets"`
	VPNs          int      `json:"vpns"`
	Circuits      int      `json:"circuits"`
	RoutingIntent []string `json:"routingIntent,omitempty"`
	Firewall      string   `json:"firewall,omitempty"`
}

// Site is an on-prem site and where its ranges come from.
type Site struct {
	Name   string   `json:"name"`
	CIDRs  []string `json:"cidrs"`
	Source string   `json:"source"`
	From   string   `json:"from"`
}

// View is the whole Hybrid Connectivity page.
type View struct {
	Resilience []Resilience `json:"resilience"`
	VIFs       []VIF        `json:"vifs"`
	VPNs       []VPN        `json:"vpns"`
	Gateways   []Gateway    `json:"gateways"`
	Hubs       []Hub        `json:"hubs"`
	Sites      []Site       `json:"sites"`
}

// Build calculates the view from an estate.
func Build(e *model.Estate) View {
	v := View{Resilience: []Resilience{}, VIFs: []VIF{}, VPNs: []VPN{}, Gateways: []Gateway{}, Hubs: []Hub{}, Sites: []Site{}}
	names := map[string]string{}
	remember := func(r model.Ref) {
		if r.Name != "" {
			names[strings.ToLower(r.ID)] = r.Name
		}
	}
	for _, x := range e.VPCs {
		remember(x.Ref)
	}
	for _, x := range e.TGWs {
		remember(x.Ref)
	}
	for _, x := range e.VGWs {
		remember(x.Ref)
	}
	for _, x := range e.DXGateways {
		remember(x.Ref)
	}
	for _, x := range e.DXConnections {
		remember(x.Ref)
	}
	for _, x := range e.DXLags {
		remember(x.Ref)
	}
	for _, x := range e.CGWs {
		remember(x.Ref)
	}
	name := func(id string) string {
		if n := names[strings.ToLower(id)]; n != "" {
			return n
		}
		return id
	}

	// Links behind each VIF: a LAG stands for its member connections.
	conns := map[string]model.DXConnection{}
	for _, c := range e.DXConnections {
		conns[strings.ToLower(c.ID)] = c
	}
	lags := map[string]model.DXLag{}
	for _, l := range e.DXLags {
		lags[strings.ToLower(l.ID)] = l
	}
	links := func(id string) []model.DXConnection {
		if l, ok := lags[strings.ToLower(id)]; ok {
			var out []model.DXConnection
			for _, c := range l.ConnectionIDs {
				if x, ok := conns[strings.ToLower(c)]; ok {
					out = append(out, x)
				} else {
					out = append(out, model.DXConnection{Ref: model.Ref{ID: c}, Location: l.Location})
				}
			}
			return out
		}
		if c, ok := conns[strings.ToLower(id)]; ok {
			return []model.DXConnection{c}
		}
		return nil
	}

	// AWS: group VIFs by DX gateway (or VGW for a private VIF straight to one).
	type group struct {
		provider, id string
		links        map[string]model.DXConnection
	}
	groups := map[string]*group{}
	var order []string
	addLinks := func(provider, gw string, ls []model.DXConnection) {
		if gw == "" {
			return
		}
		g := groups[strings.ToLower(gw)]
		if g == nil {
			g = &group{provider: provider, id: gw, links: map[string]model.DXConnection{}}
			groups[strings.ToLower(gw)] = g
			order = append(order, strings.ToLower(gw))
		}
		for _, l := range ls {
			g.links[strings.ToLower(l.ID)] = l
		}
	}
	allowed := map[string][]string{}
	for _, a := range e.DXAssocs {
		if !a.Pending {
			allowed[strings.ToLower(a.DXGatewayID)] = append(allowed[strings.ToLower(a.DXGatewayID)], a.AllowedPrefixes...)
		}
	}
	for _, x := range e.VIFs {
		bgp := bgpState(x.Peers)
		out := VIF{Provider: x.Provider, ID: x.ID, Name: x.Name, Type: x.Type, Link: name(x.ConnectionID), VLAN: x.VLAN, BGP: bgp}
		if x.Provider == model.ProviderAzure {
			for _, g := range x.Gateways {
				addLinks(model.ProviderAzure, g, links(x.ConnectionID))
			}
			if len(x.Gateways) > 0 {
				out.Gateway = name(x.Gateways[0])
			}
			out.Prefixes = x.RouteFilterPrefixes
			out.Note = "BGP state is only served by a POST call, so it is not read"
		} else {
			gw := x.DXGatewayID
			if gw == "" {
				gw = x.VGWID
			}
			addLinks(model.ProviderAWS, gw, links(x.ConnectionID))
			out.Gateway = name(gw)
			out.Prefixes = allowed[strings.ToLower(x.DXGatewayID)]
			if x.Type == "public" {
				out.Prefixes = x.RouteFilterPrefixes
			}
		}
		v.VIFs = append(v.VIFs, out)
	}
	// Azure ExpressRoute gateways with circuits but no peering read still count.
	for _, g := range e.VGWs {
		if g.Kind == model.GatewayExpressRoute {
			for _, c := range g.Circuits {
				addLinks(model.ProviderAzure, g.ID, links(c))
			}
		}
	}
	for _, k := range order {
		g := groups[k]
		v.Resilience = append(v.Resilience, resilience(g.provider, g.id, name(g.id), g.links))
	}

	for _, x := range e.VPNs {
		gw := x.VGWID
		if gw == "" {
			gw = x.TGWID
		}
		if x.Provider == model.ProviderAzure && x.TGWID != "" {
			gw = x.TGWID // a Virtual WAN hub's VPN gateway: name the hub
		}
		routing := "BGP"
		if x.StaticRoutesOnly {
			routing = "static"
		}
		out := VPN{Provider: x.Provider, ID: x.ID, Name: x.Name, Gateway: name(gw), Peer: name(x.CustomerGatewayID), Routing: routing,
			State: x.State, Tunnels: x.Tunnels, Ranges: x.StaticRoutes}
		for _, c := range e.CGWs {
			if strings.EqualFold(c.ID, x.CustomerGatewayID) {
				out.PeerIP = c.IP
			}
		}
		if out.Tunnels == nil {
			out.Tunnels = []model.VPNTunnel{}
		}
		v.VPNs = append(v.VPNs, out)
	}

	for _, g := range e.VGWs {
		kind := g.Kind
		if kind == "" {
			kind = "vpn"
		}
		v.Gateways = append(v.Gateways, Gateway{Provider: g.Provider, ID: g.ID, Name: g.Name, Kind: kind, SKU: g.SKU, In: name(g.VPCID),
			BGP: g.BGP || g.Provider == model.ProviderAWS, ActiveActive: g.ActiveActive, PublicIPs: g.PublicIPs, ASN: g.ASN})
	}

	for _, t := range e.TGWs {
		if t.Kind != model.TGWKindVirtualHub {
			continue
		}
		h := Hub{ID: t.ID, Name: t.Name, WAN: lastSegment(t.WAN), Region: t.Region, Firewall: name(t.Firewall)}
		if len(t.CIDRBlocks) > 0 {
			h.Prefix = t.CIDRBlocks[0]
		}
		for _, a := range e.TGWAttachments {
			if !strings.EqualFold(a.TGWID, t.ID) {
				continue
			}
			switch a.Type {
			case model.AttVPC:
				h.VNets++
			case model.AttVPN:
				h.VPNs++
			case model.AttDXGW:
				h.Circuits++
			}
		}
		for _, ri := range t.RoutingIntent {
			h.RoutingIntent = append(h.RoutingIntent, ri.Traffic+" → "+name(ri.NextHop))
		}
		v.Hubs = append(v.Hubs, h)
	}

	for _, s := range e.OnPrem {
		v.Sites = append(v.Sites, Site{Name: s.Name, CIDRs: s.CIDRs, Source: s.Source, From: sourceLabel(s.Source)})
	}
	return v
}

func resilience(provider, id, name string, links map[string]model.DXConnection) Resilience {
	at := map[string]int{}
	for _, l := range links {
		loc := l.Location
		if loc == "" {
			loc = "unknown location"
		}
		if provider == model.ProviderAzure {
			at[loc] += 2 // a circuit is always a pair of links
		} else {
			at[loc]++
		}
	}
	r := Resilience{Provider: provider, Gateway: id, Name: name}
	min := 0
	for loc, n := range at {
		r.Locations = append(r.Locations, Location{Name: loc, Links: n})
		r.Links += n
		if min == 0 || n < min {
			min = n
		}
	}
	sort.Slice(r.Locations, func(i, j int) bool { return r.Locations[i].Name < r.Locations[j].Name })
	switch {
	case len(at) >= 2 && min >= 2:
		r.Tier = TierMaximum
	case len(at) >= 2:
		r.Tier = TierHigh
		var one []string
		for _, l := range r.Locations {
			if l.Links < 2 {
				one = append(one, l.Name)
			}
		}
		r.Next = fmt.Sprintf("add a second link at %s", strings.Join(one, " and "))
	case r.Links >= 2:
		r.Tier = TierSingle
		r.Next = "add links at a second location"
	default:
		r.Tier = TierNone
		r.Next = "add a second link, then a second location"
	}
	if provider == model.ProviderAzure {
		switch r.Tier {
		case TierSingle:
			r.Next = "add a second circuit at another peering location"
		case TierHigh:
			r.Next = ""
		}
		if r.Tier == TierHigh {
			r.Tier = TierMaximum // each circuit is already a pair of links
		}
	} else {
		r.Target = map[string]string{TierMaximum: "99.99%", TierHigh: "99.9%", TierSingle: "95%", TierNone: "95%"}[r.Tier]
	}
	return r
}

func bgpState(peers []model.BGPPeer) string {
	if len(peers) == 0 {
		return "unknown"
	}
	up, unknown := 0, 0
	for _, p := range peers {
		switch strings.ToLower(p.BGPStatus) {
		case "up":
			up++
		case "down":
		default:
			unknown++
		}
	}
	switch {
	case up == len(peers):
		return "up"
	case unknown == len(peers):
		return "unknown"
	case up > 0:
		return "partly down"
	}
	return "down"
}

func sourceLabel(s string) string {
	switch s {
	case "client-file":
		return "client file"
	case "bgp":
		return "BGP and static routes on the transit gateway"
	case "azure-vpn":
		return "ranges on the Azure local network gateway or VPN site"
	}
	return s
}

func lastSegment(id string) string {
	if i := strings.LastIndex(id, "/"); i >= 0 {
		return id[i+1:]
	}
	return id
}
