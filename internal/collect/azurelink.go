package collect

import (
	"fmt"
	"sort"
	"strings"

	"github.com/magnuscloud/pathsight/internal/model"
)

// Route origins that Finalize adds to Virtual WAN hub route tables.
const (
	originPropagated = "propagated"
	originAssumed    = "assumed"
)

// linkAzureGateways joins what the Azure gateway collectors read separately:
// VPN connections get the ranges of their local network gateway or VPN site,
// circuit peerings get the gateways connected to them, and Virtual WAN hub
// route tables get the routes their connections propagate. Azure serves the
// routes a hub or gateway really learnt only through POST actions, so these
// are calculated from configuration, and ExpressRoute ranges come from the
// client file's on-prem sites (marked assumed).
func linkAzureGateways(e *model.Estate) {
	cgw := map[string]model.CustomerGateway{}
	for _, c := range e.CGWs {
		cgw[strings.ToLower(c.ID)] = c
	}
	for i := range e.VPNs {
		v := &e.VPNs[i]
		if v.Provider != model.ProviderAzure || len(v.StaticRoutes) > 0 {
			continue
		}
		if c, ok := cgw[strings.ToLower(v.CustomerGatewayID)]; ok {
			v.StaticRoutes = append([]string(nil), c.CIDRs...)
		}
	}

	byCircuit := map[string][]string{}
	for _, g := range e.VGWs {
		for _, c := range g.Circuits {
			byCircuit[strings.ToLower(c)] = appendUniq(byCircuit[strings.ToLower(c)], g.ID)
		}
	}
	for _, a := range e.TGWAttachments {
		if a.Provider == model.ProviderAzure && a.Type == model.AttDXGW {
			for _, g := range e.VGWs {
				if g.Kind == model.GatewayExpressRoute && strings.EqualFold(g.VPCID, a.TGWID) {
					byCircuit[strings.ToLower(a.ResourceID)] = appendUniq(byCircuit[strings.ToLower(a.ResourceID)], g.ID)
				}
			}
		}
	}
	for i := range e.VIFs {
		v := &e.VIFs[i]
		if v.Provider == model.ProviderAzure && v.Type == "private" {
			v.Gateways = byCircuit[strings.ToLower(v.ConnectionID)]
		}
	}

	propagateHubRoutes(e)
}

// propagateHubRoutes adds to each Virtual WAN hub route table the ranges of
// the connections that propagate into it: a VNet's address space, a VPN
// site's ranges, and for ExpressRoute the client file's on-prem ranges.
func propagateHubRoutes(e *model.Estate) {
	vnet := map[string][]string{}
	for _, v := range e.VPCs {
		vnet[strings.ToLower(v.ID)] = v.CIDRs
	}
	vpn := map[string][]string{}
	for _, v := range e.VPNs {
		vpn[strings.ToLower(v.ID)] = v.StaticRoutes
	}
	var onPrem []string
	for _, s := range e.OnPrem {
		if s.Source == "client-file" {
			onPrem = append(onPrem, s.CIDRs...)
		}
	}
	table := map[string]*model.TGWRouteTable{}
	for i := range e.TGWRouteTables {
		if e.TGWRouteTables[i].Provider == model.ProviderAzure {
			table[strings.ToLower(e.TGWRouteTables[i].ID)] = &e.TGWRouteTables[i]
		}
	}
	for _, a := range e.TGWAttachments {
		if a.Provider != model.ProviderAzure {
			continue
		}
		var cidrs []string
		origin := originPropagated
		switch a.Type {
		case model.AttVPC:
			cidrs = vnet[strings.ToLower(a.ResourceID)]
		case model.AttVPN:
			cidrs = vpn[strings.ToLower(a.ResourceID)]
		case model.AttDXGW:
			cidrs, origin = onPrem, originAssumed
		}
		for _, t := range a.Propagations {
			rt := table[strings.ToLower(t)]
			if rt == nil {
				continue
			}
			have := map[string]bool{}
			for _, r := range rt.Routes {
				have[r.Destination+"|"+strings.ToLower(r.TargetID)] = true
			}
			for _, c := range cidrs {
				if have[c+"|"+strings.ToLower(a.ID)] {
					continue
				}
				rt.Routes = append(rt.Routes, model.Route{Destination: c, TargetKind: "attachment", TargetID: a.ID, State: "active", Origin: origin})
			}
		}
	}
}

// azureOnPrem lists the on-prem sites that Azure VPN connections reach, from
// the ranges configured on the local network gateway or VPN site.
func azureOnPrem(e *model.Estate) []model.OnPremSite {
	cgw := map[string]model.CustomerGateway{}
	for _, c := range e.CGWs {
		cgw[strings.ToLower(c.ID)] = c
	}
	have := map[string]bool{}
	for _, s := range e.OnPrem {
		have[s.Name] = true
	}
	var out []model.OnPremSite
	for _, v := range e.VPNs {
		if v.Provider != model.ProviderAzure || len(v.StaticRoutes) == 0 {
			continue
		}
		name := v.CustomerGatewayID
		if c, ok := cgw[strings.ToLower(v.CustomerGatewayID)]; ok && c.Name != "" {
			name = c.Name
		}
		n := fmt.Sprintf("On-prem via Azure VPN (%s)", name)
		if have[n] {
			continue
		}
		have[n] = true
		cidrs := append([]string(nil), v.StaticRoutes...)
		sort.Strings(cidrs)
		out = append(out, model.OnPremSite{Name: n, CIDRs: cidrs, Source: "azure-vpn"})
	}
	return out
}

func appendUniq(in []string, v string) []string {
	for _, x := range in {
		if strings.EqualFold(x, v) {
			return in
		}
	}
	return append(in, v)
}
