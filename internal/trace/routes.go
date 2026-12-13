// Package trace calculates the path traffic takes through the scanned estate,
// AWS and Azure alike, from route tables and effective routes. Every result is
// calculated from configuration, never measured.
package trace

import (
	"net/netip"
	"sort"
	"strings"

	"github.com/magnuscloud/pathsight/internal/azure"
	"github.com/magnuscloud/pathsight/internal/model"
)

// SubnetRoutes returns the routes a subnet uses: an Azure subnet's calculated
// effective routes, or an AWS subnet's route table (explicit, else the VPC's
// main table).
func SubnetRoutes(e *model.Estate, subnetID string) ([]model.Route, string) {
	var sn *model.Subnet
	for i := range e.Subnets {
		if strings.EqualFold(e.Subnets[i].ID, subnetID) {
			sn = &e.Subnets[i]
		}
	}
	if sn == nil {
		return nil, ""
	}
	if sn.Provider == model.ProviderAzure {
		if len(sn.EffectiveRoutes) > 0 {
			return sn.EffectiveRoutes, "effective routes (calculated)"
		}
		return azure.EffectiveRoutes(e, sn.ID), "effective routes (calculated)"
	}
	var main *model.RouteTable
	for i := range e.RouteTables {
		rt := &e.RouteTables[i]
		for _, s := range rt.Subnets {
			if s == sn.ID {
				return rt.Routes, label(rt.Ref)
			}
		}
		if rt.Main && rt.VPCID == sn.VPCID && rt.Account == sn.Account {
			main = rt
		}
	}
	if main != nil {
		return main.Routes, label(main.Ref) + " (main)"
	}
	return nil, ""
}

// Match returns the active route with the longest prefix containing ip,
// including routes whose destination is an expanded prefix list.
func Match(routes []model.Route, ip string) (model.Route, bool) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return model.Route{}, false
	}
	best, bestBits, found := model.Route{}, -1, false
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
			if err != nil || !p.Contains(a) {
				continue
			}
			if p.Bits() > bestBits {
				best, bestBits, found = r, p.Bits(), true
			}
		}
	}
	return best, found
}

// FirstSubnet returns a VPC's first subnet (by ID), to stand for the VPC when
// no subnet was chosen.
func FirstSubnet(e *model.Estate, vpcID string) string {
	var ids []string
	for _, s := range e.Subnets {
		if strings.EqualFold(s.VPCID, vpcID) && !gatewaySubnet(s.Name) {
			ids = append(ids, s.ID)
		}
	}
	sort.Strings(ids)
	if len(ids) == 0 {
		return ""
	}
	return ids[0]
}

func gatewaySubnet(name string) bool {
	switch name {
	case "GatewaySubnet", "AzureFirewallSubnet", "AzureFirewallManagementSubnet", "AzureBastionSubnet", "RouteServerSubnet":
		return true
	}
	return false
}

// Contains reports whether ip lies in cidr.
func Contains(cidr, ip string) bool {
	p, err1 := netip.ParsePrefix(cidr)
	a, err2 := netip.ParseAddr(ip)
	return err1 == nil && err2 == nil && p.Contains(a)
}

func label(r model.Ref) string {
	if r.Name != "" {
		return r.Name
	}
	return r.ID
}
