package model

import "sort"

// Summary is the at-a-glance view of an estate.
type Summary struct {
	Name      string         `json:"name"`
	Demo      bool           `json:"demo"`
	ScannedAt string         `json:"scannedAt"`
	Regions   []string       `json:"regions"`
	Counts    map[string]int `json:"counts"`
	Hubs      []string       `json:"hubs"`
	Accounts  []Account      `json:"accounts"`
	Skipped   int            `json:"skipped"`
	Unscanned int            `json:"unscannedAccounts"`
	OnPrem    []OnPremSite   `json:"onPrem"`
}

// Summarize counts what a scan found.
func Summarize(e *Estate) Summary {
	c := map[string]int{
		"accounts": len(e.Accounts), "vpcs": len(e.VPCs), "subnets": len(e.Subnets), "routeTables": len(e.RouteTables), "peerings": len(e.Peerings),
		"transitGateways": len(e.TGWs), "tgwAttachments": len(e.TGWAttachments), "tgwRouteTables": len(e.TGWRouteTables),
		"dxConnections": len(e.DXConnections), "vifs": len(e.VIFs), "dxGateways": len(e.DXGateways), "vpns": len(e.VPNs),
		"firewalls": len(e.Firewalls), "natGateways": len(e.NATs), "loadBalancers": len(e.LoadBalancers),
		"resolverEndpoints": len(e.ResolverEndpoints), "resolverRules": len(e.ResolverRules), "hostedZones": len(e.HostedZones),
		"instances": len(e.Instances),
	}
	s := Summary{Name: e.Name, Demo: e.Demo, ScannedAt: e.ScannedAt.UTC().Format("2006-01-02T15:04:05Z"), Regions: e.Regions,
		Counts: c, Accounts: e.Accounts, Skipped: len(e.Skipped), OnPrem: e.OnPrem}
	// Lists are never null in JSON, so the UI can always call .length on them.
	s.Hubs = []string{}
	if s.OnPrem == nil {
		s.OnPrem = []OnPremSite{}
	}
	if s.Regions == nil {
		s.Regions = []string{}
	}
	if s.Accounts == nil {
		s.Accounts = []Account{}
	}
	for _, a := range e.Accounts {
		if a.Role == RoleHub {
			s.Hubs = append(s.Hubs, a.ID)
		}
		if !a.Scanned {
			s.Unscanned++
		}
	}
	sort.Strings(s.Hubs)
	return s
}
