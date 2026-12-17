// Package demo builds a believable hub-and-spoke estate without calling AWS,
// so the app can be tried (pathsight demo) and every analyzer tested against
// it. The estate has real-looking flaws on purpose: a single-location Direct
// Connect LAG, a BGP session that is down, a firewall endpoint missing in one
// AZ, appliance mode off, a spoke that forwards no on-prem DNS, overlapping
// CIDRs and a leaky TGW propagation. It goes through the same Finalize code
// as a live scan.
package demo

import (
	"time"

	"github.com/magnuscloud/pathsight/internal/collect"
	"github.com/magnuscloud/pathsight/internal/model"
)

const (
	Region   = "eu-west-1"
	DRRegion = "eu-central-1"

	Hub     = "111111111111"
	Prod    = "222222222222"
	Data    = "333333333333"
	NonProd = "444444444444"
	Shared  = "555555555555"
	Sandbox = "666666666666"
	Audit   = "777777777777"
)

func ref(acct, region, id, name string) model.Ref {
	return model.Ref{Provider: model.ProviderAWS, Account: acct, Region: region, ID: id, Name: name}
}

type builder struct{ e *model.Estate }

var azs = []string{"eu-west-1a", "eu-west-1b", "eu-west-1c"}

// vpc adds a VPC with one private subnet per AZ (and a public one when public
// is set) and a route table for each subnet tier. defaultTo is the target of
// the private default route: a TGW ID, or "nat:<id>" per AZ handled by caller.
func (b *builder) vpc(acct, id, name, cidr string, nAZ int, tgw string) {
	e := b.e
	e.VPCs = append(e.VPCs, model.VPC{Ref: ref(acct, Region, id, name), CIDRs: []string{cidr}, DNSSupport: true, DNSHostnames: true, DHCPOptionsID: "dopt-default"})
	rt := model.RouteTable{Ref: ref(acct, Region, "rtb-"+id+"-priv", name+"-private"), VPCID: id, Main: true,
		Routes: []model.Route{
			{Destination: cidr, TargetKind: "local", TargetID: "local", State: "active", Origin: "create-route-table"},
		}}
	if tgw != "" {
		rt.Routes = append(rt.Routes, model.Route{Destination: "0.0.0.0/0", TargetKind: "tgw", TargetID: tgw, State: "active", Origin: "static"})
	}
	for i := 0; i < nAZ; i++ {
		sid := "subnet-" + id + "-" + string(rune('a'+i))
		e.Subnets = append(e.Subnets, model.Subnet{Ref: ref(acct, Region, sid, name+"-private-"+azs[i][len(azs[i])-1:]), VPCID: id, AZ: azs[i], CIDR: subnetCIDR(cidr, i)})
		rt.Subnets = append(rt.Subnets, sid)
	}
	e.RouteTables = append(e.RouteTables, rt)
}

// subnetCIDR gives the i-th /24 of a /16 (or the VPC itself for smaller VPCs).
func subnetCIDR(vpc string, i int) string {
	var a, b int
	var mask int
	if n, _ := sscan(vpc, &a, &b, &mask); n < 3 {
		return vpc
	}
	if mask >= 24 {
		return vpc
	}
	return itoa(a) + "." + itoa(b) + "." + itoa(i) + ".0/24"
}

// Estate returns the demo estate.
func Estate() *model.Estate { return estate(nil) }

// estate builds the demo estate; extra, when set, changes it before Finalize.
func estate(extra func(*model.Estate)) *model.Estate {
	e := model.NewEstate("Contoso (demo)")
	e.Demo, e.Client = true, "contoso-demo"
	e.ScannedAt = time.Now().UTC()
	e.Regions = []string{DRRegion, Region}
	b := &builder{e: e}

	for _, a := range []struct{ id, name string }{{Hub, "net-hub"}, {Prod, "prod-app"}, {Data, "prod-data"}, {NonProd, "nonprod-app"},
		{Shared, "shared-services"}, {Sandbox, "sandbox"}} {
		e.Accounts = append(e.Accounts, model.Account{ID: a.id, Name: a.name, Scanned: true})
	}
	// The audit account has no read-only role: it shows as skipped, never as passed.
	e.Accounts = append(e.Accounts, model.Account{ID: Audit, Name: "audit", Scanned: false})
	e.Skipped = append(e.Skipped, model.Skip{Account: Audit, Service: "credentials", Call: "sign-in",
		Error: "AccessDeniedException: no read-only permission set assigned in this account", Denied: true})
	e.Skipped = append(e.Skipped, model.Skip{Account: NonProd, Region: Region, Service: "route53resolver", Call: "ListFirewallRuleGroupAssociations",
		Error: "AccessDeniedException: not authorized to perform route53resolver:ListFirewallRuleGroupAssociations", Denied: true})

	// Per-account scan results: most were read completely (two of them days ago
	// and reused from the cache), one is partial and one could not be read.
	now := e.ScannedAt
	for i := range e.Accounts {
		a := &e.Accounts[i]
		a.Status, a.Source, a.ScannedAt = model.StatusOK, model.SourceLive, now
		switch a.ID {
		case Data, Shared:
			a.Source, a.ScannedAt = model.SourceCache, now.Add(-3*24*time.Hour)
		case NonProd:
			a.Status, a.Skips = model.StatusPartial, 1
			a.LastError = "route53resolver:ListFirewallRuleGroupAssociations AccessDeniedException: not authorized to perform route53resolver:ListFirewallRuleGroupAssociations"
		case Audit:
			a.Status, a.Skips = model.StatusFailed, 1
			a.LastError = "credentials:sign-in AccessDeniedException: no read-only permission set assigned in this account"
		}
	}

	b.network()
	b.transit()
	b.hybrid()
	b.edge()
	b.firewallRules()
	b.dns()
	b.workloads()
	if extra != nil {
		extra(e)
	}

	collect.Finalize(e, nil)
	return e
}
