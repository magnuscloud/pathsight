package azure_test

import (
	"strings"
	"testing"

	"github.com/magnuscloud/pathsight/internal/azure"
	"github.com/magnuscloud/pathsight/internal/demo"
)

// In the Azure demo the prod spoke sends the internet to the hub firewall's IP,
// and the dev spoke (the deliberate flaw) goes straight out.
func TestDemoEffectiveRoutes(t *testing.T) {
	e := demo.AzureEstate()
	fwIP := e.Firewalls[0].Endpoints[0].IP
	for _, sn := range e.Subnets {
		if !strings.HasSuffix(sn.ID, "/snet-a") {
			continue
		}
		r, ok := azure.Lookup(azure.EffectiveRoutes(e, sn.ID), "8.8.8.8")
		switch {
		case strings.Contains(sn.VPCID, "vnet-prod"):
			if !ok || r.TargetKind != "appliance" || r.TargetID != fwIP {
				t.Errorf("prod internet route: %+v (firewall %s)", r, fwIP)
			}
		case strings.Contains(sn.VPCID, "vnet-dev"):
			if !ok || r.TargetKind != "igw" {
				t.Errorf("dev internet route: %+v", r)
			}
		}
		if r, ok := azure.Lookup(azure.EffectiveRoutes(e, sn.ID), fwIP); !strings.Contains(sn.VPCID, "vnet-hub") && (!ok || r.TargetKind != "peering") {
			t.Errorf("hub from spoke: %+v", r)
		}
	}
}

// Finalize stores the calculated effective routes on each Azure subnet, so the
// saved scan and the API carry them, and the hub's reason names Azure Firewall.
func TestDemoStoresEffectiveRoutes(t *testing.T) {
	e := demo.AzureEstate()
	fwIP := e.Firewalls[0].Endpoints[0].IP
	checked := 0
	for _, sn := range e.Subnets {
		if len(sn.EffectiveRoutes) == 0 {
			t.Fatalf("subnet %s has no effective routes", sn.Name)
		}
		if !strings.HasSuffix(sn.ID, "/snet-a") {
			continue
		}
		r, ok := azure.Lookup(sn.EffectiveRoutes, "8.8.8.8")
		if !ok {
			t.Fatalf("%s: no internet route", sn.ID)
		}
		switch {
		case strings.Contains(sn.VPCID, "vnet-prod"):
			if r.TargetID != fwIP || r.Origin != azure.OriginUser {
				t.Errorf("prod: got %+v, want firewall %s from a route table", r, fwIP)
			}
		case strings.Contains(sn.VPCID, "vnet-dev"):
			if r.TargetKind != "igw" || r.Origin != azure.OriginSystem {
				t.Errorf("dev: got %+v, want the internet system route", r)
			}
		}
		checked++
	}
	if checked != 3 {
		t.Fatalf("checked %d snet-a subnets, want 3", checked)
	}
	found := false
	for _, a := range e.Accounts {
		for _, why := range a.Reasons {
			if strings.Contains(why, "Network Firewall") {
				t.Errorf("Azure reason uses the AWS name: %q", why)
			}
			if strings.Contains(why, "owns Azure Firewall") {
				found = true
			}
		}
	}
	if !found {
		t.Error("no account reason names the Azure Firewall")
	}
}
