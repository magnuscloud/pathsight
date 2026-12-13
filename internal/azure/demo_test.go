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
