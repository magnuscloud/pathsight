package resolve

import (
	"strings"
	"testing"

	"github.com/magnuscloud/pathsight/internal/demo"
	"github.com/magnuscloud/pathsight/internal/model"
)

func vnet(e *model.Estate, name string) string {
	for _, v := range e.VPCs {
		if v.Name == name {
			return v.ID
		}
	}
	return ""
}

func steps(a Answer) string {
	var s []string
	for _, x := range a.Steps {
		s = append(s, x.Step+": "+x.Result)
	}
	return strings.Join(s, " | ")
}

func TestAWSForwardRuleAndGap(t *testing.T) {
	e := demo.Estate()
	a, err := Resolve(e, "vpc-prod01", "db01.corp.example.com.", "A")
	if err != nil {
		t.Fatal(err)
	}
	if a.Verdict != Forwarded || a.DecidedBy != "corp.example.com" || len(a.Targets) != 2 {
		t.Fatalf("%+v", a)
	}
	if !strings.Contains(steps(a), "Outbound endpoint: one AZ only") || !strings.Contains(steps(a), "Target DNS server: not checked") {
		t.Errorf("steps: %s", steps(a))
	}
	if !strings.Contains(strings.Join(a.Gaps, " "), "nonprod-app has no rule for corp.example.com") {
		t.Errorf("gaps: %v", a.Gaps)
	}
	// The shared-services VPC has a private zone for the same domain: the rule wins.
	a, _ = Resolve(e, "vpc-shared01", "tools.corp.example.com", "A")
	if a.Verdict != Forwarded || !strings.Contains(steps(a), "overridden by the rule") {
		t.Errorf("rule should beat the zone: %s", steps(a))
	}
	// A private zone answers, and a missing record is NXDOMAIN.
	a, _ = Resolve(e, "vpc-prod01", "db.prod.internal.example.com", "A")
	if a.Verdict != Answered || a.Values[0] != "prod-db.cluster.eu-west-1.rds.amazonaws.com" {
		t.Errorf("zone answer: %+v", a)
	}
	a, _ = Resolve(e, "vpc-prod01", "nope.prod.internal.example.com", "A")
	if a.Verdict != NoRecord {
		t.Errorf("want NXDOMAIN: %+v", a)
	}
	if _, err := Resolve(e, "vpc-missing", "x.example.com", "A"); err == nil {
		t.Error("unknown VPC should fail")
	}
}

func TestAzure(t *testing.T) {
	e := demo.AzureEstate()
	a, _ := Resolve(e, vnet(e, "vnet-prod"), "db01.corp.example.com", "A")
	if a.Verdict != Forwarded || !strings.Contains(steps(a), "Network path to target: route found") {
		t.Fatalf("prod: %s / %+v", steps(a), a)
	}
	if !strings.Contains(a.Steps[len(a.Steps)-2].Detail, "vpngw-hub") || !strings.Contains(a.Steps[len(a.Steps)-2].Detail, "on-prem HQ") {
		t.Errorf("path detail: %+v", a.Steps[len(a.Steps)-2])
	}
	if !strings.Contains(strings.Join(a.Gaps, " "), "vnet-dev has no rule") {
		t.Errorf("gaps: %v", a.Gaps)
	}
	a, _ = Resolve(e, vnet(e, "vnet-dev"), "www.fabrikam.internal", "A")
	if a.Verdict != Answered || a.Values[0] != "app.fabrikam.internal" {
		t.Errorf("dev zone: %+v", a)
	}
	a, _ = Resolve(e, vnet(e, "vnet-dev"), "db01.corp.example.com", "A")
	if a.Verdict != Public || !strings.Contains(strings.Join(a.Gaps, " "), "rule for corp.example.com (to on-prem DNS at HQ) exists but is not associated with vnet-dev") {
		t.Errorf("dev corp should go to public DNS, with a gap: %+v", a)
	}
	// The Virtual WAN VNet uses the hub's inbound endpoint, but has no route to it.
	a, _ = Resolve(e, vnet(e, "vnet-apps-neu"), "app.fabrikam.internal", "A")
	if a.Verdict != CustomDNS || !strings.Contains(steps(a), "Network path to DNS server: no route") || len(a.Gaps) != 1 {
		t.Errorf("apps-neu: %s / %+v", steps(a), a)
	}
}

// Through an inbound endpoint the name resolves as from the resolver's VNet.
func TestInboundEndpointHandOff(t *testing.T) {
	e := demo.AzureEstate()
	prod := vnet(e, "vnet-prod")
	for i := range e.VPCs {
		if e.VPCs[i].ID == prod {
			e.VPCs[i].DHCPOptionsID = prod + "/dhcpOptions"
		}
	}
	e.DHCP = append(e.DHCP, model.DHCPOptions{Ref: model.Ref{Provider: model.ProviderAzure, ID: prod + "/dhcpOptions"}, DNSServers: []string{"10.200.3.4"}})
	a, _ := Resolve(e, prod, "app.fabrikam.internal", "A")
	if a.Verdict != Answered || !strings.Contains(steps(a), "Inbound endpoint: resolves as from vnet-hub") {
		t.Errorf("%s / %+v", steps(a), a)
	}
}
