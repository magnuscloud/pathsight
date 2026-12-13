package redact

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/magnuscloud/pathsight/internal/demo"
)

func TestRedactRemovesEverythingIdentifying(t *testing.T) {
	e := demo.Estate()
	// Add the kinds of text that carry identifiers in real scans.
	e.Skipped = append(e.Skipped, demo.Estate().Skipped[0])
	e.Skipped[len(e.Skipped)-1].Error = "AccessDeniedException: User arn:aws:sts::111111111111:assumed-role/ReadOnly/jo is not authorized, source 203.0.113.10 in o-demo123456"
	r := Estate(e)
	b, _ := json.Marshal(r)
	out := string(b)

	for _, leak := range []string{"111111111111", "222222222222", "10.20.0.0", "10.100.1.0", "203.0.113.10", "Contoso", "net-hub", "prod-app", "corp.example.com", "example.com", "arn:aws:sts", "o-demo123456", "192.168.50.10"} {
		if strings.Contains(out, leak) {
			t.Errorf("redacted estate still contains %q", leak)
		}
	}
	// Redaction must not corrupt the data it keeps (timestamps look like IPv6 to a naive regexp).
	if len(r.VPCs) != len(e.VPCs) || r.ScannedAt != e.ScannedAt || len(r.TGWRouteTables) != len(e.TGWRouteTables) || len(r.Skipped) != len(e.Skipped) {
		t.Errorf("redaction changed the shape of the estate: %d VPCs, scannedAt %v", len(r.VPCs), r.ScannedAt)
	}
	if !r.Redacted {
		t.Error("Redacted flag not set")
	}
	// Resource IDs and prefix lengths stay, so a problem can still be discussed.
	for _, keep := range []string{"vpc-prod01", "tgw-0hub000000000001", "/16"} {
		if !strings.Contains(out, keep) {
			t.Errorf("redacted estate lost %q", keep)
		}
	}
	if !regexp.MustCompile(`ACCT-\d\d`).MatchString(out) || !regexp.MustCompile(`NET-\d\d/16`).MatchString(out) {
		t.Error("expected stable ACCT-nn and NET-nn/len placeholders")
	}
}

func TestRedactIsStableAndDoesNotChangeInput(t *testing.T) {
	e := demo.Estate()
	a, _ := json.Marshal(Estate(e))
	b, _ := json.Marshal(Estate(e))
	if string(a) != string(b) {
		t.Error("the same estate must redact the same way every time")
	}
	if e.Redacted || e.Accounts[0].Name == "" || strings.Contains(e.Name, "NAME-") {
		t.Error("the input estate must not be modified")
	}
	// Same account everywhere gets the same placeholder.
	r := Estate(e)
	ids := map[string]bool{}
	for _, acc := range r.Accounts {
		if ids[acc.ID] {
			t.Errorf("two accounts share placeholder %s", acc.ID)
		}
		ids[acc.ID] = true
	}
	for _, v := range r.VPCs {
		if !ids[v.Account] {
			t.Errorf("VPC account %s does not match any redacted account", v.Account)
		}
	}
}

// Azure: subscription GUIDs, resource groups, resource names and the user in
// error messages are replaced; resource types and Azure's own subnet names
// stay; the same resource gets the same placeholder whatever its case.
func TestRedactAzure(t *testing.T) {
	e := demo.AzureEstate()
	e.Skipped = append(e.Skipped, demo.AzureEstate().Skipped[0])
	e.Skipped[len(e.Skipped)-1].Error = "Azure 403 AuthorizationFailed: The client 'jo.bloggs@fabrikam.com' with object id 'f00dfeed-1111-4222-8333-444455556666' does not have authorization to perform action 'Microsoft.Network/virtualNetworks/read' over scope '/subscriptions/" + demo.AzLocked + "/resourceGroups/RG-Finance-Net'"
	e.Subnets = append(e.Subnets, e.Subnets[0])
	e.Subnets[len(e.Subnets)-1].ID = strings.ToUpper(e.VPCs[0].ID) + "/subnets/AzureFirewallSubnet"
	r := Estate(e)
	b, _ := json.Marshal(r)
	out := string(b)
	for _, leak := range []string{demo.AzHub, demo.AzLocked, "a1b2c3d4", "f00dfeed", "rg-net", "RG-Finance-Net", "rg-finance-net", "vnet-hub", "VNET-HUB", "vnet-prod", "azfw-hub", "fwpolicy-hub", "jo.bloggs", "fabrikam", "Fabrikam", "net-hub-sub", "10.200.0.0", "lng-hq", "lng-dublin", "er-fabrikam-ams", "vhub-neu", "vwan-fabrikam", "site-paris", "vpngw-hub", "ergw-hub", "203.0.113.10", "20.50.10.1", "192.168.60.0"} {
		if strings.Contains(out, leak) {
			t.Errorf("redacted Azure estate still contains %q", leak)
		}
	}
	for _, keep := range []string{"Microsoft.Network/virtualNetworks", "AzureFirewallSubnet", "virtualNetworkPeerings", "/16"} {
		if !strings.Contains(out, keep) {
			t.Errorf("redacted Azure estate lost %q", keep)
		}
	}
	if !regexp.MustCompile(`/subscriptions/SUB-\d\d/resourceGroups/RG-\d\d/providers/Microsoft.Network/virtualNetworks/NAME-\d\d`).MatchString(out) {
		t.Error("expected SUB-nn, RG-nn and NAME-nn inside resource IDs")
	}
	// links still line up: each peering's hub side is a redacted VNet ID, whatever its case
	vnets := map[string]bool{}
	for _, v := range r.VPCs {
		vnets[v.ID] = true
	}
	unread := map[string]bool{}
	for _, a := range r.Accounts {
		unread[a.ID] = !a.Scanned
	}
	for _, p := range r.Peerings {
		// a VNet in a subscription that could not be read is only known by its ID
		if !vnets[p.RequesterVPC] || (!vnets[p.AccepterVPC] && !unread[p.AccepterAccount]) {
			t.Errorf("peering does not point at a redacted VNet: %s -> %s", p.RequesterVPC, p.AccepterVPC)
		}
	}
	if last := r.Subnets[len(r.Subnets)-1]; !strings.HasPrefix(strings.ToLower(last.ID), strings.ToLower(r.VPCs[0].ID)+"/") {
		t.Errorf("mixed-case ID got another placeholder: %s vs %s", last.ID, r.VPCs[0].ID)
	}
	for _, a := range r.Accounts {
		if !strings.HasPrefix(a.ID, "SUB-") {
			t.Errorf("subscription ID not redacted: %s", a.ID)
		}
	}
}
