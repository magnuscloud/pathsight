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
