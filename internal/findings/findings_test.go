package findings

import (
	"strings"
	"testing"

	"github.com/magnuscloud/pathsight/internal/demo"
	"github.com/magnuscloud/pathsight/internal/model"
)

// find returns the first finding whose title starts with title and whose
// summary contains about.
func find(r Report, title, about string) *Finding {
	for i, f := range r.Findings {
		if strings.HasPrefix(f.Title, title) && strings.Contains(f.Summary+" "+strings.Join(f.Evidence, " "), about) {
			return &r.Findings[i]
		}
	}
	return nil
}

func expect(t *testing.T, r Report, severity, title, about string) {
	t.Helper()
	f := find(r, title, about)
	if f == nil {
		for _, x := range r.Findings {
			t.Logf("%s %s %s — %s", x.ID, x.Severity, x.Title, x.Summary)
		}
		t.Fatalf("no finding %q about %q", title, about)
	}
	if f.Severity != severity {
		t.Errorf("%s: severity %s, want %s", f.Title, f.Severity, severity)
	}
	if f.Impact == "" || f.Fix == "" || f.ID == "" || f.Rule == "" {
		t.Errorf("%s: incomplete %+v", f.Title, f)
	}
}

func TestAWSDemoFindings(t *testing.T) {
	r := Build(demo.Estate())
	if r.Ruleset != Ruleset {
		t.Errorf("ruleset %q", r.Ruleset)
	}
	expect(t, r, High, "Overlapping address ranges", "on-prem HQ")
	expect(t, r, Medium, "Asymmetric path", "hq-vpn-backup")
	expect(t, r, Medium, "VPN tunnel down", "hq-vpn-backup")
	expect(t, r, Medium, "Appliance mode off", "inspection")
	expect(t, r, Medium, "On-prem names do not resolve from nonprod-app", "corp.example.com")
	expect(t, r, Unknown, "audit account not scanned", "audit")
	if f := find(r, "On-prem names do not resolve from prod-app", ""); f != nil {
		t.Errorf("prod-app has the forward rules: %s", f.Summary)
	}
}

func TestAzureDemoFindings(t *testing.T) {
	r := Build(demo.AzureEstate())
	expect(t, r, High, "Asymmetric path with firewall bypass", "azfw-hub")
	expect(t, r, High, "ExpressRoute at a single location", "Amsterdam")
	expect(t, r, High, "VPN connection down", "cn-dublin")
	expect(t, r, Medium, "Internet traffic skips the firewall", "vnet-dev")
	expect(t, r, Medium, "On-prem names do not resolve from vnet-dev", "not associated with vnet-dev")
	expect(t, r, Medium, "On-prem names do not resolve from vnet-apps-neu", "no route")
	expect(t, r, Unknown, "finance-sub subscription not scanned", "finance-sub")
	f := find(r, "Asymmetric path with firewall bypass", "")
	if f.Trace == nil || f.Trace.FromVPC == "" || f.Trace.ToSite == "" {
		t.Errorf("bypass finding should open the path: %+v", f.Trace)
	}
}

func TestOrderCountsAndChecks(t *testing.T) {
	r := Build(demo.Combined())
	total := 0
	for _, n := range r.Counts {
		total += n
	}
	if total != len(r.Findings) || r.Counts[High] == 0 || r.Counts[Unknown] < 2 {
		t.Errorf("counts %v for %d findings", r.Counts, len(r.Findings))
	}
	for i := 1; i < len(r.Findings); i++ {
		if rank[r.Findings[i-1].Severity] > rank[r.Findings[i].Severity] {
			t.Errorf("%s before %s", r.Findings[i-1].Severity, r.Findings[i].Severity)
		}
		if r.Findings[i].ID == r.Findings[i-1].ID {
			t.Errorf("duplicate id %s", r.Findings[i].ID)
		}
	}
	// An estate with nothing hybrid skips those checks instead of passing them.
	e := &model.Estate{Provider: model.ProviderAWS}
	r = Build(e)
	if len(r.Findings) != 0 {
		t.Errorf("empty estate: %v", r.Findings)
	}
	skipped := 0
	for _, c := range r.Checks {
		if !c.Ran {
			skipped++
			if c.Reason == "" {
				t.Errorf("%s skipped without a reason", c.Rule)
			}
		}
	}
	if skipped < 4 {
		t.Errorf("only %d checks skipped on an empty estate", skipped)
	}
}
