package insights

import (
	"strings"
	"testing"

	"github.com/magnuscloud/pathsight/internal/demo"
	"github.com/magnuscloud/pathsight/internal/model"
)

func TestFirewallInsightsDemo(t *testing.T) {
	v := FirewallInsights(demo.Combined())
	if v.Counts.Firewalls != 2 || v.Counts.RulesRead == 0 {
		t.Fatalf("counts = %+v", v.Counts)
	}
	if v.Counts.Shadowed == 0 || v.Counts.Broad == 0 {
		t.Errorf("demo should show shadowed and broad rules: %+v", v.Counts)
	}
	shadowed := false
	for _, r := range v.Rules {
		if r.ShadowedBy != "" {
			shadowed = true
		}
		if r.Unused != NeedsFlowLogs {
			t.Errorf("unused for %s = %q, want the flow logs note", r.Rule.Name, r.Unused)
		}
	}
	if !shadowed {
		t.Error("no rule marked shadowed")
	}
	if v.Requested == nil {
		t.Fatal("demo profile has requested rules")
	}
	want := map[string]bool{ReqActive: false, ReqPendingSync: false, ReqMissing: false}
	for _, r := range v.Requested.Rows {
		if _, ok := want[r.Status]; ok {
			want[r.Status] = true
		}
	}
	for s, seen := range want {
		if !seen {
			t.Errorf("no requested rule with status %s", s)
		}
	}
}

func TestFirewallInsightsWithoutProfile(t *testing.T) {
	e := demo.Combined()
	e.Profile = nil
	v := FirewallInsights(e)
	if v.Requested != nil {
		t.Error("requested view without a profile")
	}
	if len(v.NotAvailable) == 0 {
		t.Error("no note on what is not available")
	}
	for _, r := range v.Rules {
		if r.Requested != "" {
			t.Errorf("rule %s marked %q without requested rules", r.Rule.Name, r.Requested)
		}
	}
}

func TestDNSHealthDemo(t *testing.T) {
	d := DNSHealth(demo.Combined())
	if d.Counts.MissingHub == 0 || d.Counts.Overlaps == 0 || d.Counts.Legacy == 0 {
		t.Errorf("counts = %+v", d.Counts)
	}
	kinds := map[string]bool{}
	for _, i := range d.Issues {
		kinds[i.Kind] = true
		if i.Fix == "" {
			t.Errorf("issue %s on %s has no fix", i.Kind, i.Domain)
		}
	}
	for _, k := range []string{"missing-hub", "overlap", "legacy", "naming"} {
		if !kinds[k] {
			t.Errorf("no %s issue", k)
		}
	}
	if len(d.HubVPCs) == 0 {
		t.Error("no hub networks")
	}
}

func TestDNSHealthNoConventions(t *testing.T) {
	e := demo.Combined()
	e.Profile = nil
	d := DNSHealth(e)
	for _, i := range d.Issues {
		if i.Kind == "naming" || i.Kind == "legacy" {
			t.Errorf("%s issue without conventions: %s", i.Kind, i.Domain)
		}
	}
	if d.HubSource == "" {
		t.Error("hub source not said")
	}
}

func TestOverviewDemo(t *testing.T) {
	o := BuildOverview(demo.Combined())
	if o.Tiles.AccountsTotal == 0 || o.Tiles.AccountsScanned > o.Tiles.AccountsTotal {
		t.Errorf("tiles = %+v", o.Tiles)
	}
	if o.Tiles.PermissionGaps == 0 {
		t.Error("demo has denied calls")
	}
	if len(o.Posture) == 0 || o.Healthy.Total == 0 {
		t.Fatal("no posture")
	}
	if o.Healthy.Percent < 0 || o.Healthy.Percent > 100 {
		t.Errorf("percent = %d", o.Healthy.Percent)
	}
	sum := 0
	for _, c := range o.Posture {
		sum += c.Total
		if c.Healthy < c.Total && len(c.Failing) == 0 {
			t.Errorf("%s %s: failing paths not listed", c.Stage, c.Region)
		}
		for _, f := range c.Failing {
			if f.Trace.FromVPC == "" || f.Trace.To == "" {
				t.Errorf("failing path %s → %s cannot be opened", f.From, f.To)
			}
		}
	}
	if sum != o.Healthy.Total {
		t.Errorf("cells add to %d, total %d", sum, o.Healthy.Total)
	}
	// Stage labels come from the profile.
	labels := map[string]string{}
	for _, s := range o.Stages {
		labels[s.Stage] = s.Label
	}
	if labels["nonprod"] != "INT" {
		t.Errorf("stage labels = %v", labels)
	}
	if len(o.Runs) != o.Tiles.AccountsTotal || o.Runs[0].Status != model.StatusFailed {
		t.Errorf("runs should list every account, failed first: %+v", o.Runs[0])
	}
	if !strings.Contains(o.Definition, "reachable") {
		t.Error("definition missing")
	}
}

func TestOverviewEmpty(t *testing.T) {
	o := BuildOverview(model.NewEstate(model.ProviderAWS))
	if o.Healthy.Percent != -1 || len(o.Posture) != 0 {
		t.Errorf("empty estate: %+v", o.Healthy)
	}
}
