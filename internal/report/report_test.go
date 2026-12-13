package report

import (
	"strings"
	"testing"

	"github.com/magnuscloud/pathsight/internal/demo"
	"github.com/magnuscloud/pathsight/internal/model"
)

func TestReportMarkdown(t *testing.T) {
	r := Build(demo.Combined())
	if r.Accounts != 11 || r.Scanned != 9 || len(r.Unscanned) != 2 {
		t.Errorf("accounts %d scanned %d unscanned %v", r.Accounts, r.Scanned, r.Unscanned)
	}
	if !strings.Contains(r.Summary, "high") || !strings.Contains(r.Summary, "2 accounts or subscriptions could not be scanned") {
		t.Errorf("summary %q", r.Summary)
	}
	md := r.Markdown
	for _, want := range []string{"# ", "## 1. Summary", "## 2. Topology", "## 3. Hybrid connectivity", "## 4. Findings", "### F-001 High:", "**Fix:**", "not verified with live traffic", "Demo data"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown misses %q", want)
		}
	}
	if len(r.Hybrid) == 0 || len(r.Hubs) < 3 || len(r.Firewalls) != 2 {
		t.Errorf("hybrid %v hubs %v firewalls %v", r.Hybrid, r.Hubs, r.Firewalls)
	}
}

func TestEmptyReport(t *testing.T) {
	r := Build(model.NewEstate("empty"))
	if r.Summary != "No findings." || !strings.Contains(r.Markdown, "No findings.") || len(r.Skipped) == 0 {
		t.Errorf("%q %v", r.Summary, r.Skipped)
	}
}

func TestCompareWithEarlierScan(t *testing.T) {
	cur := demo.Combined()
	d := Compare(cur, demo.Earlier(cur), "demo", demo.EarlierID)
	titles := func(fs []string) string { return strings.Join(fs, "; ") }
	var news, gone []string
	for _, f := range d.New {
		news = append(news, f.Title)
	}
	for _, f := range d.Resolved {
		gone = append(gone, f.Title)
	}
	if !strings.Contains(strings.ToLower(titles(news)), "vpn") {
		t.Errorf("new findings %v should include the VPN that went down", news)
	}
	if !strings.Contains(titles(gone), "shared-services account not scanned") || !strings.Contains(titles(gone), "dev-spoke subscription not scanned") {
		t.Errorf("resolved %v", gone)
	}
	if titles(d.NowScanned) != "shared-services; dev-spoke" && titles(d.NowScanned) != "dev-spoke; shared-services" {
		t.Errorf("now scanned %v", d.NowScanned)
	}
	if len(d.NetworksAdded) != 2 || len(d.NetworksRemoved) != 0 {
		t.Errorf("networks +%v -%v", d.NetworksAdded, d.NetworksRemoved)
	}
	if d.Unchanged == 0 || !strings.Contains(d.Summary, "new") || d.Note != "" {
		t.Errorf("summary %q note %q unchanged %d", d.Summary, d.Note, d.Unchanged)
	}
	// Same scan: nothing changed.
	if s := Compare(cur, cur, "a", "a"); len(s.New)+len(s.Resolved) != 0 || s.Summary != "No changes in findings or coverage." {
		t.Errorf("self compare %+v", s.Summary)
	}
}

func TestCompareOneCloudWithBoth(t *testing.T) {
	d := Compare(demo.Combined(), demo.Estate(), "a+b", "aws")
	if !strings.Contains(d.Note, "Only the AWS part") {
		t.Errorf("note %q", d.Note)
	}
	for _, f := range d.New {
		if f.Provider == model.ProviderAzure {
			t.Errorf("Azure finding %q compared with an AWS-only scan", f.Title)
		}
	}
	for _, n := range d.NetworksAdded {
		if strings.HasPrefix(n, "vnet-") {
			t.Errorf("VNet %s counted as added", n)
		}
	}
}
