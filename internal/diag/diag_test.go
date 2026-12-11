package diag

import (
	"strings"
	"testing"

	"github.com/magnuscloud/pathsight/internal/demo"
	"github.com/magnuscloud/pathsight/internal/model"
	"github.com/magnuscloud/pathsight/internal/redact"
)

func TestReportGroupsAndCodesIssues(t *testing.T) {
	e := demo.Estate()
	e.Skipped = append(e.Skipped,
		model.Skip{Account: "1", Region: "eu-west-1", Service: "ec2", Call: "DescribeVpcs", Error: "UnauthorizedOperation: nope", Denied: true},
		model.Skip{Account: "2", Region: "eu-west-1", Service: "ec2", Call: "DescribeVpcs", Error: "UnauthorizedOperation: nope", Denied: true},
		model.Skip{Account: "3", Region: "us-east-1", Service: "route53", Call: "ListHostedZones", Error: "connection reset"})
	r := Build(e)
	var found *Issue
	for i, is := range r.Issues {
		if is.Call == "DescribeVpcs" {
			found = &r.Issues[i]
		}
		if want := "S" + string(rune('1'+i)); i < 9 && is.Code != want {
			t.Errorf("issue %d has code %s, want %s", i, is.Code, want)
		}
	}
	if found == nil || found.Count != 2 || len(found.Accounts) != 2 || found.Kind != "denied" || found.AWSCode != "UnauthorizedOperation" {
		t.Fatalf("grouping wrong: %+v", found)
	}
	if r.Issues[0].Kind != "denied" {
		t.Error("permission problems are listed first")
	}
	if r.Denied < 3 || r.Errors != 1 {
		t.Errorf("counts: %d denied, %d errors", r.Denied, r.Errors)
	}
}

func TestTextOfRedactedReportLeaksNothing(t *testing.T) {
	e := demo.Estate()
	txt := Build(redact.Estate(e)).Text()
	for _, leak := range []string{"111111111111", "777777777777", "net-hub", "Contoso"} {
		if strings.Contains(txt, leak) {
			t.Errorf("redacted diagnostics contains %q:\n%s", leak, txt)
		}
	}
	if !strings.Contains(txt, "[redacted]") || !strings.Contains(txt, "S1") {
		t.Errorf("unexpected text:\n%s", txt)
	}
}
