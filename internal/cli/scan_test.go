package cli

import (
	"bytes"
	"regexp"
	"strings"
	"testing"

	"github.com/magnuscloud/pathsight/internal/demo"
)

// The Azure scan summary shows where each subnet's internet traffic goes.
func TestAzureSummaryShowsInternetRoutes(t *testing.T) {
	e := demo.AzureEstate()
	var b bytes.Buffer
	printSummary(&b, e)
	out := b.String()
	if !strings.Contains(out, "Internet traffic (0.0.0.0/0) per subnet") {
		t.Fatalf("no internet route section:\n%s", out)
	}
	prod := regexp.MustCompile(`vnet-prod\s+snet-a\s+firewall azfw-hub \(10\.200\.1\.4\)\s+route table`)
	dev := regexp.MustCompile(`vnet-dev\s+snet-a\s+internet directly\s+system route`)
	if !prod.MatchString(out) || !dev.MatchString(out) {
		t.Errorf("unexpected lines:\n%s", out)
	}
}

// AWS summaries are unchanged.
func TestAWSSummaryHasNoAzureRoutes(t *testing.T) {
	var b bytes.Buffer
	printSummary(&b, demo.Estate())
	if strings.Contains(b.String(), "Internet traffic (0.0.0.0/0)") {
		t.Error("AWS summary shows the Azure section")
	}
}
