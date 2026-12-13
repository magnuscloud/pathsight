package demo

import (
	"testing"

	"github.com/magnuscloud/pathsight/internal/model"
)

func TestCombinedJoinsBothDemos(t *testing.T) {
	aws, az, both := Estate(), AzureEstate(), Combined()
	if both.Provider != model.ProviderMulti || !both.Demo {
		t.Errorf("provider %q demo %v", both.Provider, both.Demo)
	}
	if len(both.VPCs) != len(aws.VPCs)+len(az.VPCs) || len(both.Accounts) != len(aws.Accounts)+len(az.Accounts) {
		t.Errorf("VPCs %d, accounts %d", len(both.VPCs), len(both.Accounts))
	}
	// The plain demos are not changed by building the joined one.
	var toAzure, toAWS bool
	for _, rt := range both.TGWRouteTables {
		for _, r := range rt.Routes {
			toAzure = toAzure || r.Destination == AzureRanges
		}
	}
	for _, rt := range Estate().TGWRouteTables {
		for _, r := range rt.Routes {
			if r.Destination == AzureRanges {
				t.Error("Combined changed the AWS demo")
			}
		}
	}
	for _, c := range both.CGWs {
		for _, x := range c.CIDRs {
			toAWS = toAWS || x == AWSRanges
		}
	}
	if !toAzure || !toAWS {
		t.Errorf("routes between the clouds: to Azure %v, to AWS %v", toAzure, toAWS)
	}
}
