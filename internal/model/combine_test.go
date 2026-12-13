package model

import "testing"

func TestCombine(t *testing.T) {
	a := &Estate{Provider: ProviderAWS, Name: "a", Regions: []string{"eu-west-1"},
		VPCs:   []VPC{{Ref: Ref{ID: "vpc-1"}}},
		OnPrem: []OnPremSite{{Name: "HQ", CIDRs: []string{"10.0.0.0/16"}, Source: "client-file"}}}
	b := &Estate{Provider: ProviderAzure, Name: "b", Regions: []string{"westeurope", "eu-west-1"},
		VPCs:   []VPC{{Ref: Ref{ID: "vnet-1"}}},
		OnPrem: []OnPremSite{{Name: "HQ", CIDRs: []string{"10.0.0.0/16", "10.9.0.0/16"}, Source: "client-file"}}}
	c := Combine(a, b)
	if c.Provider != ProviderMulti || len(c.VPCs) != 2 || len(c.Regions) != 2 || len(c.OnPrem) != 1 || len(c.OnPrem[0].CIDRs) != 2 {
		t.Fatalf("%+v", c)
	}
	if len(a.VPCs) != 1 || len(b.VPCs) != 1 || len(a.OnPrem[0].CIDRs) != 1 {
		t.Error("inputs changed")
	}
}
