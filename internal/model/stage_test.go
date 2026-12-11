package model

import "testing"

func TestInferStage(t *testing.T) {
	for name, want := range map[string]string{
		"prod-data": "prod", "nonprod-app": "nonprod", "non-prod-app": "nonprod", "sandbox": "sandbox",
		"uat-web": "uat", "dev-tools": "dev", "payments-test": "test", "net-hub": "",
	} {
		if got := InferStage(name); got != want {
			t.Errorf("InferStage(%q) = %q, want %q", name, got, want)
		}
	}
}

func filterEstate() *Estate {
	r := func(acct, region, id string) Ref { return Ref{Account: acct, Region: region, ID: id} }
	return &Estate{
		Accounts: []Account{
			{ID: "1", Name: "hub", Role: RoleHub, Scanned: true, Stage: "prod", Regions: []string{"eu-west-1"}},
			{ID: "2", Name: "prod-app", Scanned: true, Stage: "prod", Regions: []string{"eu-west-1"}},
			{ID: "3", Name: "dev-app", Scanned: true, Stage: "dev", Regions: []string{"eu-central-1"}},
			{ID: "4", Name: "audit", Scanned: false, Stage: "prod"},
		},
		VPCs: []VPC{{Ref: r("2", "eu-west-1", "v2")}, {Ref: r("3", "eu-central-1", "v3")}, {Ref: r("1", "", "g")}},
	}
}

func ids(e *Estate) (a []string) {
	for _, x := range e.Accounts {
		a = append(a, x.ID)
	}
	return
}

func TestFilterStageKeepsInfraAndFailedAccounts(t *testing.T) {
	e := filterEstate()
	out := Filter{Stages: []string{"dev"}}.Apply(e)
	if got := ids(out); len(got) != 3 || got[0] != "1" || got[1] != "3" || got[2] != "4" {
		t.Errorf("accounts = %v, want hub, dev and the unscanned account", got)
	}
	if len(out.VPCs) != 2 {
		t.Errorf("vpcs = %d, want 2 (dev + hub global)", len(out.VPCs))
	}
	if len(e.Accounts) != 4 || len(e.VPCs) != 3 {
		t.Error("Apply must not change its input")
	}
}

func TestFilterRegion(t *testing.T) {
	out := Filter{Regions: []string{"eu-central-1"}}.Apply(filterEstate())
	if got := ids(out); len(got) != 3 || got[1] != "3" {
		t.Errorf("accounts = %v", got)
	}
	if len(out.VPCs) != 2 { // v3 and the global one
		t.Errorf("vpcs = %d", len(out.VPCs))
	}
}

func TestFilterEmptyIsIdentity(t *testing.T) {
	e := filterEstate()
	if (Filter{}).Apply(e) != e {
		t.Error("empty filter should return the estate unchanged")
	}
}
