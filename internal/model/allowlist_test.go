package model

import "testing"

func TestAccountAllowlistIsStrict(t *testing.T) {
	e := filterEstate() // accounts 1 (hub), 2, 3, 4 (unscanned)
	out := Filter{Accounts: []string{"2"}}.Apply(e)
	if got := ids(out); len(got) != 1 || got[0] != "2" {
		t.Errorf("allowlist should keep only account 2, even the hub: %v", got)
	}
	for _, v := range out.VPCs {
		if v.Account != "2" {
			t.Errorf("a VPC of another account survived: %+v", v.Ref)
		}
	}
	if len(e.Accounts) != 4 {
		t.Error("Apply must not change its input")
	}
}
