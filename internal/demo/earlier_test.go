package demo

import (
	"testing"
)

func TestEarlier(t *testing.T) {
	now := Combined()
	before := Earlier(now)
	if !before.ScannedAt.Before(now.ScannedAt) {
		t.Error("the earlier scan should be older")
	}
	unscanned := 0
	for _, a := range before.Accounts {
		if !a.Scanned {
			unscanned++
		}
	}
	if unscanned != 4 {
		t.Errorf("%d unscanned accounts in the earlier scan, want 4", unscanned)
	}
	for _, v := range before.VPCs {
		if v.Account == "555555555555" {
			t.Errorf("VPC %s of an unread account kept", v.ID)
		}
	}
	for _, v := range before.VPNs {
		for _, tn := range v.Tunnels {
			if tn.Status != "UP" {
				t.Errorf("%s tunnel %s", v.Name, tn.Status)
			}
		}
	}
	// The current estate is untouched.
	down := false
	for _, v := range now.VPNs {
		for _, tn := range v.Tunnels {
			down = down || tn.Status == "DOWN"
		}
	}
	if !down || len(now.VPCs) == len(before.VPCs) {
		t.Error("Earlier changed its input")
	}
}
