package demo

import (
	"encoding/json"
	"reflect"
	"time"

	"github.com/magnuscloud/pathsight/internal/model"
)

// EarlierID is the id of the demo's earlier scan, so Reports can compare two
// saved scans without any AWS or Azure calls.
const EarlierID = "demo-earlier"

// earlierUnscanned are the accounts the earlier demo scan could not read.
var earlierUnscanned = map[string]bool{
	"555555555555":                         true, // shared-services (AWS)
	"a1b2c3d4-0000-4000-8000-000000000003": true, // dev-spoke (Azure)
}

// Earlier returns the demo estate as a scan a week before would have seen
// it: one more account or subscription could not be read, and every VPN
// tunnel was still up. Comparing the two shows a new finding (the tunnels
// that went down), a resolved one (the account now read) and an account now
// scanned. e is not changed.
func Earlier(e *model.Estate) *model.Estate {
	var out model.Estate
	b, _ := json.Marshal(e)
	_ = json.Unmarshal(b, &out)
	out.ScannedAt = e.ScannedAt.Add(-7 * 24 * time.Hour)
	for i := range out.Accounts {
		a := &out.Accounts[i]
		if !earlierUnscanned[a.ID] {
			continue
		}
		a.Scanned, a.Status, a.Source = false, model.StatusFailed, ""
		a.LastError = "AccessDenied: the PathSight role was not deployed here yet"
		out.Skipped = append(out.Skipped, model.Skip{Account: a.ID, Service: "sts", Call: "AssumeRole", Error: a.LastError, Denied: true})
		dropAccount(&out, a.ID)
	}
	for i := range out.VPNs {
		for j := range out.VPNs[i].Tunnels {
			out.VPNs[i].Tunnels[j].Status = "UP"
		}
		if out.VPNs[i].State == "notconnected" {
			out.VPNs[i].State = "connected"
		}
	}
	return &out
}

// dropAccount removes every resource the account owns (anything with a Ref
// in that account).
func dropAccount(e *model.Estate, id string) {
	v := reflect.ValueOf(e).Elem()
	for i := 0; i < v.NumField(); i++ {
		f := v.Field(i)
		if f.Kind() != reflect.Slice || f.Type().Elem().Kind() != reflect.Struct {
			continue
		}
		ref, ok := f.Type().Elem().FieldByName("Ref")
		if !ok || ref.Type != reflect.TypeOf(model.Ref{}) {
			continue
		}
		kept := reflect.MakeSlice(f.Type(), 0, f.Len())
		for j := 0; j < f.Len(); j++ {
			if f.Index(j).FieldByName("Ref").Interface().(model.Ref).Account != id {
				kept = reflect.Append(kept, f.Index(j))
			}
		}
		f.Set(kept)
	}
}
