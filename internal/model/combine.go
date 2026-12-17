package model

import (
	"reflect"
	"sort"
	"time"
)

// ProviderMulti marks an estate that holds an AWS scan and an Azure scan
// together.
const ProviderMulti = "multi"

// Combine returns one estate holding everything in a and b, typically the
// latest AWS scan and the latest Azure scan, so paths can cross between the
// two clouds. Neither input is changed. Both were finalized when they were
// scanned; on-prem sites named the same (from the same client file) are
// merged.
func Combine(a, b *Estate) *Estate {
	out := *a
	ov, bv := reflect.ValueOf(&out).Elem(), reflect.ValueOf(b).Elem()
	for i := 0; i < ov.NumField(); i++ {
		f := ov.Field(i)
		if f.Kind() != reflect.Slice || !f.CanSet() {
			continue
		}
		merged := reflect.MakeSlice(f.Type(), 0, f.Len()+bv.Field(i).Len())
		merged = reflect.AppendSlice(merged, f)
		merged = reflect.AppendSlice(merged, bv.Field(i))
		f.Set(merged)
	}
	out.Provider = ProviderMulti
	if a.Provider == b.Provider {
		out.Provider = a.Provider
	}
	out.Name = a.Name + " + " + b.Name
	out.Demo = a.Demo && b.Demo
	out.Redacted = a.Redacted || b.Redacted
	if b.ScannedAt.After(a.ScannedAt) {
		out.ScannedAt = b.ScannedAt
	}
	if out.ScannedAt.IsZero() {
		out.ScannedAt = time.Now().UTC()
	}
	out.Regions = uniqSorted(out.Regions)
	out.OnPrem = mergeSites(out.OnPrem)
	if out.Profile == nil {
		out.Profile = b.Profile // one client file's settings; the first wins
	}
	return &out
}

func uniqSorted(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func mergeSites(in []OnPremSite) []OnPremSite {
	idx := map[string]int{}
	var out []OnPremSite
	for _, s := range in {
		i, ok := idx[s.Name]
		if !ok {
			idx[s.Name] = len(out)
			out = append(out, s)
			continue
		}
		o := &out[i]
		o.CIDRs = uniqSorted(append(append([]string(nil), o.CIDRs...), s.CIDRs...))
		o.DNSServers = uniqSorted(append(append([]string(nil), o.DNSServers...), s.DNSServers...))
		o.DNSDomains = uniqSorted(append(append([]string(nil), o.DNSDomains...), s.DNSDomains...))
	}
	return out
}
