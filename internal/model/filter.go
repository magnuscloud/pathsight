package model

import (
	"reflect"
	"sort"
	"strings"
)

// Filter narrows an estate to some regions and stages. Empty means everything.
type Filter struct {
	Regions []string
	Stages  []string // prod, uat, ... or "unknown" for accounts with no stage
	// Accounts, when set, is an allowlist of account IDs. Unlike the other
	// filters it is strict: an account not on it is removed, even shared or failed ones.
	Accounts []string
}

// ParseList splits "a,b,c" into a list, dropping blanks.
func ParseList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func in(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// Apply returns a filtered copy of e; e is not changed.
//
// Two rules keep the view honest. Shared network infrastructure (hub,
// inspection, egress, shared-services accounts) is never hidden by a stage
// filter, because every flow runs through it. And accounts that could not be
// read are never hidden by a filter either: a problem must not disappear
// because it was filtered out.
func (f Filter) Apply(e *Estate) *Estate {
	if len(f.Regions) == 0 && len(f.Stages) == 0 && len(f.Accounts) == 0 {
		return e
	}
	out := *e // shallow: every slice below is replaced, never modified in place
	keepAcct := map[string]bool{}
	var accounts []Account
	for _, a := range e.Accounts {
		keep := len(f.Accounts) == 0 || in(f.Accounts, a.ID)
		if !keep {
			keepAcct[a.ID] = false
			continue
		}
		if len(f.Stages) > 0 && !a.IsInfra() && a.Scanned {
			s := a.Stage
			if s == "" {
				s = StageUnknown
			}
			keep = in(f.Stages, s)
		}
		if keep && len(f.Regions) > 0 && !a.IsInfra() && a.Scanned {
			keep = false
			for _, r := range a.Regions {
				if in(f.Regions, r) {
					keep = true
				}
			}
		}
		keepAcct[a.ID] = keep
		if keep {
			accounts = append(accounts, a)
		}
	}
	out.Accounts = accounts

	keep := func(r Ref) bool {
		if r.Region != "" && len(f.Regions) > 0 && !in(f.Regions, r.Region) {
			return false
		}
		if r.Account != "" && len(f.Accounts) > 0 && !in(f.Accounts, r.Account) {
			return false
		}
		k, known := keepAcct[r.Account]
		return !known || k
	}
	v := reflect.ValueOf(&out).Elem()
	for i := 0; i < v.NumField(); i++ {
		fv := v.Field(i)
		if fv.Kind() != reflect.Slice || fv.Len() == 0 || fv.Type().Elem().Kind() != reflect.Struct {
			continue
		}
		if sf, ok := fv.Type().Elem().FieldByName("Ref"); !ok || sf.Type != reflect.TypeOf(Ref{}) {
			continue
		}
		kept := reflect.MakeSlice(fv.Type(), 0, fv.Len())
		for j := 0; j < fv.Len(); j++ {
			if keep(fv.Index(j).FieldByName("Ref").Interface().(Ref)) {
				kept = reflect.Append(kept, fv.Index(j))
			}
		}
		fv.Set(kept)
	}

	out.Skipped = nil
	for _, s := range e.Skipped {
		if k, known := keepAcct[s.Account]; known && !k {
			continue
		}
		if s.Account != "" && len(f.Accounts) > 0 && !in(f.Accounts, s.Account) {
			continue
		}
		if s.Region != "" && len(f.Regions) > 0 && !in(f.Regions, s.Region) {
			continue
		}
		out.Skipped = append(out.Skipped, s)
	}
	out.Regions = nil
	for _, r := range e.Regions {
		if len(f.Regions) == 0 || in(f.Regions, r) {
			out.Regions = append(out.Regions, r)
		}
	}
	return &out
}

// Facet is one choice in a filter and how many things it matches.
type Facet struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// Facets lists the regions and stages present in an estate, for the filter bar.
type Facets struct {
	Regions []Facet `json:"regions"`
	Stages  []Facet `json:"stages"`
}

// FacetsOf counts resources per region and workload accounts per stage.
func FacetsOf(e *Estate) Facets {
	regions := map[string]int{}
	eachRef(e, func(r Ref) {
		if r.Region != "" {
			regions[r.Region]++
		}
	})
	for _, r := range e.Regions {
		if _, ok := regions[r]; !ok {
			regions[r] = 0
		}
	}
	stages := map[string]int{}
	for _, a := range e.Accounts {
		if a.IsInfra() {
			continue
		}
		s := a.Stage
		if s == "" {
			s = StageUnknown
		}
		stages[s]++
	}
	var fc Facets
	for r, n := range regions {
		fc.Regions = append(fc.Regions, Facet{r, n})
	}
	sort.Slice(fc.Regions, func(i, j int) bool { return fc.Regions[i].Name < fc.Regions[j].Name })
	for _, s := range append(append([]string(nil), KnownStages...), StageUnknown) {
		if n, ok := stages[s]; ok {
			fc.Stages = append(fc.Stages, Facet{s, n})
		}
	}
	return fc
}
