package model

import (
	"reflect"
	"regexp"
	"sort"
	"strings"
)

// Stages are the environments an account can belong to. They are inferred from
// the account name (and, failing that, the Environment/Stage tags on its VPCs)
// and can always be overridden by the person, in the UI or the client file.
const (
	StageProd    = "prod"
	StageUAT     = "uat"
	StageTest    = "test"
	StageDev     = "dev"
	StageNonProd = "nonprod"
	StageSandbox = "sandbox"
	StageShared  = "shared"
)

// KnownStages lists the stages in the order the UI offers them.
var KnownStages = []string{StageProd, StageUAT, StageTest, StageDev, StageNonProd, StageSandbox, StageShared}

// StageUnknown is the filter value for accounts with no stage.
const StageUnknown = "unknown"

var tokenSplit = regexp.MustCompile(`[^a-z0-9]+`)

var stageWords = map[string]string{
	"prod": StageProd, "prd": StageProd, "production": StageProd, "live": StageProd,
	"uat": StageUAT, "preprod": StageUAT, "stage": StageUAT, "staging": StageUAT, "stg": StageUAT, "ppd": StageUAT,
	"test": StageTest, "tst": StageTest, "qa": StageTest, "sit": StageTest,
	"dev": StageDev, "development": StageDev,
	"nonprod": StageNonProd, "nprd": StageNonProd,
	"sandbox": StageSandbox, "sbx": StageSandbox, "lab": StageSandbox, "poc": StageSandbox, "sandpit": StageSandbox,
	"shared": StageShared,
}

// InferStage guesses the stage from a name: the first word that names one wins
// ("prod-data" is prod, "non-prod-app" is nonprod). It returns "" when nothing matches.
func InferStage(name string) string {
	n := strings.ToLower(name)
	n = strings.NewReplacer("non-prod", "nonprod", "non_prod", "nonprod", "non prod", "nonprod", "pre-prod", "preprod", "pre_prod", "preprod").Replace(n)
	for _, tok := range tokenSplit.Split(n, -1) {
		if s, ok := stageWords[tok]; ok {
			return s
		}
	}
	return ""
}

// stageFromTags reads Environment, Env or Stage tags on an account's VPCs and
// returns the stage most of them agree on.
func stageFromTags(vpcs []VPC) string {
	votes := map[string]int{}
	for _, v := range vpcs {
		for _, t := range v.Tags {
			switch strings.ToLower(t.Key) {
			case "environment", "env", "stage", "stagename":
				if s := InferStage(t.Value); s != "" {
					votes[s]++
				}
			}
		}
	}
	best, n := "", 0
	for s, c := range votes {
		if c > n || (c == n && s < best) {
			best, n = s, c
		}
	}
	return best
}

// IsInfra reports whether an account carries shared network infrastructure
// (hub, inspection, egress, shared services). Stage filters never hide these:
// every flow runs through them.
func (a Account) IsInfra() bool {
	switch a.Role {
	case RoleHub, RoleInspection, RoleEgress, RoleSharedServices:
		return true
	}
	return false
}

// AssignStages fills in Stage and Regions for every account: from pins (set by
// the person) first, then the account name, then VPC tags. It is cheap and
// pure, so it also runs when a snapshot is served, which makes a changed
// override show up at once without a new scan.
func AssignStages(e *Estate, pins map[string]string) {
	vpcs := map[string][]VPC{}
	for _, v := range e.VPCs {
		vpcs[v.Account] = append(vpcs[v.Account], v)
	}
	regions := AccountRegions(e)
	for i := range e.Accounts {
		a := &e.Accounts[i]
		a.Regions = regions[a.ID]
		a.Stage, a.StagePinned = "", false
		if p := pins[a.ID]; p != "" {
			a.Stage, a.StagePinned = p, true
			continue
		}
		if s := InferStage(a.Name); s != "" {
			a.Stage = s
		} else {
			a.Stage = stageFromTags(vpcs[a.ID])
		}
	}
}

// eachRef calls f for every resource that carries a Ref, in every slice of the estate.
func eachRef(e *Estate, f func(Ref)) {
	v := reflect.ValueOf(e).Elem()
	for i := 0; i < v.NumField(); i++ {
		fv := v.Field(i)
		if fv.Kind() != reflect.Slice || fv.Type().Elem().Kind() != reflect.Struct {
			continue
		}
		if sf, ok := fv.Type().Elem().FieldByName("Ref"); !ok || sf.Type != reflect.TypeOf(Ref{}) {
			continue
		}
		for j := 0; j < fv.Len(); j++ {
			f(fv.Index(j).FieldByName("Ref").Interface().(Ref))
		}
	}
}

// AccountRegions returns, per account, the regions in which it has resources.
func AccountRegions(e *Estate) map[string][]string {
	set := map[string]map[string]bool{}
	eachRef(e, func(r Ref) {
		if r.Region == "" {
			return
		}
		if set[r.Account] == nil {
			set[r.Account] = map[string]bool{}
		}
		set[r.Account][r.Region] = true
	})
	out := map[string][]string{}
	for acct, rs := range set {
		for r := range rs {
			out[acct] = append(out[acct], r)
		}
		sort.Strings(out[acct])
	}
	return out
}

// InferStageFor infers an account's stage from its name, then from its VPC tags.
func InferStageFor(name string, vpcs []VPC) string {
	if s := InferStage(name); s != "" {
		return s
	}
	return stageFromTags(vpcs)
}
