package setup

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"

	"github.com/magnuscloud/pathsight/internal/auth"
	"github.com/magnuscloud/pathsight/internal/collect"
)

// RegionLister lists the regions enabled in an account, calling from region.
// The default calls EC2 DescribeRegions through collect.SDK, so the call stays
// in the list the IAM policy is generated from. It only reads.
type RegionLister func(ctx context.Context, st *auth.State, acc auth.Account, region string) ([]string, error)

// RegionOption is one region the person can tick, with what the last scan saw there.
type RegionOption struct {
	Name string `json:"name"`
	// Scanned: accounts whose last scan read this region.
	Scanned int `json:"scanned"`
	// Resources: accounts with networks or other resources here.
	Resources int `json:"resources"`
	// Denied: accounts where every call in this region was refused and nothing was found.
	Denied int `json:"denied"`
	// Policy: a refusal named an explicit deny or a service control policy (an organisation policy).
	Policy bool `json:"policy,omitempty"`
}

// RegionsView is what the region setting on Connect AWS shows.
type RegionsView struct {
	Options []RegionOption `json:"options"`
	// OptionsFrom: "account" (asked AWS), "last scan", or "built-in list".
	OptionsFrom string `json:"optionsFrom"`
	// Saved is the choice made in the UI (empty: every enabled region).
	Saved []string `json:"saved"`
	// ClientFile is the client file's list; when set it wins over Saved.
	ClientFile []string `json:"clientFile"`
	// Effective is what a scan reads, and where it comes from (as in Status).
	Effective     []string `json:"effective"`
	EffectiveFrom string   `json:"effectiveFrom"`
	// Error is why the account could not be asked, if it was tried and failed.
	Error string `json:"error,omitempty"`
}

// builtinRegions is used only when no account can be asked and nothing was scanned yet.
var builtinRegions = []string{
	"af-south-1", "ap-east-1", "ap-east-2", "ap-northeast-1", "ap-northeast-2", "ap-northeast-3", "ap-south-1", "ap-south-2",
	"ap-southeast-1", "ap-southeast-2", "ap-southeast-3", "ap-southeast-4", "ap-southeast-5", "ap-southeast-7",
	"ca-central-1", "ca-west-1", "eu-central-1", "eu-central-2", "eu-north-1", "eu-south-1", "eu-south-2",
	"eu-west-1", "eu-west-2", "eu-west-3", "il-central-1", "me-central-1", "me-south-1", "mx-central-1",
	"sa-east-1", "us-east-1", "us-east-2", "us-west-1", "us-west-2",
}

var regionName = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]{1,2}$`)

const maxRegions = 64

func describeRegions(m *Manager) RegionLister {
	return func(ctx context.Context, st *auth.State, acc auth.Account, region string) ([]string, error) {
		cfg := auth.AccountConfig(region, m.Auth.Provider(m.Paths, st.SSO, acc))
		out, err := collect.SDK{}.EC2(cfg).DescribeRegions(ctx, &ec2.DescribeRegionsInput{})
		if err != nil {
			return nil, err
		}
		var names []string
		for _, r := range out.Regions {
			names = append(names, aws.ToString(r.RegionName))
		}
		return names, nil
	}
}

func (m *Manager) regions(w http.ResponseWriter, r *http.Request) {
	st, err := auth.LoadState(m.Paths)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, m.regionsOf(r.Context(), st))
}

// regionsOf lists the regions to choose from: those enabled in a chosen
// account when it can be asked, plus every region the last scan read and any
// already chosen, with what the last scan found in each.
func (m *Manager) regionsOf(ctx context.Context, st *auth.State) RegionsView {
	hints := auth.LoadWayfinder()
	v := RegionsView{Saved: nonNil(st.Regions), ClientFile: []string{}}
	if hints != nil {
		v.ClientFile = nonNil(hints.Regions)
	}
	v.Effective, v.EffectiveFrom = effectiveRegions(st, hints)

	opts := map[string]*RegionOption{}
	add := func(name string) *RegionOption {
		o := opts[name]
		if o == nil {
			o = &RegionOption{Name: name}
			opts[name] = o
		}
		return o
	}

	// What the last scan of each account read, found and was refused.
	cache := collect.FileCache{Dir: m.Paths.Cache}
	for _, a := range st.Accounts {
		if !hints.Allows(a.ID) {
			continue
		}
		c, err := cache.Load(a.ID)
		if err != nil || c == nil || c.Fragment == nil {
			continue
		}
		seen := map[string]bool{}
		for _, r := range c.Seen {
			seen[r] = true
		}
		type tally struct {
			skips, denied int
			policy        bool
		}
		per := map[string]*tally{}
		for _, s := range c.Fragment.Skipped {
			if s.Region == "" {
				continue
			}
			t := per[s.Region]
			if t == nil {
				t = &tally{}
				per[s.Region] = t
			}
			t.skips++
			if s.Denied {
				t.denied++
			}
			if isPolicyDeny(s.Error) {
				t.policy = true
			}
		}
		for _, r := range c.Fragment.Regions {
			o := add(r)
			o.Scanned++
			if seen[r] {
				o.Resources++
				continue
			}
			if t := per[r]; t != nil && t.skips > 0 && t.denied == t.skips {
				o.Denied++
				o.Policy = o.Policy || t.policy
			}
		}
		for r := range seen {
			if opts[r] == nil {
				add(r).Resources++
			}
		}
	}
	scanned := len(opts) > 0

	// Ask AWS which regions are enabled, with a chosen account.
	if acc := pickAccount(st, hints); acc != nil && (!acc.UsesSSO() || st.SSO.StartURL != "") {
		list := m.ListRegions
		if list == nil {
			list = describeRegions(m)
		}
		var lastErr error
		for _, home := range homeRegions(st) {
			c, cancel := context.WithTimeout(ctx, 20*time.Second)
			names, err := list(c, st, *acc, home)
			cancel()
			if err == nil {
				for _, n := range names {
					add(n)
				}
				v.OptionsFrom = "account"
				lastErr = nil
				break
			}
			lastErr = err
		}
		if lastErr != nil {
			v.Error = "could not list the account's regions: " + auth.ErrText(lastErr)
		}
	}
	if v.OptionsFrom == "" {
		if scanned {
			v.OptionsFrom = "last scan"
		} else {
			v.OptionsFrom = "built-in list"
			for _, r := range builtinRegions {
				add(r)
			}
		}
	}
	for _, r := range v.Saved {
		add(r)
	}
	for _, r := range v.ClientFile {
		add(r)
	}

	v.Options = make([]RegionOption, 0, len(opts))
	for _, o := range opts {
		v.Options = append(v.Options, *o)
	}
	sort.Slice(v.Options, func(i, j int) bool { return v.Options[i].Name < v.Options[j].Name })
	return v
}

type regionsReq struct {
	Regions []string `json:"regions"`
}

// saveRegions saves the regions chosen in the UI. An empty list means every
// enabled region. A client file's list still wins; the reply says so.
func (m *Manager) saveRegions(w http.ResponseWriter, r *http.Request) {
	var req regionsReq
	if !decode(w, r, &req) {
		return
	}
	clean, err := cleanRegions(req.Regions)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	st, err := auth.LoadState(m.Paths)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	st.Regions = clean
	if err := auth.SaveState(m.Paths, st); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, m.statusOf(st))
}

func cleanRegions(in []string) ([]string, error) {
	if len(in) > maxRegions {
		return nil, fmt.Errorf("too many regions (%d, at most %d)", len(in), maxRegions)
	}
	seen := map[string]bool{}
	out := []string{}
	for _, r := range in {
		r = strings.ToLower(trim(r))
		if !regionName.MatchString(r) {
			return nil, errors.New("not a region name: " + r)
		}
		if !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	sort.Strings(out)
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// pickAccount is the account used to ask which regions are enabled: a
// selected one with a role, else any with a role.
func pickAccount(st *auth.State, hints *auth.WayfinderHints) *auth.Account {
	var any *auth.Account
	for i := range st.Accounts {
		a := &st.Accounts[i]
		if a.Role == "" || !hints.Allows(a.ID) {
			continue
		}
		if !a.Skip {
			return a
		}
		if any == nil {
			any = a
		}
	}
	return any
}

// homeRegions are where DescribeRegions is tried: the Identity Center region
// (the organisation uses it, so a region policy is unlikely to block it), then us-east-1.
func homeRegions(st *auth.State) []string {
	out := []string{}
	if st.SSO.Region != "" {
		out = append(out, st.SSO.Region)
	}
	if st.SSO.Region != "us-east-1" {
		out = append(out, "us-east-1")
	}
	return out
}

func isPolicyDeny(msg string) bool {
	m := strings.ToLower(msg)
	return strings.Contains(m, "explicit deny") || strings.Contains(m, "service control policy")
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
