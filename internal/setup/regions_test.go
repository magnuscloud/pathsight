package setup

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/magnuscloud/pathsight/internal/auth"
	"github.com/magnuscloud/pathsight/internal/collect"
	"github.com/magnuscloud/pathsight/internal/model"
	"github.com/magnuscloud/pathsight/internal/runscan"
)

func getRegions(t *testing.T, h http.Handler) RegionsView {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", Prefix+"regions", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET regions: %d %s", w.Code, w.Body.String())
	}
	var v RegionsView
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func option(v RegionsView, name string) *RegionOption {
	for i := range v.Options {
		if v.Options[i].Name == name {
			return &v.Options[i]
		}
	}
	return nil
}

func signedIn(t *testing.T) (*Manager, http.Handler) {
	t.Helper()
	m := newManager(t)
	h := m.Handler()
	post(t, h, "login", loginReq{StartURL: "https://my-org.awsapps.com/start", Region: "eu-west-1"})
	waitFor(t, "accounts", func() bool { return len(get(t, h).Accounts) == 3 })
	return m, h
}

// The region picker lists the account's enabled regions, marks what the last
// scan found and where every call was refused by an organisation policy, and
// saves the choice that scans then use.
func TestRegionsListedFromAccountWithLastScanAndSaved(t *testing.T) {
	m, h := signedIn(t)
	var asked []string
	m.ListRegions = func(_ context.Context, _ *auth.State, acc auth.Account, region string) ([]string, error) {
		asked = append(asked, acc.ID+"@"+region)
		return []string{"eu-west-1", "eu-central-1", "ap-northeast-1"}, nil
	}
	// The last scan of net-hub read three regions: resources in eu-west-1, every call
	// refused by an SCP in ap-northeast-1, and a mix in eu-central-1.
	frag := model.NewEstate("")
	frag.Regions = []string{"ap-northeast-1", "eu-central-1", "eu-west-1"}
	scp := "UnauthorizedOperation: You are not authorized to perform this operation. with an explicit deny in a service control policy"
	frag.Skipped = []model.Skip{
		{Account: "111111111111", Region: "ap-northeast-1", Service: "ec2", Call: "DescribeVpcs", Error: scp, Denied: true},
		{Account: "111111111111", Region: "ap-northeast-1", Service: "ec2", Call: "DescribeSubnets", Error: scp, Denied: true},
		{Account: "111111111111", Region: "eu-central-1", Service: "ec2", Call: "DescribeVpcs", Error: "RequestLimitExceeded"},
	}
	if err := (collect.FileCache{Dir: m.Paths.Cache}).Save(&collect.CachedAccount{Schema: model.SchemaVersion, Reads: collect.ReadsVersion, ID: "111111111111", Role: "ReadOnlyAccess",
		ScannedAt: time.Now(), Status: model.StatusPartial, Skips: 3, Seen: []string{"eu-west-1"}, Fragment: frag}); err != nil {
		t.Fatal(err)
	}

	v := getRegions(t, h)
	if v.OptionsFrom != "account" || len(v.Options) != 3 || v.EffectiveFrom != "all enabled regions" || len(v.Saved) != 0 {
		t.Fatalf("view: %+v", v)
	}
	// Both net-hub and audit start selected (read-only roles); dev does not.
	if len(asked) != 1 || (asked[0] != "111111111111@eu-west-1" && asked[0] != "333333333333@eu-west-1") {
		t.Errorf("should ask a selected account from the Identity Center region: %v", asked)
	}
	if o := option(v, "ap-northeast-1"); o == nil || o.Denied != 1 || !o.Policy || o.Resources != 0 || o.Scanned != 1 {
		t.Errorf("ap-northeast-1: %+v", o)
	}
	if o := option(v, "eu-west-1"); o == nil || o.Resources != 1 || o.Denied != 0 {
		t.Errorf("eu-west-1: %+v", o)
	}
	if o := option(v, "eu-central-1"); o == nil || o.Denied != 0 {
		t.Errorf("a region with a failure that is not a refusal is not blocked: %+v", o)
	}

	// Save a choice: tidied, and it becomes what scans read.
	code, st := post(t, h, "regions", regionsReq{Regions: []string{"eu-west-1", " EU-WEST-1", "eu-central-1"}})
	if code != http.StatusOK || st.RegionsFrom != "saved choice" || len(st.Regions) != 2 || st.Regions[0] != "eu-central-1" || st.Regions[1] != "eu-west-1" {
		t.Fatalf("save: %d %v from %q", code, st.Regions, st.RegionsFrom)
	}
	for _, a := range st.Accounts {
		if a.ID == "111111111111" && (a.Cache == nil || !a.Cache.Stale || !a.Cache.RegionsChanged) {
			t.Errorf("a changed region list must mark the cached account for a rescan: %+v", a.Cache)
		}
	}
	if v := getRegions(t, h); len(v.Saved) != 2 || v.EffectiveFrom != "saved choice" {
		t.Errorf("after save: %+v", v)
	}

	var scanned []string
	m.Scan = func(_ context.Context, st *auth.State, _ runscan.Options) (string, error) {
		scanned = st.Regions
		return "scan-1", nil
	}
	post(t, h, "scan", struct{}{})
	waitFor(t, "scan", func() bool { return get(t, h).Scan.ScanID == "scan-1" })
	if len(scanned) != 2 {
		t.Errorf("the scan should get the saved regions: %v", scanned)
	}

	// An empty list goes back to every enabled region.
	if code, st := post(t, h, "regions", regionsReq{Regions: []string{}}); code != http.StatusOK || st.RegionsFrom != "all enabled regions" || len(st.Regions) != 0 {
		t.Errorf("clear: %d %v %q", code, st.Regions, st.RegionsFrom)
	}
	for _, a := range get(t, h).Accounts {
		if a.ID == "111111111111" && a.Cache.Stale {
			t.Errorf("back to the regions it was read with: not stale: %+v", a.Cache)
		}
	}
}

func TestSaveRegionsRefusesBadNames(t *testing.T) {
	_, h := signedIn(t)
	for _, bad := range [][]string{{"eu-west-1", "not a region"}, {"../etc"}, {"EU_WEST_1"}} {
		if code, _ := post(t, h, "regions", regionsReq{Regions: bad}); code != http.StatusBadRequest {
			t.Errorf("%v: %d, want 400", bad, code)
		}
	}
	many := make([]string, maxRegions+1)
	for i := range many {
		many[i] = "eu-west-1"
	}
	if code, _ := post(t, h, "regions", regionsReq{Regions: many}); code != http.StatusBadRequest {
		t.Errorf("too many: %d", code)
	}
	if code, _ := post(t, h, "regions", map[string]any{"regions": []string{"eu-west-1"}, "extra": 1}); code != http.StatusBadRequest {
		t.Errorf("unknown field: %d", code)
	}
	if get(t, h).RegionsFrom != "all enabled regions" {
		t.Error("a refused save must not change the choice")
	}
}

// When the account cannot be asked, the picker falls back to the last scan,
// then to a built-in list, and says why.
func TestRegionsFallBackWhenAccountCannotBeAsked(t *testing.T) {
	m, h := signedIn(t)
	m.ListRegions = func(context.Context, *auth.State, auth.Account, string) ([]string, error) {
		return nil, errors.New("AccessDenied: not allowed")
	}
	v := getRegions(t, h)
	if v.OptionsFrom != "built-in list" || v.Error == "" || option(v, "eu-west-1") == nil || option(v, "us-east-1") == nil {
		t.Fatalf("view: %+v", v)
	}
	frag := model.NewEstate("")
	frag.Regions = []string{"eu-west-1"}
	if err := (collect.FileCache{Dir: m.Paths.Cache}).Save(&collect.CachedAccount{Schema: model.SchemaVersion, Reads: collect.ReadsVersion, ID: "333333333333", Role: "SecurityAudit",
		ScannedAt: time.Now(), Status: model.StatusOK, Fragment: frag}); err != nil {
		t.Fatal(err)
	}
	if v := getRegions(t, h); v.OptionsFrom != "last scan" || len(v.Options) != 1 {
		t.Errorf("from the last scan: %+v", v)
	}
}

// A client file's regions win over the choice saved in the UI, and the view says so.
func TestClientFileRegionsWinOverSavedChoice(t *testing.T) {
	m, h := signedIn(t)
	m.ListRegions = func(context.Context, *auth.State, auth.Account, string) ([]string, error) {
		return []string{"eu-west-1", "eu-central-1"}, nil
	}
	post(t, h, "regions", regionsReq{Regions: []string{"eu-central-1"}})
	dir := filepath.Join(t.TempDir(), "clients")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	yaml := "client: acme\nauth:\n  sso: {start_url: https://my-org.awsapps.com/start, region: eu-west-1}\naccounts: []\npathsight:\n  regions: [eu-west-1]\n"
	if err := os.WriteFile(filepath.Join(dir, "acme.yaml"), []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WAYFINDER_HOME", filepath.Dir(dir))
	v := getRegions(t, h)
	if v.EffectiveFrom != "client file" || len(v.ClientFile) != 1 || len(v.Saved) != 1 || v.Saved[0] != "eu-central-1" || v.Effective[0] != "eu-west-1" {
		t.Errorf("view: %+v", v)
	}
}
