package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sso"
	ssotypes "github.com/aws/aws-sdk-go-v2/service/sso/types"
	"github.com/aws/aws-sdk-go-v2/service/ssooidc"

	"github.com/magnuscloud/pathsight/internal/auth"
	"github.com/magnuscloud/pathsight/internal/collect"
	"github.com/magnuscloud/pathsight/internal/runscan"
)

type fakeOIDC struct{}

func (fakeOIDC) RegisterClient(context.Context, *ssooidc.RegisterClientInput, ...func(*ssooidc.Options)) (*ssooidc.RegisterClientOutput, error) {
	return &ssooidc.RegisterClientOutput{ClientId: aws.String("cid"), ClientSecret: aws.String("sec"), ClientSecretExpiresAt: time.Now().Add(24 * time.Hour).Unix()}, nil
}
func (fakeOIDC) StartDeviceAuthorization(context.Context, *ssooidc.StartDeviceAuthorizationInput, ...func(*ssooidc.Options)) (*ssooidc.StartDeviceAuthorizationOutput, error) {
	return &ssooidc.StartDeviceAuthorizationOutput{DeviceCode: aws.String("dc"), UserCode: aws.String("ABCD-1234"), VerificationUri: aws.String("https://device.sso.eu-west-1.amazonaws.com/"),
		VerificationUriComplete: aws.String("https://device.sso.eu-west-1.amazonaws.com/?user_code=ABCD-1234"), ExpiresIn: 600, Interval: 1}, nil
}
func (fakeOIDC) CreateToken(context.Context, *ssooidc.CreateTokenInput, ...func(*ssooidc.Options)) (*ssooidc.CreateTokenOutput, error) {
	return &ssooidc.CreateTokenOutput{AccessToken: aws.String("tok"), ExpiresIn: 3600, RefreshToken: aws.String("rt")}, nil
}

type fakeSSO struct{}

var roles = map[string][]string{
	"111111111111": {"AdministratorAccess", "ReadOnlyAccess"},
	"222222222222": {"AdministratorAccess"},
	"333333333333": {"SecurityAudit"},
}

func (fakeSSO) ListAccounts(context.Context, *sso.ListAccountsInput, ...func(*sso.Options)) (*sso.ListAccountsOutput, error) {
	return &sso.ListAccountsOutput{AccountList: []ssotypes.AccountInfo{
		{AccountId: aws.String("111111111111"), AccountName: aws.String("net-hub")},
		{AccountId: aws.String("222222222222"), AccountName: aws.String("dev")},
		{AccountId: aws.String("333333333333"), AccountName: aws.String("audit")}}}, nil
}
func (fakeSSO) ListAccountRoles(_ context.Context, in *sso.ListAccountRolesInput, _ ...func(*sso.Options)) (*sso.ListAccountRolesOutput, error) {
	var out []ssotypes.RoleInfo
	for _, r := range roles[aws.ToString(in.AccountId)] {
		out = append(out, ssotypes.RoleInfo{RoleName: aws.String(r)})
	}
	return &sso.ListAccountRolesOutput{RoleList: out}, nil
}
func (fakeSSO) GetRoleCredentials(context.Context, *sso.GetRoleCredentialsInput, ...func(*sso.Options)) (*sso.GetRoleCredentialsOutput, error) {
	return &sso.GetRoleCredentialsOutput{}, nil
}

type fakeFactory struct{ auth.SDK }

func (fakeFactory) OIDC(string) auth.OIDCAPI { return fakeOIDC{} }
func (fakeFactory) SSO(string) auth.SSOAPI   { return fakeSSO{} }

func newManager(t *testing.T) *Manager {
	t.Helper()
	t.Setenv("WAYFINDER_HOME", t.TempDir()) // no client files
	t.Setenv("HOME", t.TempDir())
	dir := t.TempDir()
	paths := auth.PathsIn(dir)
	a := &auth.Auth{API: fakeFactory{}, CacheFile: filepath.Join(dir, "token.json"),
		Sleep: func(context.Context, time.Duration) error { return nil }}
	return &Manager{Paths: paths, Auth: a, API: fakeFactory{}}
}

func post(t *testing.T, h http.Handler, path string, body any) (int, Status) {
	t.Helper()
	b, _ := json.Marshal(body)
	r := httptest.NewRequest("POST", Prefix+path, bytes.NewReader(b))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var st Status
	_ = json.Unmarshal(w.Body.Bytes(), &st)
	return w.Code, st
}

func get(t *testing.T, h http.Handler) Status {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", Prefix+"status", nil))
	var st Status
	if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	return st
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestSignInListsAccountsAndRolesAndPicksReadOnly(t *testing.T) {
	m := newManager(t)
	h := m.Handler()
	if st := get(t, h); st.SignIn != "none" || len(st.Accounts) != 0 {
		t.Fatalf("fresh state: %+v", st)
	}
	code, st := post(t, h, "login", loginReq{StartURL: "https://my-org.awsapps.com/start", Region: "eu-west-1"})
	if code != http.StatusAccepted || st.Login.UserCode != "ABCD-1234" || st.Login.URL == "" {
		t.Fatalf("login start: %d %+v", code, st.Login)
	}
	waitFor(t, "accounts after approval", func() bool { return len(get(t, h).Accounts) == 3 })
	st = get(t, h)
	if st.SignIn != "valid" || st.Login.Active || st.Login.Error != "" {
		t.Errorf("after sign-in: %+v", st)
	}
	by := map[string]AccountView{}
	for _, a := range st.Accounts {
		by[a.ID] = a
	}
	hub := by["111111111111"]
	if hub.Role != "ReadOnlyAccess" || !hub.Selected || !hub.ReadOnly || len(hub.Roles) != 2 {
		t.Errorf("hub should default to its read-only role: %+v", hub)
	}
	if dev := by["222222222222"]; dev.Selected || dev.Role == "" || dev.ReadOnly || dev.Recommended != "" {
		t.Errorf("an account with only an admin role must not be selected by default: %+v", dev)
	}
	if audit := by["333333333333"]; !audit.Selected || audit.Role != "SecurityAudit" {
		t.Errorf("SecurityAudit counts as read-only: %+v", audit)
	}
	if st.Selected != 2 {
		t.Errorf("selected = %d, want 2", st.Selected)
	}

	// The person overrides: pick the admin role for dev on purpose, and drop audit.
	code, st = post(t, h, "accounts", map[string]any{"accounts": []map[string]any{{"id": "222222222222", "role": "AdministratorAccess", "selected": true}, {"id": "333333333333", "role": "SecurityAudit", "selected": false}}})
	if code != 200 {
		t.Fatalf("save: %d", code)
	}
	for _, a := range st.Accounts {
		if a.ID == "222222222222" && (!a.Selected || a.ReadOnly) {
			t.Errorf("explicit choice of a non-read-only role must stick (and be flagged): %+v", a)
		}
		if a.ID == "333333333333" && a.Selected {
			t.Error("deselected account stayed selected")
		}
	}
	// A role the account does not have is refused.
	if code, _ := post(t, h, "accounts", map[string]any{"accounts": []map[string]any{{"id": "333333333333", "role": "AdministratorAccess", "selected": true}}}); code != http.StatusBadRequest {
		t.Errorf("unknown role: got %d", code)
	}
	// Stage override: set, then clear; an unknown stage is refused.
	stageOf := func(st Status, id string) AccountView {
		for _, a := range st.Accounts {
			if a.ID == id {
				return a
			}
		}
		return AccountView{}
	}
	code, st = post(t, h, "accounts", map[string]any{"accounts": []map[string]any{{"id": "333333333333", "role": "SecurityAudit", "selected": true, "stage": "prod"}}})
	if code != 200 || stageOf(st, "333333333333").Stage != "prod" {
		t.Errorf("stage override: %d %+v", code, stageOf(st, "333333333333"))
	}
	if code, _ := post(t, h, "accounts", map[string]any{"accounts": []map[string]any{{"id": "333333333333", "role": "SecurityAudit", "selected": true, "stage": "banana"}}}); code != http.StatusBadRequest {
		t.Errorf("bad stage: got %d", code)
	}
	code, st = post(t, h, "accounts", map[string]any{"accounts": []map[string]any{{"id": "333333333333", "role": "SecurityAudit", "selected": true, "stage": "auto"}}})
	if code != 200 || stageOf(st, "333333333333").StagePinned {
		t.Errorf("stage clear: %d %+v", code, stageOf(st, "333333333333"))
	}
}

func TestScanRunsWithSavedChoicesAndReportsProgress(t *testing.T) {
	m := newManager(t)
	h := m.Handler()
	post(t, h, "login", loginReq{StartURL: "https://my-org.awsapps.com/start", Region: "eu-west-1"})
	waitFor(t, "accounts", func() bool { return len(get(t, h).Accounts) == 3 })

	release := make(chan struct{})
	var gotAccounts []string
	m.Scan = func(ctx context.Context, st *auth.State, o runscan.Options) (string, error) {
		p := o.Progress
		for _, a := range st.Accounts {
			if !a.Skip {
				gotAccounts = append(gotAccounts, a.ID+":"+a.Role)
			}
		}
		p(collect.Progress{Done: 1, Total: 2, Account: "net-hub"})
		<-release
		return "scan-1", nil
	}
	if code, _ := post(t, h, "scan", struct{}{}); code != http.StatusAccepted {
		t.Fatalf("scan start: %d", code)
	}
	if code, _ := post(t, h, "scan", struct{}{}); code != http.StatusConflict {
		t.Errorf("second scan while running: %d, want 409", code)
	}
	waitFor(t, "progress", func() bool { return get(t, h).Scan.Done == 1 })
	close(release)
	waitFor(t, "scan to finish", func() bool { s := get(t, h).Scan; return !s.Running && s.ScanID == "scan-1" })
	sort.Strings(gotAccounts)
	if len(gotAccounts) != 2 || gotAccounts[0] != "111111111111:ReadOnlyAccess" || gotAccounts[1] != "333333333333:SecurityAudit" {
		t.Errorf("scan got %v", gotAccounts)
	}
}

func TestLoginErrorsAreShownAndBadInputRefused(t *testing.T) {
	m := newManager(t)
	h := m.Handler()
	if code, _ := post(t, h, "login", loginReq{StartURL: "http://insecure", Region: "eu-west-1"}); code != http.StatusBadRequest {
		t.Errorf("non-https start URL: %d", code)
	}
	if code, _ := post(t, h, "login", loginReq{StartURL: "https://x.awsapps.com/start", Region: "mars"}); code != http.StatusBadRequest {
		t.Errorf("bad region: %d", code)
	}
	r := httptest.NewRequest("POST", Prefix+"login", bytes.NewReader([]byte(`{"startUrl":"https://x.awsapps.com/start","region":"eu-west-1","extra":1}`)))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusBadRequest {
		t.Errorf("unknown JSON field: %d", w.Code)
	}
	if code, _ := post(t, h, "refresh", struct{}{}); code != http.StatusConflict {
		t.Errorf("refresh while signed out: %d, want 409", code)
	}
}

func TestLooksReadOnly(t *testing.T) {
	for role, want := range map[string]bool{"ReadOnlyAccess": true, "ViewOnlyAccess": true, "SecurityAudit": true, "NetworkViewer": true, "Read-Only": true,
		"AdministratorAccess": false, "PowerUserAccess": false, "ReadWriteAdmin": false, "DeveloperAccess": false, "": false} {
		if got := auth.LooksReadOnly(role); got != want {
			t.Errorf("LooksReadOnly(%q) = %v, want %v", role, got, want)
		}
	}
}

func TestStatusShowsPerAccountScanResultAndScanOptionsReachTheScanner(t *testing.T) {
	m := newManager(t)
	h := m.Handler()
	post(t, h, "login", loginReq{StartURL: "https://my-org.awsapps.com/start", Region: "eu-west-1"})
	waitFor(t, "accounts", func() bool { return len(get(t, h).Accounts) == 3 })

	fc := collect.FileCache{Dir: m.Paths.Cache}
	now := time.Now().UTC()
	for _, e := range []collect.CachedAccount{
		{ID: "111111111111", Name: "net-hub", Role: "ReadOnlyAccess", Status: "ok", ScannedAt: now.Add(-3 * time.Hour)},
		{ID: "333333333333", Name: "audit", Role: "OldRole", Status: "partial", Skips: 2, Error: "ec2:DescribeVpcs denied", ScannedAt: now},
	} {
		e.Schema, e.Reads = 1, collect.ReadsVersion
		if err := fc.Save(&e); err != nil {
			t.Fatal(err)
		}
	}
	by := map[string]AccountView{}
	for _, a := range get(t, h).Accounts {
		by[a.ID] = a
	}
	if c := by["111111111111"].Cache; c == nil || c.Status != "ok" || c.Stale {
		t.Errorf("hub cache: %+v", c)
	}
	if c := by["333333333333"].Cache; c == nil || c.Status != "partial" || c.Skips != 2 || !c.Stale {
		t.Errorf("audit cache (role changed since): %+v", c)
	}
	if by["222222222222"].Cache != nil {
		t.Error("an account never scanned has no cache entry")
	}

	var got runscan.Options
	m.Scan = func(_ context.Context, _ *auth.State, o runscan.Options) (string, error) { got = o; return "s", nil }
	b, _ := json.Marshal(scanReq{Force: true, Only: []string{"111111111111"}, MaxAgeDays: 2})
	r := httptest.NewRequest("POST", Prefix+"scan", bytes.NewReader(b))
	h.ServeHTTP(httptest.NewRecorder(), r)
	waitFor(t, "scan to finish", func() bool { return !get(t, h).Scan.Running && get(t, h).Scan.ScanID == "s" })
	if !got.Force || len(got.Only) != 1 || got.MaxAge != 48*time.Hour {
		t.Errorf("scan options: %+v", got)
	}
}
