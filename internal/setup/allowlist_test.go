package setup

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

// A client file's allowlist limits Connect AWS to the named accounts, and the
// regions in the same file are shown as the ones a scan reads.
func TestClientFileAllowlistLimitsConnect(t *testing.T) {
	m := newManager(t)
	dir := filepath.Join(t.TempDir(), "clients")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	yaml := "client: acme\nauth:\n  sso: {start_url: https://my-org.awsapps.com/start, region: eu-west-1}\n" +
		"accounts: []\npathsight:\n  regions: [eu-west-1]\n  accounts: [\"222222222222\"]\n"
	if err := os.WriteFile(filepath.Join(dir, "acme.yaml"), []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WAYFINDER_HOME", filepath.Dir(dir))
	h := m.Handler()
	post(t, h, "login", loginReq{StartURL: "https://my-org.awsapps.com/start", Region: "eu-west-1"})
	waitFor(t, "accounts after approval", func() bool { return len(get(t, h).Accounts) > 0 })
	st := get(t, h)
	if !st.Allowlist || len(st.Accounts) != 1 || st.Accounts[0].ID != "222222222222" {
		t.Fatalf("only the allowlisted account should be offered: %+v", st.Accounts)
	}
	if !st.Accounts[0].Selected {
		t.Error("the allowlisted account should be pre-ticked")
	}
	if len(st.Regions) != 1 || st.Regions[0] != "eu-west-1" || st.RegionsFrom != "client file" {
		t.Errorf("regions: %v from %q", st.Regions, st.RegionsFrom)
	}
	code, _ := post(t, h, "accounts", map[string]any{"accounts": []map[string]any{{"id": "333333333333", "role": "ReadOnly", "selected": true}}})
	if code != http.StatusBadRequest {
		t.Errorf("selecting an account off the allowlist must be refused: %d", code)
	}
}
