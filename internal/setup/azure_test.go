package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/magnuscloud/pathsight/internal/azure"
	"github.com/magnuscloud/pathsight/internal/snapshot"
)

func azCall(t *testing.T, h http.Handler, method, path string, body any) (int, AzureStatus) {
	t.Helper()
	b, _ := json.Marshal(body)
	r := httptest.NewRequest(method, Prefix+"azure/"+path, bytes.NewReader(b))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var st AzureStatus
	_ = json.Unmarshal(w.Body.Bytes(), &st)
	return w.Code, st
}

func TestAzureCLISignInPicksSubscriptionsAndStage(t *testing.T) {
	arm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			t.Errorf("Azure must only be read: %s %s", r.Method, r.URL)
		}
		switch {
		case r.URL.Path == "/subscriptions":
			w.Write([]byte(`{"value":[{"subscriptionId":"s1","displayName":"Sandbox","state":"Enabled","tenantId":"t1"},{"subscriptionId":"s2","displayName":"Prod","state":"Enabled","tenantId":"t1"}]}`))
		case strings.Contains(r.URL.Path, "/s1/"):
			w.Write([]byte(`{"value":[{"actions":["*/read"]}]}`))
		default:
			w.Write([]byte(`{"value":[{"actions":["*"]}]}`))
		}
	}))
	defer arm.Close()
	m := newManager(t)
	c := azure.NewClient(m.Paths.Home)
	c.EP = azure.Endpoints{Login: arm.URL, ARM: arm.URL}
	c.AZ = func(_ context.Context, args ...string) ([]byte, error) {
		if args[1] == "show" {
			return []byte(`{"tenantId":"t1","user":{"name":"me@example.com"}}`), nil
		}
		return []byte(`{"accessToken":"x","expiresOn":"2999-01-01 00:00:00.000000"}`), nil
	}
	m.Azure = c
	h := m.Handler()

	if _, st := azCall(t, h, "GET", "status", nil); st.SignedIn {
		t.Fatal("should start signed out")
	}
	code, st := azCall(t, h, "POST", "login/cli", struct{}{})
	if code != 200 || !st.SignedIn || len(st.Subscriptions) != 2 || st.Selected != 1 {
		t.Fatalf("cli sign-in: %d %+v", code, st)
	}
	// Choose the second one too and pin its stage; a bad stage is refused.
	code, st = azCall(t, h, "POST", "subscriptions", map[string]any{"subscriptions": []map[string]any{{"id": "s2", "selected": true, "stage": "prod"}}})
	if code != 200 || st.Selected != 2 {
		t.Fatalf("save: %d %+v", code, st)
	}
	if code, _ := azCall(t, h, "POST", "subscriptions", map[string]any{"subscriptions": []map[string]any{{"id": "s2", "selected": true, "stage": "banana"}}}); code != 400 {
		t.Errorf("bad stage: %d", code)
	}
	if code, _ := azCall(t, h, "POST", "subscriptions", map[string]any{"subscriptions": []map[string]any{{"id": "nope", "selected": true}}}); code != 400 {
		t.Errorf("unknown subscription: %d", code)
	}
	// Refresh keeps the choices.
	_, st = azCall(t, h, "POST", "refresh", struct{}{})
	var prod *azure.Choice
	for i := range st.Subscriptions {
		if st.Subscriptions[i].ID == "s2" {
			prod = &st.Subscriptions[i]
		}
	}
	if prod == nil || prod.Stage != "prod" || !prod.Selected {
		t.Errorf("refresh lost choices: %+v", st.Subscriptions)
	}
	if _, st = azCall(t, h, "POST", "logout", struct{}{}); st.SignedIn {
		t.Error("logout")
	}
}

// Scan from Connect Azure: the real collector against a fake ARM that only
// answers GET, the result cached per subscription and saved as a snapshot.
func TestAzureScanFromConnectPage(t *testing.T) {
	const s1 = "a1b2c3d4-0000-4000-8000-000000000011"
	arm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			t.Errorf("Azure must only be read: %s %s", r.Method, r.URL)
		}
		switch {
		case r.URL.Path == "/subscriptions":
			w.Write([]byte(`{"value":[{"subscriptionId":"` + s1 + `","displayName":"Sandbox","state":"Enabled","tenantId":"t1"}]}`))
		case strings.HasSuffix(r.URL.Path, "/permissions"):
			w.Write([]byte(`{"value":[{"actions":["*/read"]}]}`))
		case strings.HasSuffix(r.URL.Path, "/virtualNetworks"):
			w.Write([]byte(`{"value":[{"id":"/subscriptions/` + s1 + `/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet-hub","name":"vnet-hub","location":"centralindia","properties":{"addressSpace":{"addressPrefixes":["10.0.0.0/16"]}}}]}`))
		default:
			w.Write([]byte(`{"value":[]}`))
		}
	}))
	defer arm.Close()
	m := newManager(t)
	c := azure.NewClient(m.Paths.Home)
	c.EP = azure.Endpoints{Login: arm.URL, ARM: arm.URL}
	c.AZ = func(_ context.Context, args ...string) ([]byte, error) {
		if args[1] == "show" {
			return []byte(`{"tenantId":"t1","user":{"name":"me@example.com"}}`), nil
		}
		return []byte(`{"accessToken":"x","expiresOn":"2999-01-01 00:00:00.000000"}`), nil
	}
	m.Azure = c
	h := m.Handler()
	if code, st := azCall(t, h, "POST", "login/cli", struct{}{}); code != 200 || st.Selected != 1 {
		t.Fatalf("sign-in: %d %+v", code, st)
	}
	if code, _ := azCall(t, h, "POST", "scan", nil); code != http.StatusAccepted {
		t.Fatalf("scan: %d", code)
	}
	var st AzureStatus
	for i := 0; i < 200; i++ {
		_, st = azCall(t, h, "GET", "status", nil)
		if !st.Scan.Running {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if st.Scan.Running || st.Scan.Error != "" || st.Scan.ScanID == "" || st.Scan.Done != 1 {
		t.Fatalf("scan job: %+v", st.Scan)
	}
	if cv, ok := st.Cache[s1]; !ok || cv.Status != "ok" {
		t.Errorf("cache: %+v", st.Cache)
	}
	e, err := snapshot.NewStore(m.Paths).Load(st.Scan.ScanID)
	if err != nil || e.Provider != "azure" || len(e.VPCs) != 1 || e.VPCs[0].Region != "centralindia" {
		t.Fatalf("snapshot: %v %+v", err, e)
	}
}
