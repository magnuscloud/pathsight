package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/magnuscloud/pathsight/internal/azure"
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
