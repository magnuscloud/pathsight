package azure

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func jwt(claims map[string]string) string {
	b, _ := json.Marshal(claims)
	return "h." + base64.RawURLEncoding.EncodeToString(b) + ".s"
}

type fake struct {
	polls   atomic.Int32
	refresh atomic.Int32
	arm     map[string]string // path prefix -> json
}

func (f *fake) server(t *testing.T) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/organizations/oauth2/v2.0/devicecode", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("client_id") != ClientID || !strings.Contains(r.Form.Get("scope"), "management.azure.com") {
			t.Errorf("bad device request: %v", r.Form)
		}
		w.Write([]byte(`{"device_code":"DC","user_code":"ABCD-1234","verification_uri":"https://microsoft.com/devicelogin","expires_in":900,"interval":1}`))
	})
	tok := func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		switch r.Form.Get("grant_type") {
		case "refresh_token":
			f.refresh.Add(1)
			if r.Form.Get("refresh_token") != "RT" {
				w.WriteHeader(400)
				w.Write([]byte(`{"error":"invalid_grant","error_description":"gone\r\ntrace"}`))
				return
			}
			w.Write([]byte(`{"access_token":"AT-` + strings.Split(r.URL.Path, "/")[1] + `","expires_in":3600}`))
		default:
			if f.polls.Add(1) < 2 {
				w.WriteHeader(400)
				w.Write([]byte(`{"error":"authorization_pending"}`))
				return
			}
			w.Write([]byte(`{"access_token":"AT","refresh_token":"RT","expires_in":3600,"id_token":"` + jwt(map[string]string{"tid": "home-tenant", "preferred_username": "me@example.com"}) + `"}`))
		}
	}
	mux.HandleFunc("/organizations/oauth2/v2.0/token", tok)
	mux.HandleFunc("/home-tenant/oauth2/v2.0/token", tok)
	mux.HandleFunc("/other-tenant/oauth2/v2.0/token", tok)
	mux.HandleFunc("/subscriptions", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer AT") {
			t.Errorf("bad ARM call %s %q", r.Method, r.Header.Get("Authorization"))
		}
		w.Write([]byte(`{"value":[
		 {"subscriptionId":"bbb","displayName":"Sandbox","state":"Enabled","tenantId":"home-tenant"},
		 {"subscriptionId":"aaa","displayName":"Prod","state":"Enabled","tenantId":"other-tenant"},
		 {"subscriptionId":"ccc","displayName":"Old","state":"Disabled","tenantId":"home-tenant"}]}`))
	})
	mux.HandleFunc("/subscriptions/", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/bbb/"):
			w.Write([]byte(`{"value":[{"actions":["*/read"],"notActions":[]}]}`))
		case strings.Contains(r.URL.Path, "/aaa/"):
			w.Write([]byte(`{"value":[{"actions":["*"],"notActions":["Microsoft.Authorization/*/Delete"]}]}`))
		default:
			w.WriteHeader(403)
			w.Write([]byte(`{"error":{"code":"AuthorizationFailed","message":"no\nmore"}}`))
		}
	})
	return httptest.NewServer(mux)
}

func newClient(t *testing.T, srv *httptest.Server) *Client {
	c := NewClient(t.TempDir())
	c.EP = Endpoints{Login: srv.URL, ARM: srv.URL}
	return c
}

func TestDeviceSignInThenSubscriptions(t *testing.T) {
	f := &fake{}
	srv := f.server(t)
	defer srv.Close()
	c := newClient(t, srv)
	ctx := context.Background()

	d, err := c.Start(ctx, "")
	if err != nil || d.UserCode != "ABCD-1234" {
		t.Fatalf("start: %v %+v", err, d)
	}
	d.Interval = time.Millisecond
	if err := c.Wait(ctx, d); err != nil {
		t.Fatal(err)
	}
	if u, ten := c.SignedIn(); u != "me@example.com" || ten != "home-tenant" {
		t.Errorf("signed in as %q %q", u, ten)
	}
	if fi, err := os.Stat(c.tokenFile()); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("token file must be 0600: %v %v", fi, err)
	}

	subs, err := c.Subscriptions(ctx)
	if err != nil || len(subs) != 3 {
		t.Fatalf("subs: %v %+v", err, subs)
	}
	by := map[string]Subscription{}
	for _, s := range subs {
		by[s.ID] = s
	}
	if by["bbb"].Access != AccessReadOnly || by["aaa"].Access != AccessCanChange || by["ccc"].Access != AccessUnknown {
		t.Errorf("access: %+v", by)
	}
	if subs[0].Name != "Old" { // sorted by name
		t.Errorf("order: %+v", subs)
	}
	// A different tenant gets its own token from the refresh token.
	if tok, err := c.Token(ctx, "other-tenant"); err != nil || tok != "AT-other-tenant" {
		t.Errorf("other tenant token: %q %v", tok, err)
	}

	st := &State{}
	st.Merge(subs)
	sel := map[string]bool{}
	for _, ch := range st.Subscriptions {
		sel[ch.ID] = ch.Selected
	}
	if !sel["bbb"] || sel["aaa"] || sel["ccc"] {
		t.Errorf("only the enabled read-only subscription starts selected: %v", sel)
	}
	st.Subscriptions[0].Stage = "prod"
	st.Merge(subs[:2]) // "Old" disappeared; choices of the rest are kept
	if len(st.Subscriptions) != 2 || st.Subscriptions[0].Stage != "prod" {
		t.Errorf("merge: %+v", st.Subscriptions)
	}
	if err := c.SaveState(st); err != nil {
		t.Fatal(err)
	}
	if back, _ := c.LoadState(); len(back.Subscriptions) != 2 {
		t.Error("state did not round-trip")
	}
}

func TestExpiredRefreshTokenMeansSignInAgain(t *testing.T) {
	f := &fake{}
	srv := f.server(t)
	defer srv.Close()
	c := newClient(t, srv)
	if err := c.save(stored{Tenant: "home-tenant", RefreshToken: "OLD"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Token(context.Background(), ""); err == nil || !strings.Contains(err.Error(), "not signed in") || strings.Contains(err.Error(), "trace") {
		t.Errorf("want a one-line sign-in-again error, got %v", err)
	}
	if err := c.Logout(); err != nil {
		t.Fatal(err)
	}
	if u, _ := c.SignedIn(); u != "" {
		t.Error("logout should forget the sign-in")
	}
}

func TestBorrowAzureCLIToken(t *testing.T) {
	c := NewClient(t.TempDir())
	var calls [][]string
	c.AZ = func(_ context.Context, args ...string) ([]byte, error) {
		calls = append(calls, args)
		if args[1] == "show" {
			return []byte(`{"tenantId":"t1","user":{"name":"me@example.com"}}`), nil
		}
		return []byte(`{"accessToken":"CLI-TOKEN","expiresOn":"2999-01-01 00:00:00.000000"}`), nil
	}
	if err := c.SignInWithCLI(context.Background()); err != nil {
		t.Fatal(err)
	}
	if u, ten := c.SignedIn(); u != "me@example.com" || ten != "t1" {
		t.Errorf("%q %q", u, ten)
	}
	b, _ := os.ReadFile(c.tokenFile())
	if strings.Contains(string(b), "CLI-TOKEN") {
		t.Error("a borrowed CLI token must never be written to disk")
	}
	for i := 0; i < 2; i++ {
		if tok, err := c.Token(context.Background(), "t1"); err != nil || tok != "CLI-TOKEN" {
			t.Fatalf("%q %v", tok, err)
		}
	}
	if len(calls) != 2 { // show + one get-access-token (second use was cached)
		t.Errorf("calls: %v", calls)
	}
}

func TestOnlyReadOnlyAZCommands(t *testing.T) {
	for _, args := range [][]string{{"group", "delete"}, {"account", "set"}, {"vm", "create"}, {"account"}} {
		if _, err := runAZ(context.Background(), args...); err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Errorf("%v: want refusal, got %v", args, err)
		}
	}
}

func TestClassify(t *testing.T) {
	cases := []struct {
		p    []Permission
		want string
	}{
		{nil, AccessUnknown},
		{[]Permission{{Actions: []string{"*/read"}}}, AccessReadOnly},
		{[]Permission{{Actions: []string{"Microsoft.Network/*/read", "Microsoft.Compute/*/read"}}}, AccessReadOnly},
		{[]Permission{{Actions: []string{"Microsoft.Network/*"}}}, AccessCanChange},
		{[]Permission{{Actions: []string{"*/read"}}, {Actions: []string{"*"}}}, AccessCanChange},
	}
	for _, c := range cases {
		if got := Classify(c.p); got != c.want {
			t.Errorf("%v: %s want %s", c.p, got, c.want)
		}
	}
}
