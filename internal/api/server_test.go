package api

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/magnuscloud/pathsight/internal/demo"
	"github.com/magnuscloud/pathsight/internal/model"
	"github.com/magnuscloud/pathsight/internal/report"
	"github.com/magnuscloud/pathsight/internal/snapshot"
	"github.com/magnuscloud/pathsight/internal/topology"
	"github.com/magnuscloud/pathsight/internal/trace"
)

type demoSource struct{ e *model.Estate }

func (d demoSource) Estate(string) (*model.Estate, string, error) { return d.e, "demo", nil }
func (d demoSource) Scans() ([]snapshot.Info, error)              { return nil, nil }

type emptySource struct{}

func (emptySource) Estate(string) (*model.Estate, string, error) {
	return nil, "", snapshot.ErrNotFound
}
func (emptySource) Scans() ([]snapshot.Info, error) { return nil, nil }

func do(h http.Handler, method, target, host string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, nil)
	r.Host = host
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func newTestServer(src Source) http.Handler {
	ui := fstest.MapFS{"index.html": {Data: []byte("<html>ui</html>")}}
	return New(src, ui, slog.New(slog.NewTextHandler(io.Discard, nil)), true).Handler()
}

func TestOnlyGETAndHEAD(t *testing.T) {
	h := newTestServer(demoSource{demo.Estate()})
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		if w := do(h, m, "/api/v1/estate", "127.0.0.1:9200"); w.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s: got %d, want 405", m, w.Code)
		}
	}
	if w := do(h, "GET", "/api/v1/estate", "127.0.0.1:9200"); w.Code != 200 {
		t.Errorf("GET: got %d", w.Code)
	}
}

func TestRefusesNonLoopbackHost(t *testing.T) {
	h := newTestServer(demoSource{demo.Estate()})
	for _, host := range []string{"evil.example.com", "evil.example.com:9200", "10.0.0.5:9200"} {
		if w := do(h, "GET", "/api/v1/estate", host); w.Code != http.StatusForbidden {
			t.Errorf("host %s: got %d, want 403 (DNS rebinding guard)", host, w.Code)
		}
	}
	for _, host := range []string{"localhost:9200", "127.0.0.1:9200", "[::1]:9200"} {
		if w := do(h, "GET", "/healthz", host); w.Code != 200 {
			t.Errorf("host %s: got %d, want 200", host, w.Code)
		}
	}
}

func TestSummaryAndEstate(t *testing.T) {
	h := newTestServer(demoSource{demo.Estate()})
	w := do(h, "GET", "/api/v1/summary", "localhost")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"transitGateways":2`) || !strings.Contains(w.Body.String(), `"hubs":["111111111111"]`) {
		t.Errorf("summary: %d %s", w.Code, w.Body.String())
	}
	if w.Header().Get("X-Scan-Id") != "demo" {
		t.Error("the response should say which scan it came from")
	}
}

func TestNoScanYetIsAHelpfulNotFound(t *testing.T) {
	h := newTestServer(emptySource{})
	w := do(h, "GET", "/api/v1/estate", "localhost")
	if w.Code != 404 || !strings.Contains(w.Body.String(), "pathsight scan") {
		t.Errorf("got %d %s", w.Code, w.Body.String())
	}
}

func TestUIFallsBackToAppShellAndUnknownAPIIs404(t *testing.T) {
	h := newTestServer(demoSource{demo.Estate()})
	if w := do(h, "GET", "/path-analyzer", "localhost"); w.Code != 200 || !strings.Contains(w.Body.String(), "ui") {
		t.Errorf("client route: %d %s", w.Code, w.Body.String())
	}
	if w := do(h, "GET", "/api/v1/nope", "localhost"); w.Code != 404 {
		t.Errorf("unknown API: %d", w.Code)
	}
}

func TestRedactQueryAndServerFlag(t *testing.T) {
	h := newTestServer(demoSource{demo.Estate()})
	plain := do(h, "GET", "/api/v1/summary", "localhost").Body.String()
	red := do(h, "GET", "/api/v1/summary?redact=1", "localhost").Body.String()
	if !strings.Contains(plain, "111111111111") || strings.Contains(red, "111111111111") || !strings.Contains(red, "ACCT-") {
		t.Errorf("?redact=1 should hide account ids:\n%s", red)
	}
	srv := New(demoSource{demo.Estate()}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), true)
	srv.Redact = true
	if body := do(srv.Handler(), "GET", "/api/v1/diagnostics", "localhost").Body.String(); strings.Contains(body, "111111111111") || strings.Contains(body, "net-hub") {
		t.Errorf("--redact must redact everything the server returns:\n%s", body)
	}
}

func setupServer() http.Handler {
	srv := New(demoSource{demo.Estate()}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), false)
	srv.Setup = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"ok":true}`)) })
	return srv.Handler()
}

func post(h http.Handler, path string, headers map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", path, strings.NewReader("{}"))
	r.Host = "127.0.0.1:9200"
	r.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// The Connect AWS API is the only thing that accepts POST, and only from this
// server's own page: a site open in the same browser must not be able to
// sign in, change roles or start a scan.
func TestSetupAPIGuards(t *testing.T) {
	h := setupServer()
	const p = "/api/v1/setup/scan"
	if w := post(h, p, nil); w.Code != http.StatusForbidden {
		t.Errorf("no X-PathSight header: %d, want 403", w.Code)
	}
	if w := post(h, p, map[string]string{"X-PathSight": "1", "Origin": "https://evil.example"}); w.Code != http.StatusForbidden {
		t.Errorf("cross-origin: %d, want 403", w.Code)
	}
	if w := post(h, p, map[string]string{"X-PathSight": "1", "Content-Type": "text/plain"}); w.Code != http.StatusUnsupportedMediaType {
		t.Errorf("non-JSON: %d, want 415", w.Code)
	}
	if w := post(h, p, map[string]string{"X-PathSight": "1", "Origin": "http://127.0.0.1:9200"}); w.Code != 200 {
		t.Errorf("same-origin UI call: %d, want 200", w.Code)
	}
	if w := post(h, "/api/v1/estate", map[string]string{"X-PathSight": "1"}); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST outside the setup API: %d, want 405", w.Code)
	}
	// No setup API at all in demo mode.
	if w := post(newTestServer(demoSource{demo.Estate()}), p, map[string]string{"X-PathSight": "1"}); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("demo mode POST: %d, want 405", w.Code)
	}
}

func TestRegionAndStageFilters(t *testing.T) {
	e := demo.Estate()
	h := newTestServer(demoSource{e})
	all := do(h, "GET", "/api/v1/estate", "localhost")
	one := do(h, "GET", "/api/v1/estate?stage=nonprod&region=eu-west-1", "localhost")
	if one.Code != 200 || one.Body.Len() >= all.Body.Len() {
		t.Errorf("filtered estate should be smaller: %d vs %d", one.Body.Len(), all.Body.Len())
	}
	f := do(h, "GET", "/api/v1/filters?stage=nonprod", "localhost")
	if f.Code != 200 || !strings.Contains(f.Body.String(), "eu-west-1") || !strings.Contains(f.Body.String(), "prod") {
		t.Errorf("filters: %d %s", f.Code, f.Body.String())
	}
}

func TestDNSAndHybridViews(t *testing.T) {
	h := newTestServer(demoSource{demo.Estate()})
	w := do(h, "GET", "/api/v1/dns/resolve?vpc=vpc-prod01&name=db01.corp.example.com&type=A", "localhost")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"verdict":"forwarded"`) {
		t.Errorf("resolve: %d %s", w.Code, w.Body.String())
	}
	if w := do(h, "GET", "/api/v1/dns/resolve?vpc=nope&name=x.example.com", "localhost"); w.Code != 400 {
		t.Errorf("unknown VPC: %d", w.Code)
	}
	if w := do(h, "GET", "/api/v1/dns/sources", "localhost"); w.Code != 200 || !strings.Contains(w.Body.String(), "vpc-prod01") {
		t.Errorf("sources: %d", w.Code)
	}
	if w := do(h, "GET", "/api/v1/hybrid", "localhost"); w.Code != 200 || !strings.Contains(w.Body.String(), `"tier":"high"`) {
		t.Errorf("hybrid: %d %s", w.Code, w.Body.String())
	}
}

func TestPathsAndFindings(t *testing.T) {
	h := newTestServer(demoSource{demo.Combined()})
	w := do(h, "GET", "/api/v1/paths/options", "localhost")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "cross-cloud") {
		t.Errorf("options: %d %s", w.Code, w.Body.String())
	}
	w = do(h, "GET", "/api/v1/paths/trace?from=10.201.10.5&to=10.20.0.10", "localhost")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"verdict":"reachable"`) || !strings.Contains(w.Body.String(), `"bypass":"azfw-hub"`) {
		t.Errorf("trace: %d %s", w.Code, w.Body.String())
	}
	w = do(h, "GET", "/api/v1/paths/trace?from=10.20.0.10&to=10.0.4.20&toSite=HQ", "localhost")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"verdict":"not-reachable"`) {
		t.Errorf("trace to HQ: %d %s", w.Code, w.Body.String())
	}
	if w := do(h, "GET", "/api/v1/paths/trace?from=nope&to=10.0.0.1", "localhost"); w.Code != 400 {
		t.Errorf("bad source: %d", w.Code)
	}
	w = do(h, "GET", "/api/v1/findings", "localhost")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"ruleset":"2026.12.1"`) || !strings.Contains(w.Body.String(), "F-001") {
		t.Errorf("findings: %d", w.Code)
	}
	// Redacted: the trace still works on the redacted ids the options give.
	w = do(h, "GET", "/api/v1/findings?redact=1", "localhost")
	if w.Code != 200 || strings.Contains(w.Body.String(), "vnet-prod") || strings.Contains(w.Body.String(), "Contoso") {
		t.Errorf("redacted findings leak names: %d", w.Code)
	}
}

func TestRedactedTraceRoundTrip(t *testing.T) {
	h := newTestServer(demoSource{demo.Combined()})
	w := do(h, "GET", "/api/v1/paths/options?redact=1", "localhost")
	var c trace.Choices
	if err := json.Unmarshal(w.Body.Bytes(), &c); err != nil || len(c.Presets) == 0 {
		t.Fatalf("options: %v %s", err, w.Body.String())
	}
	leaks := []string{"10.20.", "10.201.", "10.0.4", "vnet-prod", "prod-app", "Contoso", "Fabrikam", "azfw-hub", "Data centre"}
	for _, p := range c.Presets {
		q := url.Values{"redact": {"1"}}
		for k, v := range map[string]string{"from": p.From, "fromVpc": p.FromVPC, "fromSite": p.FromSite, "to": p.To, "toVpc": p.ToVPC, "toSite": p.ToSite} {
			if v != "" {
				q.Set(k, v)
			}
		}
		w := do(h, "GET", "/api/v1/paths/trace?"+q.Encode(), "localhost")
		if w.Code != 200 {
			t.Errorf("%s: %d %s", p.Label, w.Code, w.Body.String())
			continue
		}
		body := w.Body.String()
		for _, l := range leaks {
			if strings.Contains(body, l) {
				t.Errorf("%s: redacted trace leaks %q", p.Label, l)
			}
		}
	}
	// The cross-cloud preset still finds the bypass, under its placeholder.
	w = do(h, "GET", "/api/v1/paths/trace?redact=1&"+url.Values{"from": {c.Presets[0].From}, "fromVpc": {c.Presets[0].FromVPC}, "to": {c.Presets[0].To}, "toVpc": {c.Presets[0].ToVPC}}.Encode(), "localhost")
	if !strings.Contains(w.Body.String(), `"bypass":"NAME-`) {
		t.Errorf("redacted bypass: %s", w.Body.String())
	}
}

func TestTopologyGraph(t *testing.T) {
	h := newTestServer(demoSource{demo.Combined()})
	w := do(h, "GET", "/api/v1/topology/graph", "localhost")
	var m topology.Map
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil || w.Code != 200 {
		t.Fatalf("graph: %d %v", w.Code, err)
	}
	if len(m.Nodes) < 20 || len(m.Edges) < 20 || m.Overlay != nil {
		t.Errorf("graph has %d nodes, %d edges, overlay %v", len(m.Nodes), len(m.Edges), m.Overlay)
	}
	if strings.Contains(w.Body.String(), `"refs"`) {
		t.Error("node refs should stay on the server")
	}
	// The cross-cloud preset, redacted, still lands on the map.
	w = do(h, "GET", "/api/v1/paths/options?redact=1", "localhost")
	var c trace.Choices
	if err := json.Unmarshal(w.Body.Bytes(), &c); err != nil {
		t.Fatal(err)
	}
	p := c.Presets[0]
	q := url.Values{"redact": {"1"}, "label": {p.Label}, "from": {p.From}, "fromVpc": {p.FromVPC}, "to": {p.To}, "toVpc": {p.ToVPC}}
	w = do(h, "GET", "/api/v1/topology/graph?"+q.Encode(), "localhost")
	m = topology.Map{}
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil || w.Code != 200 || m.Overlay == nil {
		t.Fatalf("redacted overlay: %d %v %s", w.Code, err, w.Body.String())
	}
	if len(m.Overlay.Forward.Nodes) < 8 || !m.Overlay.Asymmetric {
		t.Errorf("overlay %+v", m.Overlay)
	}
	for _, l := range []string{"10.20.", "10.201.", "vnet-prod", "prod-app", "Contoso", "Fabrikam", "azfw-hub", "Data centre", "hub-tgw"} {
		if strings.Contains(w.Body.String(), l) {
			t.Errorf("redacted map leaks %q", l)
		}
	}
	if w := do(h, "GET", "/api/v1/topology/graph?from=nope&to=10.0.0.1", "localhost"); w.Code != 400 {
		t.Errorf("bad source: %d", w.Code)
	}
}

type twoScans struct{ cur, old *model.Estate }

func (s twoScans) Estate(id string) (*model.Estate, string, error) {
	switch id {
	case "", "now":
		return s.cur, "now", nil
	case "old":
		return s.old, "old", nil
	}
	return nil, "", snapshot.ErrNotFound
}
func (twoScans) Scans() ([]snapshot.Info, error) { return nil, nil }

func TestReportAndCompare(t *testing.T) {
	cur := demo.Combined()
	h := newTestServer(twoScans{cur, demo.Earlier(cur)})
	w := do(h, "GET", "/api/v1/report", "localhost")
	var r report.Report
	if err := json.Unmarshal(w.Body.Bytes(), &r); err != nil || w.Code != 200 || !strings.Contains(r.Markdown, "## 1. Summary") {
		t.Fatalf("report: %d %v", w.Code, err)
	}
	w = do(h, "GET", "/api/v1/report?redact=1", "localhost")
	for _, l := range []string{"vnet-prod", "prod-app", "Contoso", "Fabrikam", "10.20.", "Data centre"} {
		if strings.Contains(w.Body.String(), l) {
			t.Errorf("redacted report leaks %q", l)
		}
	}
	w = do(h, "GET", "/api/v1/report/compare?base=old", "localhost")
	var d report.Diff
	if err := json.Unmarshal(w.Body.Bytes(), &d); err != nil || w.Code != 200 || len(d.New) == 0 || len(d.Resolved) == 0 || len(d.NowScanned) != 2 {
		t.Fatalf("compare: %d %v %+v", w.Code, err, d)
	}
	if d.Base.ID != "old" || d.Current.ID != "now" {
		t.Errorf("ids %s %s", d.Base.ID, d.Current.ID)
	}
	w = do(h, "GET", "/api/v1/report/compare?base=old&redact=1", "localhost")
	for _, l := range []string{"shared-services", "dev-spoke", "Contoso"} {
		if strings.Contains(w.Body.String(), l) {
			t.Errorf("redacted compare leaks %q", l)
		}
	}
	if w := do(h, "GET", "/api/v1/report/compare", "localhost"); w.Code != 400 {
		t.Errorf("no base: %d", w.Code)
	}
	if w := do(h, "GET", "/api/v1/report/compare?base=gone", "localhost"); w.Code != 404 {
		t.Errorf("unknown base: %d", w.Code)
	}
}

func TestEstateNeverSendsNullLists(t *testing.T) {
	h := newTestServer(demoSource{&model.Estate{Name: "empty"}})
	w := do(h, "GET", "/api/v1/estate", "localhost")
	if w.Code != 200 || strings.Contains(w.Body.String(), `"accounts":null`) || strings.Contains(w.Body.String(), `"regions":null`) {
		t.Errorf("estate with no lists: %d %s", w.Code, w.Body.String())
	}
}

func TestTraceFromInstanceWithPort(t *testing.T) {
	h := newTestServer(demoSource{demo.Estate()})
	w := do(h, "GET", "/api/v1/paths/trace?fromInstance=i-0app000000000001&toInstance=i-0db0000000000001&proto=tcp&port=5432", "localhost")
	var r trace.Result
	if err := json.Unmarshal(w.Body.Bytes(), &r); w.Code != 200 || err != nil {
		t.Fatalf("trace: %d %v %s", w.Code, err, w.Body.String())
	}
	if r.Ports == nil || r.Ports.Result != trace.Allowed || r.From.Instance != "i-0app000000000001" || !strings.Contains(r.From.Label, "prod-app-1") {
		t.Errorf("app → db 5432: %+v %+v", r.From, r.Ports)
	}
	w = do(h, "GET", "/api/v1/paths/trace?from=8.8.8.8&toInstance=i-0web000000000001&port=tcp/22", "localhost")
	if !strings.Contains(w.Body.String(), `"verdict":"not-reachable"`) || !strings.Contains(w.Body.String(), `"result":"blocked"`) {
		t.Errorf("internet → web 22: %s", w.Body.String())
	}
	for _, q := range []string{"fromInstance=i-nope&to=10.0.0.1", "from=10.20.0.10&to=10.0.0.1&port=99999", "from=10.20.0.10&to=10.0.0.1&proto=gre&port=1"} {
		if w := do(h, "GET", "/api/v1/paths/trace?"+q, "localhost"); w.Code != 400 {
			t.Errorf("%s: %d", q, w.Code)
		}
	}
}

func TestRedactedInstanceTrace(t *testing.T) {
	h := newTestServer(demoSource{demo.Combined()})
	w := do(h, "GET", "/api/v1/paths/options?redact=1", "localhost")
	var c trace.Choices
	if err := json.Unmarshal(w.Body.Bytes(), &c); err != nil {
		t.Fatal(err)
	}
	var inst string
	for _, p := range c.Clouds {
		for _, in := range p.Instances {
			if inst == "" {
				inst = in.ID
			}
			for _, l := range []string{"prod-web", "prod-app", "vm-prod", "10.20.", "10.201."} {
				if strings.Contains(in.Name+in.ID+in.IP, l) {
					t.Errorf("redacted instance leaks %q: %+v", l, in)
				}
			}
		}
	}
	if inst == "" {
		t.Fatal("no instances in redacted options")
	}
	w = do(h, "GET", "/api/v1/paths/trace?redact=1&"+url.Values{"fromInstance": {inst}, "to": {c.Targets[0].IP}, "port": {"443"}}.Encode(), "localhost")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"ports"`) {
		t.Errorf("redacted instance trace: %d %s", w.Code, w.Body.String())
	}
	for _, l := range []string{"prod-", "vm-prod", "10.20.", "10.201.", "Contoso"} {
		if strings.Contains(w.Body.String(), l) {
			t.Errorf("redacted trace leaks %q", l)
		}
	}
}

func TestInsightViews(t *testing.T) {
	h := newTestServer(demoSource{demo.Combined()})
	for path, want := range map[string]string{
		"/api/v1/overview":          `"posture"`,
		"/api/v1/firewall/insights": `"shadowedBy"`,
		"/api/v1/dns/health":        `"missing-hub"`,
	} {
		w := do(h, "GET", path, "localhost")
		if w.Code != 200 || !strings.Contains(w.Body.String(), want) {
			t.Errorf("%s: %d %.300s", path, w.Code, w.Body.String())
		}
		w = do(h, "GET", path+"?redact=1", "localhost")
		if w.Code != 200 || strings.Contains(w.Body.String(), "example.org") {
			t.Errorf("%s redacted: %d still shows domains", path, w.Code)
		}
	}
}

func TestTraceToName(t *testing.T) {
	h := newTestServer(demoSource{demo.Estate()})
	get := func(q string) (int, trace.Result, string) {
		w := do(h, "GET", "/api/v1/paths/trace?"+q, "localhost")
		var r trace.Result
		_ = json.Unmarshal(w.Body.Bytes(), &r)
		return w.Code, r, w.Body.String()
	}
	code, r, body := get("fromVpc=vpc-prod01&to=updates.example.org&proto=tcp&port=443")
	if code != 200 || r.Ports == nil || r.Ports.Result != trace.Allowed || len(r.Notes) == 0 || !strings.Contains(r.Notes[0], "stands in") {
		t.Errorf("allowed name: %d %.600s", code, body)
	}
	code, r, body = get("fromVpc=vpc-prod01&to=unknown.example.net&proto=tcp&port=443")
	if code != 200 || r.Ports == nil || r.Ports.Result != trace.Blocked {
		t.Errorf("blocked name: %d %.600s", code, body)
	}
	if code, _, body := get("fromSite=HQ&to=updates.example.org&port=443"); code != 400 {
		t.Errorf("name from a site: %d %s", code, body)
	}
}

// Quit and Update (package appctl) take POSTs too, with the same guards, and
// only under /api/v1/app/.
func TestAppAPIGuards(t *testing.T) {
	srv := New(demoSource{demo.Estate()}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), true)
	var hits int
	srv.App = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	h := srv.Handler()
	const p = "/api/v1/app/quit"
	if w := post(h, p, nil); w.Code != http.StatusForbidden {
		t.Errorf("no X-PathSight header: %d, want 403", w.Code)
	}
	if w := post(h, p, map[string]string{"X-PathSight": "1", "Sec-Fetch-Site": "cross-site"}); w.Code != http.StatusForbidden {
		t.Errorf("cross-site: %d, want 403", w.Code)
	}
	if w := post(h, p, map[string]string{"X-PathSight": "1", "Sec-Fetch-Site": "same-site"}); w.Code != http.StatusForbidden {
		t.Errorf("same-site (another port): %d, want 403", w.Code)
	}
	if w := post(h, p, map[string]string{"X-PathSight": "1", "Origin": "https://evil.example"}); w.Code != http.StatusForbidden {
		t.Errorf("cross-origin: %d, want 403", w.Code)
	}
	if hits != 0 {
		t.Fatalf("a refused request reached the app handler %d times", hits)
	}
	if w := post(h, p, map[string]string{"X-PathSight": "1", "Origin": "http://127.0.0.1:9200", "Sec-Fetch-Site": "same-origin"}); w.Code != 200 {
		t.Errorf("same-origin UI call: %d, want 200", w.Code)
	}
	if w := do(h, "GET", "/api/v1/app", "127.0.0.1:9200"); w.Code != 200 {
		t.Errorf("GET status: %d, want 200", w.Code)
	}
	if w := do(h, "GET", "/api/v1/app", "evil.example:9200"); w.Code != http.StatusForbidden {
		t.Errorf("GET status at a foreign Host: %d, want 403", w.Code)
	}
	if w := post(h, "/api/v1/estate", map[string]string{"X-PathSight": "1"}); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST outside the app and setup APIs: %d, want 405", w.Code)
	}
}
