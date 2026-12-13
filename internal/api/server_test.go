package api

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/magnuscloud/pathsight/internal/demo"
	"github.com/magnuscloud/pathsight/internal/model"
	"github.com/magnuscloud/pathsight/internal/snapshot"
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
