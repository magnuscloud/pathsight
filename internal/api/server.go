// Package api is PathSight's read-only HTTP API and the embedded web UI. It
// serves one estate (a saved scan or the demo estate) and never changes
// anything: every method but GET and HEAD is rejected, and the server only
// answers requests addressed to a loopback host so a web page on another
// site cannot read the topology through DNS rebinding.
package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/magnuscloud/pathsight/internal/diag"
	"github.com/magnuscloud/pathsight/internal/findings"
	"github.com/magnuscloud/pathsight/internal/hybrid"
	"github.com/magnuscloud/pathsight/internal/insights"
	"github.com/magnuscloud/pathsight/internal/model"
	"github.com/magnuscloud/pathsight/internal/redact"
	"github.com/magnuscloud/pathsight/internal/report"
	"github.com/magnuscloud/pathsight/internal/resolve"
	"github.com/magnuscloud/pathsight/internal/setup"
	"github.com/magnuscloud/pathsight/internal/snapshot"
	"github.com/magnuscloud/pathsight/internal/topology"
	"github.com/magnuscloud/pathsight/internal/trace"
	"github.com/magnuscloud/pathsight/internal/version"
)

// Source provides estates to serve.
type Source interface {
	// Estate returns the estate for a scan id; an empty id means the default one.
	Estate(id string) (*model.Estate, string, error)
	// Scans lists the saved scans.
	Scans() ([]snapshot.Info, error)
}

// Server is the HTTP API.
type Server struct {
	src  Source
	ui   fs.FS
	log  *slog.Logger
	demo bool
	// AllowAnyHost turns off the loopback Host check (for a container with a
	// deliberate bind address).
	AllowAnyHost bool
	// Redact makes every response redacted, whatever the request asks.
	Redact bool
	// Setup serves the local Connect AWS API (sign in, choose accounts and
	// roles, scan). It is the only thing that accepts POST, and only from this
	// machine's own UI: see guardSetup.
	Setup http.Handler
	// App serves Quit and Update for this PathSight itself (package appctl)
	// at /api/v1/app. Its POSTs stop or update PathSight on this computer,
	// never anything in a cloud, and are guarded like Setup.
	App http.Handler
}

// AppPrefix is where App is mounted.
const AppPrefix = "/api/v1/app"

// New returns a server. ui may be nil when the UI is not built.
func New(src Source, ui fs.FS, log *slog.Logger, demo bool) *Server {
	return &Server{src: src, ui: ui, log: log, demo: demo}
}

// Handler returns the full handler: routes, guards and the UI.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	mux.HandleFunc("GET /api/v1/info", s.info)
	mux.HandleFunc("GET /api/v1/scans", s.scans)
	mux.HandleFunc("GET /api/v1/filters", s.estate(func(e *model.Estate) any { return model.FacetsOf(e) }))
	mux.HandleFunc("GET /api/v1/summary", s.estate(func(e *model.Estate) any { return model.Summarize(e) }))
	mux.HandleFunc("GET /api/v1/diagnostics", s.estate(func(e *model.Estate) any { return diag.Build(e) }))
	mux.HandleFunc("GET /api/v1/dns/sources", s.estate(func(e *model.Estate) any { return resolve.Options(e) }))
	mux.HandleFunc("GET /api/v1/dns/resolve", s.estateQuery(func(e *model.Estate, q url.Values) (any, error) {
		return resolve.Resolve(e, q.Get("vpc"), q.Get("name"), q.Get("type"))
	}))
	mux.HandleFunc("GET /api/v1/paths/options", s.computed(func(e *model.Estate, _ url.Values) (any, error) { return trace.Options(e), nil }))
	mux.HandleFunc("GET /api/v1/paths/trace", s.computed(func(e *model.Estate, q url.Values) (any, error) { return traceQuery(e, q) }))
	mux.HandleFunc("GET /api/v1/topology/graph", s.computed(func(e *model.Estate, q url.Values) (any, error) {
		g := topology.Build(e)
		if q.Get("from") == "" && q.Get("fromVpc") == "" && q.Get("fromSite") == "" {
			return topology.Map{Graph: g}, nil
		}
		r, err := traceQuery(e, q)
		if err != nil {
			return nil, err
		}
		return topology.Place(g, q.Get("label"), r), nil
	}))
	mux.HandleFunc("GET /api/v1/report", s.computed(func(e *model.Estate, _ url.Values) (any, error) { return report.Build(e), nil }))
	mux.HandleFunc("GET /api/v1/report/compare", s.compare)
	mux.HandleFunc("GET /api/v1/findings", s.computed(func(e *model.Estate, _ url.Values) (any, error) { return findings.Build(e), nil }))
	mux.HandleFunc("GET /api/v1/overview", s.computed(func(e *model.Estate, _ url.Values) (any, error) { return insights.BuildOverview(e), nil }))
	mux.HandleFunc("GET /api/v1/firewall/insights", s.computed(func(e *model.Estate, _ url.Values) (any, error) { return insights.FirewallInsights(e), nil }))
	mux.HandleFunc("GET /api/v1/dns/health", s.computed(func(e *model.Estate, _ url.Values) (any, error) { return insights.DNSHealth(e), nil }))
	mux.HandleFunc("GET /api/v1/hybrid", s.estate(func(e *model.Estate) any { return hybrid.Build(e) }))
	mux.HandleFunc("GET /api/v1/estate", s.estate(func(e *model.Estate) any { return e }))
	if s.Setup != nil {
		mux.Handle(setup.Prefix, s.guardSetup(s.Setup))
	}
	if s.App != nil {
		mux.Handle(AppPrefix, s.guardSetup(s.App))
		mux.Handle(AppPrefix+"/", s.guardSetup(s.App))
	}
	mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, errors.New("unknown API endpoint"))
	})
	mux.Handle("/", s.uiHandler())
	return s.logRequests(s.loopbackHost(s.readOnly(securityHeaders(mux))))
}

func (s *Server) info(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"name": "PathSight – Network & DNS Intelligence", "version": version.Build(), "commit": version.Commit,
		"readOnly": true, "demo": s.demo, "redact": s.Redact,
	})
}

func (s *Server) scans(w http.ResponseWriter, _ *http.Request) {
	list, err := s.src.Scans()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if list == nil {
		list = []snapshot.Info{}
	}
	writeJSON(w, http.StatusOK, list)
}

// estate serves a view of the estate chosen by ?scan=<id>.
func (s *Server) estate(view func(*model.Estate) any) http.HandlerFunc {
	return s.estateQuery(func(e *model.Estate, _ url.Values) (any, error) { return view(e), nil })
}

// estateQuery is estate for views that take query parameters and can refuse
// them (answered with 400).
func (s *Server) estateQuery(view func(*model.Estate, url.Values) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		e, id, err := s.src.Estate(r.URL.Query().Get("scan"))
		switch {
		case errors.Is(err, snapshot.ErrNotFound):
			writeError(w, http.StatusNotFound, errors.New("no scan yet: run `pathsight scan`, or start with `pathsight demo`"))
		case err != nil:
			writeError(w, http.StatusInternalServerError, err)
		default:
			// ?region=a,b and ?stage=prod,uat narrow the view (see model.Filter); the
			// filter facets themselves always describe the whole estate.
			if r.URL.Path != "/api/v1/filters" {
				e = model.Filter{Regions: model.ParseList(r.URL.Query().Get("region")), Stages: model.ParseList(r.URL.Query().Get("stage"))}.Apply(e)
			}
			// ?redact=1 (or a server started with --redact) replaces account IDs,
			// ARNs, IPs, CIDRs and names with stable placeholders.
			if s.Redact || r.URL.Query().Get("redact") == "1" {
				e = redact.Estate(e)
			}
			// Lists go out as [] rather than null, so a page never has to guess.
			if e.Accounts == nil || e.Regions == nil {
				c := *e
				if c.Accounts == nil {
					c.Accounts = []model.Account{}
				}
				if c.Regions == nil {
					c.Regions = []string{}
				}
				e = &c
			}
			w.Header().Set("X-Scan-Id", id)
			out, err := view(e, r.URL.Query())
			if err != nil {
				writeError(w, http.StatusBadRequest, err)
				return
			}
			writeJSON(w, http.StatusOK, out)
		}
	}
}

// computed is estateQuery for views that need real addresses (path tracing
// and the findings built on it). With redaction on, the view is calculated on
// the real estate and redacted on the way out, and the placeholders the UI
// sends back in the query are turned into real values first.
func (s *Server) computed(view func(*model.Estate, url.Values) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		e, id, err := s.src.Estate(q.Get("scan"))
		switch {
		case errors.Is(err, snapshot.ErrNotFound):
			writeError(w, http.StatusNotFound, errors.New("no scan yet: run `pathsight scan`, or start with `pathsight demo`"))
			return
		case err != nil:
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		e = model.Filter{Regions: model.ParseList(q.Get("region")), Stages: model.ParseList(q.Get("stage"))}.Apply(e)
		w.Header().Set("X-Scan-Id", id)
		if !s.Redact && q.Get("redact") != "1" {
			out, err := view(e, q)
			if err != nil {
				writeError(w, http.StatusBadRequest, err)
				return
			}
			writeJSON(w, http.StatusOK, out)
			return
		}
		x := redact.For(e)
		real := url.Values{}
		for k, vs := range q {
			for _, v := range vs {
				real.Add(k, x.Reveal(v))
			}
		}
		out, err := view(e, real)
		if err != nil {
			// The error may quote what was sent; redact it like the view.
			writeError(w, http.StatusBadRequest, errors.New(fmt.Sprint(x.View(err.Error()))))
			return
		}
		writeJSON(w, http.StatusOK, x.View(out))
	}
}

// readOnly rejects every method that could change state.
func (s *Server) readOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && s.Setup != nil && strings.HasPrefix(r.URL.Path, setup.Prefix) {
			next.ServeHTTP(w, r)
			return
		}
		if r.Method == http.MethodPost && s.App != nil && strings.HasPrefix(r.URL.Path, AppPrefix+"/") {
			next.ServeHTTP(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeError(w, http.StatusMethodNotAllowed, errors.New("PathSight is read-only"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// guardSetup protects the writing APIs (Connect AWS and Azure, and Quit and
// Update). A web page on another site must not be able to make the browser
// sign in, change roles, start a scan, stop or update PathSight: besides the
// loopback Host check, a POST needs the X-PathSight header (which a
// cross-site form cannot set and a cross-origin fetch needs a preflight for),
// a request the browser marks as coming from another site is refused, and,
// when the browser sends an Origin, it must be this server's own.
func (s *Server) guardSetup(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			switch strings.ToLower(r.Header.Get("Sec-Fetch-Site")) {
			case "", "same-origin", "none":
			default: // same-site (another port or subdomain) or cross-site
				writeError(w, http.StatusForbidden, errors.New("cross-site request refused"))
				return
			}
			if r.Header.Get("X-PathSight") != "1" {
				writeError(w, http.StatusForbidden, errors.New("missing X-PathSight header"))
				return
			}
			if o := r.Header.Get("Origin"); o != "" {
				u, err := url.Parse(o)
				if err != nil || u.Host != r.Host {
					writeError(w, http.StatusForbidden, errors.New("cross-origin request refused"))
					return
				}
			}
			if ct := r.Header.Get("Content-Type"); ct != "" && !strings.HasPrefix(ct, "application/json") {
				writeError(w, http.StatusUnsupportedMediaType, errors.New("JSON only"))
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// loopbackHost answers only requests addressed to localhost or a loopback IP.
func (s *Server) loopbackHost(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.AllowAnyHost && !isLoopbackHost(r.Host) {
			writeError(w, http.StatusForbidden, errors.New("PathSight only answers on localhost"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func isLoopbackHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			s.log.Info("request", "method", r.Method, "path", r.URL.Path)
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) uiHandler() http.Handler {
	if s.ui == nil {
		return http.HandlerFunc(noUI)
	}
	if _, err := fs.Stat(s.ui, "index.html"); err != nil {
		return http.HandlerFunc(noUI)
	}
	files := http.FileServerFS(s.ui)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/")
		if p != "" {
			if _, err := fs.Stat(s.ui, p); err != nil { // client-side route: serve the app shell
				r2 := r.Clone(r.Context())
				r2.URL.Path = "/"
				files.ServeHTTP(w, r2)
				return
			}
		}
		files.ServeHTTP(w, r)
	})
}

func noUI(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = w.Write([]byte("The PathSight UI is not built in this binary. Run `make build`, or use the API at /api/v1/.\n"))
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

// traceQuery calculates the flow named by the from/to query parameters.
// An end can be an instance (fromInstance, toInstance): its address and
// network are used unless an address is given too. proto and port, when
// given, are checked against the filters at both ends.
func traceQuery(e *model.Estate, q url.Values) (trace.Result, error) {
	end := func(p string) (trace.Endpoint, error) {
		ip, vpc := q.Get(p), q.Get(p+"Vpc")
		if id := q.Get(p + "Instance"); id != "" {
			iip, ivpc, err := trace.InstanceEnd(e, id)
			if err != nil {
				return trace.Endpoint{}, err
			}
			if ip == "" {
				ip = iip
			}
			vpc = ivpc
		}
		return trace.ParseEndpoint(e, ip, vpc, q.Get(p+"Site"))
	}
	from, err := end("from")
	if err != nil {
		return trace.Result{}, fmt.Errorf("source: %w", err)
	}
	// The destination can be a DNS name: it is resolved as the source
	// network would resolve it, and the name is checked against firewall
	// domain rules.
	host, note := strings.TrimSpace(q.Get("host")), ""
	if name := strings.TrimSpace(q.Get("to")); isName(name) {
		ip, n, err := nameEnd(e, from, name)
		if err != nil {
			return trace.Result{}, fmt.Errorf("destination: %w", err)
		}
		q = cloneValues(q)
		q.Set("to", ip)
		// The name decides where the destination is, not the picked network.
		q.Del("toVpc")
		q.Del("toSite")
		q.Del("toInstance")
		host, note = name, n
	}
	to, err := end("to")
	if err != nil {
		return trace.Result{}, fmt.Errorf("destination: %w", err)
	}
	port, err := trace.ParsePort(q.Get("proto"), q.Get("port"))
	if err != nil {
		return trace.Result{}, err
	}
	if port != nil && host != "" {
		port.Host = host
	}
	r := trace.TracePort(e, from, to, port)
	if note != "" {
		r.Notes = append([]string{note}, r.Notes...)
	}
	return r, nil
}

// isName reports whether a destination looks like a DNS name rather than
// an address.
func isName(s string) bool {
	if s == "" || !strings.Contains(s, ".") {
		return false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return false
	}
	return strings.Trim(strings.ToLower(s), "0123456789.") != "" && strings.Trim(strings.ToLower(s), "abcdefghijklmnopqrstuvwxyz0123456789.-") == ""
}

// nameEnd resolves a name from the source network to an address to trace
// to. A name nothing private answers is traced to the internet with a
// documentation address standing in for its real one.
func nameEnd(e *model.Estate, from trace.Endpoint, name string) (string, string, error) {
	if from.VPCID == "" {
		return "", "", fmt.Errorf("%s is a name; a name can only be traced from a VPC or VNet, which resolves it", name)
	}
	a, err := resolve.Resolve(e, from.VPCID, name, "A")
	if err != nil {
		return "", "", err
	}
	for _, v := range a.Values {
		if ip, err := netip.ParseAddr(v); err == nil {
			return ip.String(), name + " resolves to " + ip.String() + " (" + a.Summary + ")", nil
		}
	}
	if a.Verdict == resolve.Public {
		return insights.InternetProbe, name + " is resolved on the internet; its real address is not known, so " +
			insights.InternetProbe + " stands in for it and the name is checked against firewall domain rules.", nil
	}
	return "", "", fmt.Errorf("%s: %s Enter its address with the name in the host field", name, a.Summary)
}

func cloneValues(q url.Values) url.Values {
	c := url.Values{}
	for k, v := range q {
		c[k] = append([]string{}, v...)
	}
	return c
}

// compare answers what changed between an earlier saved scan (?base=<id>) and
// the current one (?scan=<id>, or the default). With redaction on, both scans
// are compared as they are and the answer is redacted on the way out, with
// placeholders drawn from both scans.
func (s *Server) compare(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	base := q.Get("base")
	if base == "" {
		writeError(w, http.StatusBadRequest, errors.New("base: name an earlier scan to compare with"))
		return
	}
	filter := model.Filter{Regions: model.ParseList(q.Get("region")), Stages: model.ParseList(q.Get("stage"))}
	load := func(id string) (*model.Estate, string, bool) {
		e, got, err := s.src.Estate(id)
		switch {
		case errors.Is(err, snapshot.ErrNotFound):
			writeError(w, http.StatusNotFound, fmt.Errorf("no saved scan %q", id))
			return nil, "", false
		case err != nil:
			writeError(w, http.StatusInternalServerError, err)
			return nil, "", false
		}
		return filter.Apply(e), got, true
	}
	cur, curID, ok := load(q.Get("scan"))
	if !ok {
		return
	}
	old, baseID, ok := load(base)
	if !ok {
		return
	}
	w.Header().Set("X-Scan-Id", curID)
	out := report.Compare(cur, old, curID, baseID)
	if s.Redact || q.Get("redact") == "1" {
		// Placeholders come from both scans, names included.
		keys := model.Combine(cur, old)
		keys.Name = cur.Name
		keys.OnPrem = append(keys.OnPrem, model.OnPremSite{Name: old.Name})
		writeJSON(w, http.StatusOK, redact.For(keys).View(out))
		return
	}
	writeJSON(w, http.StatusOK, out)
}
