// Package setup is the local "Connect AWS" API behind the UI: sign in with AWS
// SSO (device code flow), list the accounts and roles the person can use,
// record which accounts to scan and with which role, and run the scan.
//
// It writes only PathSight's own files under ~/.pathsight. Every AWS call it
// makes is read-only apart from the SSO sign-in itself. The server mounts it
// behind loopback, Host, Origin and header checks (see internal/api).
package setup

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/magnuscloud/pathsight/internal/azure"
	"io"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/magnuscloud/pathsight/internal/auth"
	"github.com/magnuscloud/pathsight/internal/collect"
	"github.com/magnuscloud/pathsight/internal/model"
	"github.com/magnuscloud/pathsight/internal/runscan"
)

// ScanFunc runs a scan with the saved state and returns the snapshot id.
type ScanFunc func(ctx context.Context, st *auth.State, opts runscan.Options) (string, error)

// Manager holds the sign-in and scan jobs of one running server.
type Manager struct {
	Paths auth.Paths
	Auth  *auth.Auth
	API   auth.Factory
	Scan  ScanFunc // default: runscan.Run
	// Azure signs in to Microsoft Entra ID; created on first use when nil.
	Azure *azure.Client

	mu       sync.Mutex
	login    loginJob
	scan     scanJob
	cancel   context.CancelFunc // of the login in progress
	scanC    context.CancelFunc // of the scan in progress
	azLogin  azureLogin
	azCancel context.CancelFunc
	azScan   scanJob
	azScanC  context.CancelFunc
	// AzureScan runs an Azure scan; default runscan.RunAzure.
	AzureScan func(ctx context.Context, o runscan.Options) (string, error)
	// ListRegions lists an account's enabled regions; default EC2 DescribeRegions.
	ListRegions RegionLister
}

type loginJob struct {
	Active    bool      `json:"active"`
	UserCode  string    `json:"userCode,omitempty"`
	URL       string    `json:"url,omitempty"`
	ExpiresAt time.Time `json:"expiresAt,omitempty"`
	Error     string    `json:"error,omitempty"`
}

type scanJob struct {
	Running bool   `json:"running"`
	Done    int    `json:"done"`
	Total   int    `json:"total"`
	Account string `json:"account,omitempty"`
	Cached  int    `json:"cached"` // accounts reused from the cache in this scan
	Error   string `json:"error,omitempty"`
	ScanID  string `json:"scanId,omitempty"`
}

// New returns a manager using the real AWS SDK and the real scan.
func New(paths auth.Paths) (*Manager, error) {
	api := auth.SDK{}
	a, err := auth.NewAuth(api)
	if err != nil {
		return nil, err
	}
	return &Manager{Paths: paths, Auth: a, API: api}, nil
}

// AccountView is an account as the UI shows it.
type AccountView struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Email       string   `json:"email,omitempty"`
	Roles       []string `json:"roles"`
	Role        string   `json:"role"`
	Selected    bool     `json:"selected"`
	Recommended string   `json:"recommended,omitempty"` // the read-only-looking role, if any
	ReadOnly    bool     `json:"readOnly"`              // the chosen role looks read-only
	Auth        string   `json:"auth,omitempty"`
	// Stage is the environment: the person's override, else what the last scan inferred, else a guess from the name.
	Stage       string `json:"stage"`
	StagePinned bool   `json:"stagePinned"`
	// Regions where the last scan found resources.
	Regions []string `json:"regions,omitempty"`
	// Cache is what the last scan returned for this account, if any.
	Cache *CacheView `json:"cache,omitempty"`
}

// CacheView is an account's last scan result.
type CacheView struct {
	Status    string    `json:"status"` // ok, partial, failed
	ScannedAt time.Time `json:"scannedAt"`
	Skips     int       `json:"skips"`
	Error     string    `json:"error,omitempty"`
	// Stale: the role or regions changed since, so the next scan reads it again.
	Stale bool `json:"stale,omitempty"`
	// RegionsChanged: the regions to scan are not the ones it was read with.
	RegionsChanged bool `json:"regionsChanged,omitempty"`
}

// Status is everything the Connect AWS page needs.
type Status struct {
	SSO      auth.SSOConfig  `json:"sso"`
	Hint     *auth.SSOConfig `json:"hint,omitempty"` // from a Wayfinder client file
	SignIn   string          `json:"signIn"`         // none, valid, renewable, expired
	Expires  *time.Time      `json:"expiresAt,omitempty"`
	Login    loginJob        `json:"login"`
	Accounts []AccountView   `json:"accounts"`
	Selected int             `json:"selected"`
	Scan     scanJob         `json:"scan"`
	// Allowlist is set when a client file names the accounts to use; only those are listed.
	Allowlist bool `json:"allowlist,omitempty"`
	// Regions are the regions a scan reads, and where they come from.
	Regions     []string `json:"regions"`
	RegionsFrom string   `json:"regionsFrom"` // "client file", "saved choice" or "all enabled regions"
}

// Prefix is where the setup API is mounted.
const Prefix = "/api/v1/setup/"

// Handler serves the setup API.
func (m *Manager) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+Prefix+"status", m.status)
	mux.HandleFunc("POST "+Prefix+"login", m.startLogin)
	mux.HandleFunc("POST "+Prefix+"login/cancel", m.cancelLogin)
	mux.HandleFunc("POST "+Prefix+"refresh", m.refresh)
	mux.HandleFunc("POST "+Prefix+"accounts", m.saveAccounts)
	mux.HandleFunc("POST "+Prefix+"scan", m.startScan)
	mux.HandleFunc("POST "+Prefix+"scan/cancel", m.cancelScan)
	mux.HandleFunc("POST "+Prefix+"logout", m.logout)
	mux.HandleFunc("GET "+Prefix+"regions", m.regions)
	mux.HandleFunc("POST "+Prefix+"regions", m.saveRegions)
	m.azureRoutes(mux)
	return mux
}

func (m *Manager) status(w http.ResponseWriter, _ *http.Request) {
	st, err := auth.LoadState(m.Paths)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, m.statusOf(st))
}

func (m *Manager) statusOf(st *auth.State) Status {
	out := Status{SSO: st.SSO, SignIn: "none", Accounts: []AccountView{}}
	if h := auth.LoadWayfinder(); h != nil && h.SSO.StartURL != "" {
		out.Hint = &h.SSO
		if out.SSO.StartURL == "" {
			out.SSO = h.SSO
		}
	}
	if st.SSO.StartURL != "" {
		s := m.Auth.Check(st.SSO)
		out.SignIn = string(s.State)
		if !s.ExpiresAt.IsZero() {
			t := s.ExpiresAt
			out.Expires = &t
		}
	}
	cached := map[string]collect.CachedAccount{}
	for _, c := range (collect.FileCache{Dir: m.Paths.Cache}).Entries() {
		cached[c.ID] = c
	}
	hints := auth.LoadWayfinder()
	out.Allowlist = hints != nil && len(hints.Allowed) > 0
	out.Regions, out.RegionsFrom = effectiveRegions(st, hints)
	for _, a := range st.Accounts {
		if !hints.Allows(a.ID) {
			continue // not on the client file's allowlist: not offered at all
		}
		v := AccountView{ID: a.ID, Name: a.Name, Email: a.Email, Roles: a.Roles, Role: a.Role, Selected: !a.Skip && a.Role != "", Auth: a.Auth,
			ReadOnly: auth.LooksReadOnly(a.Role)}
		for _, r := range a.Roles {
			if auth.LooksReadOnly(r) {
				v.Recommended = r
				break
			}
		}
		v.Stage, v.StagePinned = a.Stage, a.Stage != ""
		if v.Stage == "" {
			v.Stage = model.InferStage(a.Name)
		}
		if c, ok := cached[a.ID]; ok {
			if v.Stage == "" {
				v.Stage = c.Stage
			}
			v.Regions = c.Seen
			regionsChanged := !collect.SameRegions(c.Regions, out.Regions)
			v.Cache = &CacheView{Status: c.Status, ScannedAt: c.ScannedAt, Skips: c.Skips, Error: c.Error,
				Stale: c.Role != a.Role || regionsChanged || c.Reads < collect.ReadsVersion, RegionsChanged: regionsChanged}
		}
		if v.Selected {
			out.Selected++
		}
		out.Accounts = append(out.Accounts, v)
	}
	m.mu.Lock()
	out.Login, out.Scan = m.login, m.scan
	m.mu.Unlock()
	return out
}

type loginReq struct {
	StartURL string `json:"startUrl"`
	Region   string `json:"region"`
}

func (m *Manager) startLogin(w http.ResponseWriter, r *http.Request) {
	var req loginReq
	if !decode(w, r, &req) {
		return
	}
	c := auth.SSOConfig{StartURL: trim(req.StartURL), Region: trim(req.Region)}
	if err := auth.ValidateSSO(c); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	dev, err := m.Auth.Start(ctx, c)
	if err != nil {
		cancel()
		writeErr(w, http.StatusBadGateway, err)
		return
	}
	m.mu.Lock()
	if m.cancel != nil {
		m.cancel() // a new sign-in replaces one still waiting
	}
	m.cancel = cancel
	m.login = loginJob{Active: true, UserCode: dev.UserCode, URL: dev.VerificationURIComplete, ExpiresAt: dev.ExpiresAt}
	m.mu.Unlock()
	go m.finishLogin(ctx, c, dev)
	writeJSON(w, http.StatusAccepted, m.statusOf(mustState(m.Paths)))
}

// finishLogin waits for the browser approval, then lists accounts and roles.
func (m *Manager) finishLogin(ctx context.Context, c auth.SSOConfig, dev *auth.DeviceAuth) {
	fail := func(err error) {
		m.mu.Lock()
		defer m.mu.Unlock()
		if ctx.Err() != nil && errors.Is(err, context.Canceled) {
			return // cancelled or replaced: not an error to show
		}
		m.login = loginJob{Error: err.Error()}
	}
	tok, err := m.Auth.Wait(ctx, dev)
	if err != nil {
		fail(err)
		return
	}
	if err := m.loadAccounts(ctx, c, tok.AccessToken); err != nil {
		fail(err)
		return
	}
	m.mu.Lock()
	m.login = loginJob{}
	m.mu.Unlock()
}

// loadAccounts lists accounts and roles and merges them with earlier choices.
// Accounts seen for the first time start selected only when they have a
// read-only-looking role.
func (m *Manager) loadAccounts(ctx context.Context, c auth.SSOConfig, token string) error {
	st, err := auth.LoadState(m.Paths)
	if err != nil {
		return err
	}
	fresh, err := auth.ListAccounts(ctx, m.API.SSO(c.Region), token)
	if err != nil {
		return err
	}
	if st.SSO.StartURL != "" && !sameURL(st.SSO.StartURL, c.StartURL) {
		st.Accounts = nil // a different organisation: do not carry choices over
	}
	known := map[string]bool{}
	for _, a := range st.Accounts {
		known[a.ID] = true
	}
	merged := auth.MergeAccounts(fresh, st.Accounts, nil)
	hints := auth.LoadWayfinder()
	for i := range merged {
		a := &merged[i]
		if known[a.ID] {
			continue
		}
		if r := hints.RoleFor(a.ID); r != "" && contains(a.Roles, r) {
			a.Role = r
		} else if ro := firstReadOnly(a.Roles); ro != "" {
			a.Role = ro
		} else if hints.Allows(a.ID) && len(a.Roles) > 0 {
			// On the client file's allowlist the person already chose it: take its first role,
			// and the page will still say when that role may allow changes.
			a.Role = a.Roles[0]
		}
		// With an allowlist, exactly the listed accounts are selected. Without one,
		// only accounts with a read-only role are selected.
		if hints != nil && len(hints.Allowed) > 0 {
			a.Skip = !hints.Allows(a.ID)
		} else {
			a.Skip = !auth.LooksReadOnly(a.Role)
		}
	}
	st.SSO = c
	st.Accounts = merged
	return auth.SaveState(m.Paths, st)
}

func (m *Manager) cancelLogin(w http.ResponseWriter, _ *http.Request) {
	m.mu.Lock()
	if m.cancel != nil {
		m.cancel()
		m.cancel = nil
	}
	m.login = loginJob{}
	m.mu.Unlock()
	writeJSON(w, http.StatusOK, m.statusOf(mustState(m.Paths)))
}

func (m *Manager) refresh(w http.ResponseWriter, r *http.Request) {
	st, err := auth.LoadState(m.Paths)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	if st.SSO.StartURL == "" {
		writeErr(w, http.StatusConflict, auth.ErrNotSignedIn)
		return
	}
	tok, err := m.Auth.Token(r.Context(), st.SSO)
	if err == nil {
		err = m.loadAccounts(r.Context(), st.SSO, tok.AccessToken)
	}
	if err != nil {
		code := http.StatusBadGateway
		if errors.Is(err, auth.ErrNotSignedIn) {
			code = http.StatusConflict
		}
		writeErr(w, code, err)
		return
	}
	writeJSON(w, http.StatusOK, m.statusOf(mustState(m.Paths)))
}

type accountsReq struct {
	Accounts []struct {
		ID       string `json:"id"`
		Role     string `json:"role"`
		Selected bool   `json:"selected"`
		// Stage: nil leaves it alone, "" or "auto" goes back to inferring it, otherwise an override.
		Stage *string `json:"stage"`
	} `json:"accounts"`
}

func (m *Manager) saveAccounts(w http.ResponseWriter, r *http.Request) {
	var req accountsReq
	if !decode(w, r, &req) {
		return
	}
	st, err := auth.LoadState(m.Paths)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	for _, in := range req.Accounts {
		a := st.Account(in.ID)
		if a == nil {
			writeErr(w, http.StatusBadRequest, errors.New("unknown account "+in.ID))
			return
		}
		if in.Selected && !auth.LoadWayfinderOrNil().Allows(in.ID) {
			writeErr(w, http.StatusBadRequest, errors.New("account "+in.ID+" is not on the allowlist in the client file"))
			return
		}
		if in.Role != "" {
			if !contains(a.Roles, in.Role) {
				writeErr(w, http.StatusBadRequest, errors.New("account "+in.ID+" has no role "+in.Role))
				return
			}
			a.Role = in.Role
		}
		if in.Stage != nil {
			switch st := *in.Stage; {
			case st == "" || st == "auto":
				a.Stage = ""
			case contains(model.KnownStages, st):
				a.Stage = st
			default:
				writeErr(w, http.StatusBadRequest, errors.New("unknown stage "+st))
				return
			}
		}
		a.Skip = !in.Selected || a.Role == ""
	}
	if err := auth.SaveState(m.Paths, st); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, m.statusOf(st))
}

// scanReq is optional. By default accounts read completely are not scanned
// again: Force scans all, Only scans just those accounts and reuses the rest.
type scanReq struct {
	Force      bool     `json:"force"`
	Only       []string `json:"only"`
	MaxAgeDays int      `json:"maxAgeDays"`
}

func (m *Manager) startScan(w http.ResponseWriter, r *http.Request) {
	var req scanReq
	if r.ContentLength != 0 {
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, errors.New("bad request body: "+err.Error()))
			return
		}
	}
	st, err := auth.LoadState(m.Paths)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	m.mu.Lock()
	if m.scan.Running {
		m.mu.Unlock()
		writeErr(w, http.StatusConflict, errors.New("a scan is already running"))
		return
	}
	run := m.Scan
	if run == nil {
		run = func(ctx context.Context, st *auth.State, o runscan.Options) (string, error) {
			id, _, err := runscan.Run(ctx, m.Paths, m.Auth, st, o)
			return id, err
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.scanC = cancel
	m.scan = scanJob{Running: true}
	m.mu.Unlock()
	go func() {
		id, err := run(ctx, st, runscan.Options{Force: req.Force, Only: req.Only, MaxAge: time.Duration(req.MaxAgeDays) * 24 * time.Hour,
			Progress: func(p collect.Progress) {
				m.mu.Lock()
				m.scan.Done, m.scan.Total, m.scan.Account = p.Done, p.Total, p.Account
				if p.Cached {
					m.scan.Cached++
				}
				m.mu.Unlock()
			}})
		m.mu.Lock()
		defer m.mu.Unlock()
		m.scan.Running = false
		m.scan.ScanID = id
		if err != nil && !errors.Is(err, context.Canceled) {
			m.scan.Error = err.Error()
		}
	}()
	writeJSON(w, http.StatusAccepted, m.statusOf(st))
}

func (m *Manager) cancelScan(w http.ResponseWriter, _ *http.Request) {
	m.mu.Lock()
	if m.scanC != nil {
		m.scanC()
	}
	m.mu.Unlock()
	writeJSON(w, http.StatusOK, m.statusOf(mustState(m.Paths)))
}

func (m *Manager) logout(w http.ResponseWriter, _ *http.Request) {
	if err := m.Auth.Logout(); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, m.statusOf(mustState(m.Paths)))
}

// ---- helpers ---------------------------------------------------------------

func mustState(p auth.Paths) *auth.State {
	st, err := auth.LoadState(p)
	if err != nil {
		return &auth.State{}
	}
	return st
}

func firstReadOnly(roles []string) string {
	sorted := append([]string(nil), roles...)
	sort.Strings(sorted)
	for _, r := range sorted {
		if auth.LooksReadOnly(r) {
			return r
		}
	}
	return ""
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func sameURL(a, b string) bool { return trimURL(a) == trimURL(b) }

func trimURL(s string) string {
	for len(s) > 0 && (s[len(s)-1] == '/' || s[len(s)-1] == '#') {
		s = s[:len(s)-1]
	}
	return s
}

func trim(s string) string {
	for len(s) > 0 && (s[0] == ' ' || s[0] == '\t') {
		s = s[1:]
	}
	for len(s) > 0 && (s[len(s)-1] == ' ' || s[len(s)-1] == '\t' || s[len(s)-1] == '\n') {
		s = s[:len(s)-1]
	}
	return s
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, errors.New("bad request body: "+err.Error()))
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

// effectiveRegions is the list a scan will read: the client file's regions,
// then the regions chosen and saved in the UI, else every enabled region.
func effectiveRegions(st *auth.State, hints *auth.WayfinderHints) ([]string, string) {
	if hints != nil && len(hints.Regions) > 0 {
		return hints.Regions, "client file"
	}
	if len(st.Regions) > 0 {
		return st.Regions, "saved choice"
	}
	return []string{}, "all enabled regions"
}
