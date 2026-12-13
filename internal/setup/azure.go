package setup

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/magnuscloud/pathsight/internal/azure"
	"github.com/magnuscloud/pathsight/internal/collect"
	"github.com/magnuscloud/pathsight/internal/model"
	"github.com/magnuscloud/pathsight/internal/runscan"
)

// The Azure side of Connect: sign in (device code, or borrow an existing
// `az login`), list subscriptions, choose which to scan. Read-only.

type azureLogin struct {
	Active    bool      `json:"active"`
	UserCode  string    `json:"userCode,omitempty"`
	URL       string    `json:"url,omitempty"`
	ExpiresAt time.Time `json:"expiresAt,omitempty"`
	Error     string    `json:"error,omitempty"`
}

// AzureStatus is what the Connect Azure page shows.
type AzureStatus struct {
	SignedIn      bool           `json:"signedIn"`
	User          string         `json:"user,omitempty"`
	Tenant        string         `json:"tenant,omitempty"`
	Login         azureLogin     `json:"login"`
	Subscriptions []azure.Choice `json:"subscriptions"`
	Selected      int            `json:"selected"`
	Error         string         `json:"error,omitempty"`
	// Cache is each subscription's last scan result, by subscription ID.
	Cache map[string]CacheView `json:"cache"`
	Scan  scanJob              `json:"scan"`
}

func (m *Manager) az() *azure.Client {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Azure == nil {
		m.Azure = azure.NewClient(m.Paths.Home)
	}
	return m.Azure
}

func (m *Manager) azureRoutes(mux *http.ServeMux) {
	p := Prefix + "azure/"
	mux.HandleFunc("GET "+p+"status", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, m.azureStatus("")) })
	mux.HandleFunc("POST "+p+"login", m.azureStartLogin)
	mux.HandleFunc("POST "+p+"login/cli", m.azureCLILogin)
	mux.HandleFunc("POST "+p+"login/cancel", func(w http.ResponseWriter, _ *http.Request) {
		m.mu.Lock()
		if m.azCancel != nil {
			m.azCancel()
		}
		m.azLogin = azureLogin{}
		m.mu.Unlock()
		writeJSON(w, 200, m.azureStatus(""))
	})
	mux.HandleFunc("POST "+p+"refresh", func(w http.ResponseWriter, r *http.Request) {
		err := m.azureLoadSubs(r.Context())
		writeJSON(w, 200, m.azureStatus(errText(err)))
	})
	mux.HandleFunc("POST "+p+"subscriptions", m.azureSave)
	mux.HandleFunc("POST "+p+"scan", m.azureStartScan)
	mux.HandleFunc("POST "+p+"scan/cancel", func(w http.ResponseWriter, _ *http.Request) {
		m.mu.Lock()
		if m.azScanC != nil {
			m.azScanC()
		}
		m.mu.Unlock()
		writeJSON(w, 200, m.azureStatus(""))
	})
	mux.HandleFunc("POST "+p+"logout", func(w http.ResponseWriter, _ *http.Request) {
		if err := m.az().Logout(); err != nil {
			writeErr(w, 500, err)
			return
		}
		writeJSON(w, 200, m.azureStatus(""))
	})
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func (m *Manager) azureStatus(errMsg string) AzureStatus {
	c := m.az()
	user, tenant := c.SignedIn()
	st, _ := c.LoadState()
	if st == nil {
		st = &azure.State{}
	}
	m.mu.Lock()
	login, scan := m.azLogin, m.azScan
	m.mu.Unlock()
	out := AzureStatus{SignedIn: user != "" || tenant != "", User: user, Tenant: tenant, Login: login, Subscriptions: st.Subscriptions, Error: errMsg,
		Cache: map[string]CacheView{}, Scan: scan}
	for _, c := range runscan.AzureCache(m.Paths).Entries() {
		out.Cache[c.ID] = CacheView{Status: c.Status, ScannedAt: c.ScannedAt, Skips: c.Skips, Error: c.Error}
	}
	if out.Subscriptions == nil {
		out.Subscriptions = []azure.Choice{}
	}
	for _, s := range st.Subscriptions {
		if s.Selected {
			out.Selected++
		}
	}
	return out
}

func (m *Manager) azureStartLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Tenant string `json:"tenant"` // optional tenant ID or domain
	}
	if !decode(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 16*time.Minute)
	c := m.az()
	dev, err := c.Start(ctx, trim(req.Tenant))
	if err != nil {
		cancel()
		writeErr(w, http.StatusBadGateway, err)
		return
	}
	m.mu.Lock()
	if m.azCancel != nil {
		m.azCancel()
	}
	m.azCancel = cancel
	m.azLogin = azureLogin{Active: true, UserCode: dev.UserCode, URL: dev.VerificationURL, ExpiresAt: dev.ExpiresAt}
	m.mu.Unlock()
	go func() {
		fail := func(err error) {
			m.mu.Lock()
			defer m.mu.Unlock()
			if errors.Is(err, context.Canceled) {
				return
			}
			m.azLogin = azureLogin{Error: err.Error()}
		}
		if err := c.Wait(ctx, dev); err != nil {
			fail(err)
			return
		}
		if err := m.azureLoadSubs(ctx); err != nil {
			fail(err)
			return
		}
		m.mu.Lock()
		m.azLogin = azureLogin{}
		m.mu.Unlock()
	}()
	writeJSON(w, http.StatusAccepted, m.azureStatus(""))
}

func (m *Manager) azureCLILogin(w http.ResponseWriter, r *http.Request) {
	if !decode(w, r, &struct{}{}) {
		return
	}
	c := m.az()
	if err := c.SignInWithCLI(r.Context()); err != nil {
		writeErr(w, http.StatusBadGateway, err)
		return
	}
	err := m.azureLoadSubs(r.Context())
	writeJSON(w, 200, m.azureStatus(errText(err)))
}

// azureLoadSubs lists subscriptions and merges them with earlier choices.
func (m *Manager) azureLoadSubs(ctx context.Context) error {
	c := m.az()
	subs, err := c.Subscriptions(ctx)
	if err != nil {
		return err
	}
	st, err := c.LoadState()
	if err != nil {
		return err
	}
	st.Merge(subs)
	return c.SaveState(st)
}

func (m *Manager) azureSave(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Subscriptions []struct {
			ID       string  `json:"id"`
			Selected bool    `json:"selected"`
			Stage    *string `json:"stage"` // nil: leave; ""/"auto": infer; else override
		} `json:"subscriptions"`
	}
	if !decode(w, r, &req) {
		return
	}
	c := m.az()
	st, err := c.LoadState()
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	for _, in := range req.Subscriptions {
		var ch *azure.Choice
		for i := range st.Subscriptions {
			if st.Subscriptions[i].ID == in.ID {
				ch = &st.Subscriptions[i]
			}
		}
		if ch == nil {
			writeErr(w, http.StatusBadRequest, errors.New("unknown subscription "+in.ID))
			return
		}
		ch.Selected = in.Selected
		if in.Stage != nil {
			switch s := *in.Stage; {
			case s == "" || s == "auto":
				ch.Stage = ""
			case contains(model.KnownStages, s):
				ch.Stage = s
			default:
				writeErr(w, http.StatusBadRequest, errors.New("unknown stage "+s))
				return
			}
		}
	}
	if err := c.SaveState(st); err != nil {
		writeErr(w, 500, err)
		return
	}
	writeJSON(w, 200, m.azureStatus(""))
}

// azureStartScan reads the chosen subscriptions in the background. Like the
// AWS scan, subscriptions read completely before are not read again unless
// asked: force reads all, only reads just those.
func (m *Manager) azureStartScan(w http.ResponseWriter, r *http.Request) {
	var req scanReq
	if r.ContentLength != 0 && !decode(w, r, &req) {
		return
	}
	c := m.az() // the client must exist before the scan uses it
	m.mu.Lock()
	if m.azScan.Running {
		m.mu.Unlock()
		writeErr(w, http.StatusConflict, errors.New("an Azure scan is already running"))
		return
	}
	run := m.AzureScan
	if run == nil {
		run = func(ctx context.Context, o runscan.Options) (string, error) {
			id, _, err := runscan.RunAzure(ctx, m.Paths, c, o)
			return id, err
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.azScanC = cancel
	m.azScan = scanJob{Running: true}
	m.mu.Unlock()
	go func() {
		defer cancel()
		id, err := run(ctx, runscan.Options{Force: req.Force, Only: req.Only, MaxAge: time.Duration(req.MaxAgeDays) * 24 * time.Hour,
			Progress: func(p collect.Progress) {
				m.mu.Lock()
				m.azScan.Done, m.azScan.Total, m.azScan.Account = p.Done, p.Total, p.Account
				if p.Cached {
					m.azScan.Cached++
				}
				m.mu.Unlock()
			}})
		m.mu.Lock()
		defer m.mu.Unlock()
		m.azScan.Running = false
		m.azScan.ScanID = id
		if err != nil && !errors.Is(err, context.Canceled) {
			m.azScan.Error = err.Error()
		}
	}()
	writeJSON(w, http.StatusAccepted, m.azureStatus(""))
}
