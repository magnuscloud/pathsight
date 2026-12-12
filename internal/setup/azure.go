package setup

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/magnuscloud/pathsight/internal/azure"
	"github.com/magnuscloud/pathsight/internal/model"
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
	login := m.azLogin
	m.mu.Unlock()
	out := AzureStatus{SignedIn: user != "" || tenant != "", User: user, Tenant: tenant, Login: login, Subscriptions: st.Subscriptions, Error: errMsg}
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
