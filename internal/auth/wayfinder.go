package auth

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"sigs.k8s.io/yaml"

	"github.com/magnuscloud/pathsight/internal/model"
)

// Wayfinder client files (~/.wayfinder/clients/*.yaml) already say how an
// engineer signs in to a client's AWS org. PathSight reads them, never
// writes them, so one description of the org serves every tool. A client file
// may also carry an optional `pathsight:` block with hub and spoke roles and
// on-prem CIDRs and DNS servers.

// WFAccount is an account entry of a Wayfinder client file.
type WFAccount struct {
	Name   string `json:"name"`
	ID     string `json:"id"`
	Region string `json:"region"`
	Role   string `json:"role"`
	// PathSightRole overrides hub/spoke detection: hub, spoke, shared-services, egress, inspection.
	PathSightRole string `json:"pathsight_role"`
	// PathSightStage sets the environment: prod, uat, test, dev, nonprod, sandbox or shared.
	PathSightStage string `json:"pathsight_stage"`
}

// OnPremSite is an on-prem site described in a client file.
type OnPremSite struct {
	Name       string   `json:"name"`
	CIDRs      []string `json:"cidrs"`
	DNSServers []string `json:"dns_servers"`
	DNSDomains []string `json:"dns_domains"`
}

type wfClient struct {
	Client string `json:"client"`
	Auth   struct {
		SSO struct {
			StartURL string `json:"start_url"`
			Region   string `json:"region"`
		} `json:"sso"`
	} `json:"auth"`
	Accounts  []WFAccount `json:"accounts"`
	PathSight struct {
		Regions []string `json:"regions"`
		// Accounts, when set, is the allowlist: only these account IDs are offered,
		// pre-ticked, scanned and shown. Empty means every account the role can reach.
		Accounts []string     `json:"accounts"`
		OnPrem   []OnPremSite `json:"onprem"`
		// Profile holds optional client conventions (stage labels, requested
		// firewall rules, DNS naming); see profile.go.
		Profile *wfProfile `json:"profile"`
	} `json:"pathsight"`
}

// WayfinderHints is what PathSight learned from the client files.
type WayfinderHints struct {
	Files    []string
	Client   string
	SSO      SSOConfig
	Accounts map[string]WFAccount // by account ID
	Regions  []string
	OnPrem   []OnPremSite
	// Allowed is the account allowlist from the client files (empty: no limit).
	Allowed []string
	// Profile is the first client file's profile block, if any.
	Profile *model.Profile
}

// Allows reports whether PathSight may use the account: always true without an allowlist.
func (h *WayfinderHints) Allows(accountID string) bool {
	if h == nil || len(h.Allowed) == 0 {
		return true
	}
	for _, id := range h.Allowed {
		if id == accountID {
			return true
		}
	}
	return false
}

// WayfinderDirs are the places Wayfinder keeps client files.
func WayfinderDirs() []string {
	var dirs []string
	if h := os.Getenv("WAYFINDER_HOME"); h != "" {
		dirs = append(dirs, filepath.Join(h, "clients"))
	}
	if home, err := os.UserHomeDir(); err == nil {
		dirs = append(dirs, filepath.Join(home, ".wayfinder", "clients"))
	}
	return dirs
}

// LoadWayfinder reads every client file in dirs (WayfinderDirs when none are
// given). It returns nil when there are none; unreadable files are skipped.
func LoadWayfinder(dirs ...string) *WayfinderHints {
	if len(dirs) == 0 {
		dirs = WayfinderDirs()
	}
	h := &WayfinderHints{Accounts: map[string]WFAccount{}}
	for _, dir := range dirs {
		ents, _ := os.ReadDir(dir)
		sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
		for _, e := range ents {
			ext := strings.ToLower(filepath.Ext(e.Name()))
			if e.IsDir() || (ext != ".yaml" && ext != ".yml" && ext != ".json") {
				continue
			}
			b, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				continue
			}
			var c wfClient
			if yaml.Unmarshal(b, &c) != nil {
				continue
			}
			h.add(c, filepath.Join(dir, e.Name()))
		}
	}
	if len(h.Files) == 0 {
		return nil
	}
	return h
}

func (h *WayfinderHints) add(c wfClient, file string) {
	h.Files = append(h.Files, file)
	if h.Client == "" {
		h.Client = c.Client
	}
	if h.SSO.StartURL == "" && c.Auth.SSO.StartURL != "" {
		h.SSO = SSOConfig{StartURL: strings.TrimSpace(c.Auth.SSO.StartURL), Region: strings.TrimSpace(c.Auth.SSO.Region)}
	}
	for _, a := range c.Accounts {
		if a.ID != "" {
			h.Accounts[a.ID] = a
		}
	}
	if h.Profile == nil && c.PathSight.Profile != nil {
		h.Profile = c.PathSight.Profile.toModel(file)
	}
	h.Regions = append(h.Regions, c.PathSight.Regions...)
	h.OnPrem = append(h.OnPrem, c.PathSight.OnPrem...)
	for _, id := range c.PathSight.Accounts {
		if id = strings.TrimSpace(id); id != "" && !containsStr(h.Allowed, id) {
			h.Allowed = append(h.Allowed, id)
		}
	}
}

// RoleFor is the role Wayfinder signs in to the account with.
func (h *WayfinderHints) RoleFor(accountID string) string {
	if h == nil {
		return ""
	}
	return h.Accounts[accountID].Role
}

func containsStr(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// LoadWayfinderOrNil is LoadWayfinder for callers that only need Allows; it is nil when there are no client files.
func LoadWayfinderOrNil() *WayfinderHints { return LoadWayfinder() }
