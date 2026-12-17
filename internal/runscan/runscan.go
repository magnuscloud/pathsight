// Package runscan runs a scan with the saved sign-in and account choices and
// saves the snapshot. The CLI and the UI's Connect AWS page both call it.
package runscan

import (
	"context"
	"errors"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"

	"github.com/magnuscloud/pathsight/internal/auth"
	"github.com/magnuscloud/pathsight/internal/collect"
	"github.com/magnuscloud/pathsight/internal/model"
	"github.com/magnuscloud/pathsight/internal/snapshot"
)

// Options tune one scan.
type Options struct {
	Name     string   // default: the Wayfinder client name, else "estate"
	Regions  []string // default: saved regions, client file regions, else every enabled region
	Progress func(collect.Progress)
	Clients  collect.Clients // default: the real AWS SDK

	// Force scans every account live. Only scans exactly these accounts live
	// and reuses the cache for the rest. MaxAge makes older cache entries
	// stale (0: they never expire). Without these, accounts that were read
	// completely are not scanned again.
	Force  bool
	Only   []string
	MaxAge time.Duration

	// AzureRead replaces the real Azure reader in tests.
	AzureRead func(ctx context.Context, s collect.AzureSubscription, frag *model.Estate) bool
}

// Run scans every account that is not skipped and saves the snapshot.
func Run(ctx context.Context, paths auth.Paths, a *auth.Auth, st *auth.State, o Options) (string, *model.Estate, error) {
	var chosen []auth.Account
	hints := auth.LoadWayfinder()
	for _, acc := range st.Accounts {
		if !acc.Skip && acc.Role != "" && hints.Allows(acc.ID) {
			chosen = append(chosen, acc)
		}
	}
	if len(chosen) == 0 {
		return "", nil, errors.New("no accounts selected: sign in, then choose at least one account and a role")
	}
	regions := o.Regions
	if len(regions) == 0 {
		regions = st.Regions
		if hints != nil && len(hints.Regions) > 0 {
			regions = hints.Regions
		}
	}
	pinned := map[string]string{}
	stages := Stages(st, hints)
	var onprem []model.OnPremSite
	client := ""
	if hints != nil {
		client = hints.Client
		for id, acc := range hints.Accounts {
			if acc.PathSightRole != "" {
				pinned[id] = acc.PathSightRole
			}
		}
		for _, s := range hints.OnPrem {
			onprem = append(onprem, model.OnPremSite{Name: s.Name, CIDRs: s.CIDRs, DNSServers: s.DNSServers, DNSDomains: s.DNSDomains, Source: "client-file"})
		}
	}
	name := o.Name
	if name == "" {
		name = client
	}
	if name == "" {
		name = "estate"
	}
	clients := o.Clients
	if clients == nil {
		clients = collect.SDK{}
	}
	est, err := collect.Scan(ctx, collect.Options{
		Name: name, Client: client, Accounts: chosen, Regions: regions, Clients: clients,
		PinnedRoles: pinned, PinnedStages: stages, OnPrem: onprem, Progress: o.Progress,
		Cache: collect.FileCache{Dir: paths.Cache}, Force: o.Force, Only: o.Only, MaxAge: o.MaxAge,
		Config: func(acc auth.Account, region string) aws.Config {
			cfg := auth.AccountConfig(region, a.Provider(paths, st.SSO, acc))
			cfg.RetryMaxAttempts = 8
			return cfg
		},
	})
	if err != nil {
		return "", nil, err
	}
	if hints != nil && hints.Profile != nil {
		est.Profile = hints.Profile
	}
	id, err := snapshot.NewStore(paths).Save(est)
	return id, est, err
}

// Stages merges stage overrides: the person's choice in the UI wins over the client file.
func Stages(st *auth.State, hints *auth.WayfinderHints) map[string]string {
	out := map[string]string{}
	if hints != nil {
		for id, a := range hints.Accounts {
			if a.PathSightStage != "" {
				out[id] = a.PathSightStage
			}
		}
	}
	for _, a := range st.Accounts {
		if a.Stage != "" {
			out[a.ID] = a.Stage
		}
	}
	return out
}
