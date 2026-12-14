package collect

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/magnuscloud/pathsight/internal/auth"
	"github.com/magnuscloud/pathsight/internal/model"
)

// subscriptionWorkers is how many Azure subscriptions are read at a time.
const subscriptionWorkers = 6

// AzureSubscription is one subscription to scan.
type AzureSubscription struct {
	ID     string
	Name   string
	Tenant string
}

// AzureOptions say what to scan in Azure. The cache rules are the same as for
// AWS accounts (see Options), keyed by subscription ID.
type AzureOptions struct {
	Name          string
	Client        string
	Subscriptions []AzureSubscription
	// Read reads one subscription into a fragment. It returns false when the
	// subscription could not be read at all. Every call it makes is a GET.
	Read         func(ctx context.Context, s AzureSubscription, frag *model.Estate) bool
	PinnedRoles  map[string]string
	PinnedStages map[string]string
	OnPrem       []model.OnPremSite
	Progress     func(Progress)
	Now          func() time.Time

	Cache  AccountCache
	Force  bool
	Only   []string
	MaxAge time.Duration
}

// ScanAzure reads every subscription into one estate. A subscription or call
// that fails never fails the scan: it is recorded as skipped. Subscriptions
// read completely before are reused from the cache.
func ScanAzure(ctx context.Context, o AzureOptions) (*model.Estate, error) {
	if o.Read == nil {
		return nil, errors.New("scan needs an Azure reader")
	}
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	est := model.NewEstate(o.Name)
	est.Provider = model.ProviderAzure
	est.Client = o.Client
	est.ScannedAt = now().UTC()

	// The AWS cache rules take an account; a subscription has no role or regions to compare.
	opts := Options{Cache: o.Cache, Force: o.Force, Only: o.Only, MaxAge: o.MaxAge}
	var mu sync.Mutex
	regionSet := map[string]bool{}
	done, total := 0, len(o.Subscriptions)
	sem := make(chan struct{}, subscriptionWorkers)
	var wg sync.WaitGroup
	for _, s := range o.Subscriptions {
		wg.Add(1)
		sem <- struct{}{}
		go func(s AzureSubscription) {
			defer wg.Done()
			defer func() { <-sem }()
			a := auth.Account{ID: s.ID, Name: s.Name}
			entry, cached := reuse(opts, a, now())
			if !cached {
				frag := model.NewEstate(s.Name)
				frag.Provider = model.ProviderAzure
				ok := o.Read(ctx, s, frag)
				status, msg := statusOf(frag, ok)
				entry = &CachedAccount{Schema: model.SchemaVersion, Reads: ReadsVersion, ID: s.ID, Name: s.Name, ScannedAt: now().UTC(),
					Status: status, Skips: len(frag.Skipped), Error: msg, Fragment: frag}
				entry.Seen = model.AccountRegions(frag)[s.ID]
				frag.Regions = entry.Seen
				entry.Stage = model.InferStageFor(s.Name, frag.VPCs)
				// As for AWS: a rescan that could not read the subscription at all keeps the earlier data.
				if status == model.StatusFailed && o.Cache != nil {
					if prev, err := o.Cache.Load(s.ID); err == nil && prev.usable(a, nil, now(), 0) && (prev.Status != model.StatusFailed || prev.Kept) {
						entry = &CachedAccount{Schema: prev.Schema, Reads: prev.Reads, ID: prev.ID, Name: s.Name, ScannedAt: prev.ScannedAt, Status: model.StatusFailed,
							Skips: prev.Skips, Error: "rescan failed, showing the earlier scan: " + msg, Fragment: prev.Fragment, Kept: true, Stage: prev.Stage, Seen: prev.Seen}
					}
				}
				if ctx.Err() == nil && o.Cache != nil {
					_ = o.Cache.Save(entry)
				}
			}
			mu.Lock()
			defer mu.Unlock()
			acct := model.Account{ID: s.ID, Name: s.Name, Scanned: entry.Status != model.StatusFailed || entry.Kept, Status: entry.Status, Source: model.SourceLive,
				ScannedAt: entry.ScannedAt, Skips: entry.Skips, LastError: entry.Error}
			if cached {
				acct.Source = model.SourceCache
			}
			est.Accounts = append(est.Accounts, acct)
			absorb(est, entry.Fragment)
			for _, r := range entry.Fragment.Regions {
				regionSet[r] = true
			}
			done++
			if o.Progress != nil {
				o.Progress(Progress{Done: done, Total: total, Account: s.Name, Cached: cached})
			}
		}(s)
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for r := range regionSet {
		est.Regions = append(est.Regions, r)
	}
	sort.Strings(est.Regions)
	est.OnPrem = append(est.OnPrem, o.OnPrem...)
	fixPeeringRegions(est)
	Finalize(est, o.PinnedRoles)
	model.AssignStages(est, o.PinnedStages)
	return est, nil
}

// fixPeeringRegions sets the remote side's location of Azure peerings when the
// remote VNet was scanned (global peering crosses locations).
func fixPeeringRegions(e *model.Estate) {
	loc := map[string]string{}
	for _, v := range e.VPCs {
		if v.Provider == model.ProviderAzure {
			loc[strings.ToLower(v.ID)] = v.Region
		}
	}
	for i := range e.Peerings {
		p := &e.Peerings[i]
		if p.Provider != model.ProviderAzure {
			continue
		}
		if r, ok := loc[strings.ToLower(p.AccepterVPC)]; ok {
			p.AccepterRegion = r
		}
	}
}
