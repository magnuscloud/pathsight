package collect

import (
	"context"
	"errors"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"

	"github.com/magnuscloud/pathsight/internal/auth"
	"github.com/magnuscloud/pathsight/internal/model"
)

// Worker pool sizes: 6 accounts at a time, 6 regions at a time per account,
// as in Kurix. The SDK's retry with backoff handles throttling.
const (
	accountWorkers = 6
	regionWorkers  = 6
)

// Progress reports how far a scan is.
type Progress struct {
	Done, Total int
	Account     string
	Region      string
	Cached      bool // this account came from the cache; no AWS call was made
}

// Options say what to scan.
type Options struct {
	Name       string
	Client     string
	Accounts   []auth.Account
	Regions    []string // empty: every region enabled in each account
	HomeRegion string   // where global services (Route 53, CloudFront) are called; default us-east-1
	Clients    Clients
	// Config returns the AWS config that signs as the account in the region.
	Config func(a auth.Account, region string) aws.Config
	// PinnedRoles are hub/spoke roles set in the client file, by account ID.
	PinnedRoles map[string]string
	// PinnedStages are stages set by the person (UI or client file), by account ID.
	PinnedStages map[string]string
	OnPrem       []model.OnPremSite
	Progress     func(Progress)
	Now          func() time.Time

	// Cache keeps what each account returned. With a cache, an account that
	// was read completely (status ok) with the same role and regions is not
	// scanned again; new, failed and partly read accounts are.
	Cache AccountCache
	// Force scans every account live, ignoring the cache.
	Force bool
	// Only, when not empty, scans exactly these accounts live and reuses the
	// cache for the others whatever their status.
	Only []string
	// MaxAge, when above zero, treats older cache entries as stale.
	MaxAge time.Duration
}

// Scan reads every account and region into one estate. It makes no write call.
// A failure in one account or call never fails the scan: it is recorded in
// Estate.Skipped and the account or check shows as skipped, not as passed.
func Scan(ctx context.Context, o Options) (*model.Estate, error) {
	if o.Clients == nil || o.Config == nil {
		return nil, errors.New("scan needs AWS clients and a credentials function")
	}
	if o.HomeRegion == "" {
		o.HomeRegion = "us-east-1"
	}
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	est := model.NewEstate(o.Name)
	est.Client = o.Client
	est.ScannedAt = now().UTC()

	var mu sync.Mutex // guards est, regions and progress counters
	regionSet := map[string]bool{}
	done, total := 0, 0

	var accounts []auth.Account
	for _, a := range o.Accounts {
		if !a.Skip {
			accounts = append(accounts, a)
		}
	}
	total = len(accounts)

	sem := make(chan struct{}, accountWorkers)
	var wg sync.WaitGroup
	for _, a := range accounts {
		wg.Add(1)
		sem <- struct{}{}
		go func(a auth.Account) {
			defer wg.Done()
			defer func() { <-sem }()
			entry, cached := reuse(o, a, now())
			if !cached {
				frag, regions, ok := scanAccount(ctx, o, a)
				status, msg := statusOf(frag, ok)
				entry = &CachedAccount{Schema: model.SchemaVersion, Reads: ReadsVersion, ID: a.ID, Name: a.Name, Role: a.Role, Regions: o.Regions,
					ScannedAt: now().UTC(), Status: status, Skips: len(frag.Skipped), Error: msg, Fragment: frag}
				entry.Fragment.Regions = regions
				entry.Stage = model.InferStageFor(a.Name, frag.VPCs)
				entry.Seen = model.AccountRegions(frag)[a.ID]
				// A rescan replaces the cached data, except when the account could not be
				// read at all (sign-in expired, network down): then keep what we had, say
				// the rescan failed, and try again next time.
				if status == model.StatusFailed && o.Cache != nil {
					if prev, err := o.Cache.Load(a.ID); err == nil && prev.usable(a, o.Regions, now(), 0) && (prev.Status != model.StatusFailed || prev.Kept) {
						entry = &CachedAccount{Schema: prev.Schema, Reads: prev.Reads, ID: prev.ID, Name: a.Name, Role: prev.Role, Regions: prev.Regions, ScannedAt: prev.ScannedAt,
							Status: model.StatusFailed, Skips: prev.Skips, Error: "rescan failed, showing the earlier scan: " + msg, Fragment: prev.Fragment, Kept: true, Stage: prev.Stage, Seen: prev.Seen}
					}
				}
				if ctx.Err() == nil && o.Cache != nil {
					_ = o.Cache.Save(entry) // a failed cache write only costs a rescan next time
				}
			}
			mu.Lock()
			defer mu.Unlock()
			acct := model.Account{ID: a.ID, Name: a.Name, Scanned: entry.Status != model.StatusFailed || entry.Kept, Status: entry.Status, Source: model.SourceLive,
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
				o.Progress(Progress{Done: done, Total: total, Account: a.Name, Cached: cached})
			}
		}(a)
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for r := range regionSet {
		est.Regions = append(est.Regions, r)
	}
	est.OnPrem = append(est.OnPrem, o.OnPrem...)
	Finalize(est, o.PinnedRoles)
	model.AssignStages(est, o.PinnedStages)
	return est, nil
}

// scanAccount reads one account across its regions.
func scanAccount(ctx context.Context, o Options, a auth.Account) (*model.Estate, []string, bool) {
	home := newScope(a.ID, o.HomeRegion)
	cfg := o.Config(a, o.HomeRegion)
	if cfg.Credentials != nil {
		if _, err := cfg.Credentials.Retrieve(ctx); err != nil {
			home.skip("credentials", "sign-in", err)
			return home.est, nil, false
		}
	}

	regions := slices.Clone(o.Regions) // never sort the caller's slice: accounts are scanned concurrently
	if len(regions) == 0 {
		out, err := o.Clients.EC2(cfg).DescribeRegions(ctx, &ec2.DescribeRegionsInput{})
		if err != nil {
			home.skip("ec2", "DescribeRegions", err)
			regions = []string{o.HomeRegion}
		} else {
			for _, r := range out.Regions {
				regions = append(regions, aws.ToString(r.RegionName))
			}
		}
	}
	sort.Strings(regions)

	// Global services once per account.
	home.hostedZones(ctx, o.Clients.R53(cfg))
	home.cloudFront(ctx, o.Clients.CF(cfg))

	frags := make([]*model.Estate, len(regions))
	sem := make(chan struct{}, regionWorkers)
	var wg sync.WaitGroup
	for i, r := range regions {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, r string) {
			defer wg.Done()
			defer func() { <-sem }()
			frags[i] = scanRegion(ctx, o, a, r)
		}(i, r)
	}
	wg.Wait()
	for _, f := range frags {
		absorb(home.est, f)
	}
	return home.est, regions, true
}

// scanRegion reads every regional service of one account in one region.
func scanRegion(ctx context.Context, o Options, a auth.Account, region string) *model.Estate {
	s := newScope(a.ID, region)
	cfg := o.Config(a, region)
	ec := o.Clients.EC2(cfg)
	s.vpcCore(ctx, ec)
	s.workloads(ctx, ec)
	s.transit(ctx, ec)
	s.vpn(ctx, ec)
	s.directConnect(ctx, o.Clients.DX(cfg))
	s.firewalls(ctx, o.Clients.NFW(cfg))
	s.loadBalancers(ctx, o.Clients.ELB(cfg))
	s.resolver(ctx, o.Clients.Resolver(cfg))
	s.ramShares(ctx, o.Clients.RAM(cfg))
	return s.est
}

// reuse returns the cached entry for the account when it may stand in for a
// live scan, following the rules in Options.
func reuse(o Options, a auth.Account, now time.Time) (*CachedAccount, bool) {
	if o.Cache == nil || o.Force {
		return nil, false
	}
	c, err := o.Cache.Load(a.ID)
	if err != nil || c == nil || c.Reads < ReadsVersion || !c.usable(a, o.Regions, now, o.MaxAge) {
		return nil, false
	}
	if len(o.Only) > 0 {
		return c, !slices.Contains(o.Only, a.ID)
	}
	return c, c.Status == model.StatusOK
}
