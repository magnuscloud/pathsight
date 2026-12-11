package collect

import (
	"context"
	"errors"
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
	OnPrem      []model.OnPremSite
	Progress    func(Progress)
	Now         func() time.Time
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
	report := func(acct, region string) {
		if o.Progress != nil {
			o.Progress(Progress{Done: done, Total: total, Account: acct, Region: region})
		}
	}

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
			frag, regions, ok := scanAccount(ctx, o, a)
			mu.Lock()
			defer mu.Unlock()
			est.Accounts = append(est.Accounts, model.Account{ID: a.ID, Name: a.Name, Scanned: ok})
			absorb(est, frag)
			for _, r := range regions {
				regionSet[r] = true
			}
			done++
			report(a.Name, "")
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

	regions := o.Regions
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
	s.transit(ctx, ec)
	s.vpn(ctx, ec)
	s.directConnect(ctx, o.Clients.DX(cfg))
	s.firewalls(ctx, o.Clients.NFW(cfg))
	s.loadBalancers(ctx, o.Clients.ELB(cfg))
	s.resolver(ctx, o.Clients.Resolver(cfg))
	s.ramShares(ctx, o.Clients.RAM(cfg))
	return s.est
}
