package collect

import (
	"context"
	"errors"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"

	"github.com/magnuscloud/pathsight/internal/auth"
	"github.com/magnuscloud/pathsight/internal/model"
)

// counting wraps the fake clients and records which accounts made AWS calls.
type counting struct {
	fakeClients
	mu    sync.Mutex
	calls map[string]int
}

func (c *counting) EC2(cfg aws.Config) EC2API {
	c.mu.Lock()
	c.calls[cfg.AppID]++
	c.mu.Unlock()
	return c.fakeClients.EC2(cfg)
}

func (c *counting) live() map[string]bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string]bool{}
	for k, v := range c.calls {
		if v > 0 {
			out[k] = true
		}
	}
	c.calls = map[string]int{}
	return out
}

func cacheFixture(t *testing.T) (*counting, Options, FileCache) {
	t.Helper()
	cl := &counting{fakeClients: fakeClients{ec2: map[string]EC2API{
		"111111111111": hubEC2{}, "222222222222": spokeEC2{}, "333333333333": deniedEC2{}, "999999999999": emptyEC2{},
	}}, calls: map[string]int{}}
	fc := FileCache{Dir: t.TempDir()}
	o := Options{
		Name: "t", Clients: cl, Config: cfgFor, Regions: []string{"eu-west-1"}, Cache: fc,
		Accounts: []auth.Account{
			{ID: "111111111111", Name: "hub", Role: "RO"}, {ID: "222222222222", Name: "spoke", Role: "RO"},
			{ID: "333333333333", Name: "denied", Role: "RO"}, {ID: "999999999999", Name: "norole", Role: "RO"},
		},
	}
	return cl, o, fc
}

func statuses(e *model.Estate) map[string]string {
	m := map[string]string{}
	for _, a := range e.Accounts {
		m[a.ID] = a.Status + "/" + a.Source
	}
	return m
}

func TestCacheSkipsFinishedAccountsAndRescansProblemOnes(t *testing.T) {
	cl, o, fc := cacheFixture(t)
	ctx := context.Background()

	e1, err := Scan(ctx, o)
	if err != nil {
		t.Fatal(err)
	}
	// The account whose sign-in fails makes no AWS call, so three accounts show up here.
	if len(cl.live()) != 3 {
		t.Fatal("first scan must read every account")
	}
	got := statuses(e1)
	want := map[string]string{"111111111111": "ok/live", "222222222222": "ok/live", "333333333333": "partial/live", "999999999999": "failed/live"}
	for id, w := range want {
		if got[id] != w {
			t.Errorf("first scan %s: %s, want %s", id, got[id], w)
		}
	}
	if ents := fc.Entries(); len(ents) != 4 {
		t.Fatalf("cache should hold every account, even failed ones: %d", len(ents))
	}

	// Second scan: the two finished accounts are not touched; the data is still all there.
	e2, err := Scan(ctx, o)
	if err != nil {
		t.Fatal(err)
	}
	live := cl.live()
	if live["111111111111"] || live["222222222222"] {
		t.Errorf("accounts read completely were scanned again: %v", live)
	}
	if !live["333333333333"] {
		t.Errorf("partial accounts must be scanned again: %v", live)
	}
	got = statuses(e2)
	if got["111111111111"] != "ok/cache" || got["222222222222"] != "ok/cache" || got["333333333333"] != "partial/live" || got["999999999999"] != "failed/live" {
		t.Errorf("second scan statuses: %v", got)
	}
	if len(e2.TGWAttachments) != 1 || e2.TGWAttachments[0].Association != "tgw-rtb-1" || len(e2.VPCs) != 1 {
		t.Errorf("cached data must still be merged into the estate: %+v", e2.TGWAttachments)
	}
	for _, a := range e2.Accounts {
		if a.Source == model.SourceCache && a.ScannedAt.IsZero() {
			t.Error("a cached account must say when it was actually read")
		}
	}
	// The problem accounts keep their problem visible.
	var denied bool
	for _, s := range e2.Skipped {
		if s.Account == "333333333333" && s.Denied {
			denied = true
		}
	}
	if !denied {
		t.Error("the denied call must still be listed")
	}
}

func TestCacheRescanForceOnlyRoleMaxAge(t *testing.T) {
	cl, o, _ := cacheFixture(t)
	ctx := context.Background()
	if _, err := Scan(ctx, o); err != nil {
		t.Fatal(err)
	}
	cl.live()

	// Only: just the named account goes live, even though the others are partial or failed.
	o2 := o
	o2.Only = []string{"111111111111"}
	if _, err := Scan(ctx, o2); err != nil {
		t.Fatal(err)
	}
	if live := cl.live(); len(live) != 1 || !live["111111111111"] {
		t.Errorf("Only: live = %v", live)
	}

	// Force: everything.
	o3 := o
	o3.Force = true
	_, _ = Scan(ctx, o3)
	if len(cl.live()) != 3 {
		t.Error("Force must scan every account")
	}

	// A different role is a different scan: the cache must not stand in for it.
	o4 := o
	o4.Accounts = append([]auth.Account(nil), o.Accounts...)
	o4.Accounts[0].Role = "Other"
	_, _ = Scan(ctx, o4)
	if live := cl.live(); !live["111111111111"] || live["222222222222"] {
		t.Errorf("role change: live = %v", live)
	}

	// A different region set likewise.
	o5 := o
	o5.Regions = []string{"eu-west-1", "eu-central-1"}
	_, _ = Scan(ctx, o5)
	if live := cl.live(); !live["222222222222"] {
		t.Errorf("region change must rescan: %v", live)
	}

	// Old entries are stale with MaxAge.
	o6 := o
	o6.Regions = o5.Regions
	o6.MaxAge = time.Minute
	o6.Now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	_, _ = Scan(ctx, o6)
	if len(cl.live()) != 3 {
		t.Error("stale entries must be scanned again")
	}
}

func TestFileCacheRejectsBadIDsAndSurvivesJunk(t *testing.T) {
	fc := FileCache{Dir: t.TempDir()}
	for _, id := range []string{"../x", "12345", "", "abcdefghijkl"} {
		if _, err := fc.Load(id); err == nil {
			t.Errorf("Load(%q) must refuse", id)
		}
	}
	if c, err := fc.Load("123456789012"); c != nil || err != nil {
		t.Errorf("missing entry: %v %v", c, err)
	}
	_ = auth.WriteFileAtomic(fc.Dir+"/123456789012.json", []byte("{not json"))
	if c, err := fc.Load("123456789012"); c != nil || err != nil {
		t.Errorf("junk entry should read as missing: %v %v", c, err)
	}
	if err := fc.Forget("123456789012"); err != nil {
		t.Error(err)
	}
}

// Rescan must replace the cached data; but a rescan that cannot sign in must
// not wipe what was read before.
func TestRescanReplacesDataAndAFailedRescanKeepsTheEarlierScan(t *testing.T) {
	cl, o, fc := cacheFixture(t)
	ctx := context.Background()
	e1, _ := Scan(ctx, o)
	if len(e1.VPCs) != 1 {
		t.Fatalf("setup: %d VPCs", len(e1.VPCs))
	}

	// The spoke's VPC changes in AWS; Rescan must show the new state.
	cl.ec2["222222222222"] = changedSpoke{}
	o.Only = []string{"222222222222"}
	e2, _ := Scan(ctx, o)
	if len(e2.VPCs) != 1 || e2.VPCs[0].ID != "vpc-new" {
		t.Errorf("rescan did not replace the cached data: %+v", e2.VPCs)
	}
	if c, _ := fc.Load("222222222222"); c == nil || c.Fragment.VPCs[0].ID != "vpc-new" {
		t.Error("the cache file still has the old data")
	}

	// Now sign-in fails for that account: keep the earlier data, flag it as failed.
	o.Config = func(a auth.Account, region string) aws.Config {
		c := cfgFor(a, region)
		if a.ID == "222222222222" {
			c.Credentials = aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
				return aws.Credentials{}, errors.New("SSO session expired")
			})
		}
		return c
	}
	for i := 0; i < 2; i++ { // twice: a second failure must not lose the data either
		e3, _ := Scan(ctx, o)
		var a model.Account
		for _, x := range e3.Accounts {
			if x.ID == "222222222222" {
				a = x
			}
		}
		if a.Status != model.StatusFailed || !a.Scanned || !strings.Contains(a.LastError, "rescan failed") {
			t.Errorf("round %d: account %+v", i, a)
		}
		if len(e3.VPCs) != 1 || e3.VPCs[0].ID != "vpc-new" {
			t.Errorf("round %d: the earlier data was lost: %+v", i, e3.VPCs)
		}
	}
}

type changedSpoke struct{ spokeEC2 }

func (changedSpoke) DescribeVpcs(context.Context, *ec2.DescribeVpcsInput, ...func(*ec2.Options)) (*ec2.DescribeVpcsOutput, error) {
	return &ec2.DescribeVpcsOutput{Vpcs: []ec2types.Vpc{{VpcId: aws.String("vpc-new"), CidrBlock: aws.String("10.99.0.0/16")}}}, nil
}

// An entry written before a scan read instances and filters is read again
// once, so the new data shows up without a forced rescan.
func TestCacheRereadsEntriesFromOlderScans(t *testing.T) {
	cl, o, fc := cacheFixture(t)
	ctx := context.Background()
	if _, err := Scan(ctx, o); err != nil {
		t.Fatal(err)
	}
	cl.live()
	old, err := fc.Load("111111111111")
	if err != nil || old == nil || old.Reads != ReadsVersion {
		t.Fatalf("entry: %+v %v", old, err)
	}
	old.Reads = 0
	if err := fc.Save(old); err != nil {
		t.Fatal(err)
	}
	if _, err := Scan(ctx, o); err != nil {
		t.Fatal(err)
	}
	live := cl.live()
	if !live["111111111111"] || live["222222222222"] {
		t.Errorf("only the older entry should be read again: %v", live)
	}
	if e, _ := fc.Load("111111111111"); e == nil || e.Reads != ReadsVersion {
		t.Errorf("rescanned entry should carry the current reads version: %+v", e)
	}
}
