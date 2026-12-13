package collect

import (
	"context"
	"sync"
	"testing"

	"github.com/magnuscloud/pathsight/internal/model"
)

const (
	azHub    = "a1b2c3d4-0000-4000-8000-0000000000a1"
	azSpoke  = "a1b2c3d4-0000-4000-8000-0000000000a2"
	azDev    = "a1b2c3d4-0000-4000-8000-0000000000a3"
	azDenied = "a1b2c3d4-0000-4000-8000-0000000000a4"
)

// fakeAzure reads made-up subscriptions and counts which were read live.
type fakeAzure struct {
	mu    sync.Mutex
	reads map[string]int
	fail  map[string]bool // could not be read at all
}

func (f *fakeAzure) read(_ context.Context, s AzureSubscription, e *model.Estate) bool {
	f.mu.Lock()
	f.reads[s.ID]++
	fail := f.fail[s.ID]
	f.mu.Unlock()
	if fail || s.ID == azDenied {
		e.Skipped = append(e.Skipped, model.Skip{Account: s.ID, Service: "network", Call: "list virtual networks", Error: "Azure 403 AuthorizationFailed", Denied: true})
		return false
	}
	ref := func(id, loc string) model.Ref {
		return model.Ref{Provider: model.ProviderAzure, Account: s.ID, Region: loc, ID: id}
	}
	vnet := vnetID(s.ID, "vnet-"+s.Name)
	loc := "westeurope"
	if s.ID == azDev {
		loc = "northeurope" // global peering to the hub
	}
	e.VPCs = append(e.VPCs, model.VPC{Ref: ref(vnet, loc), CIDRs: []string{"10.0.0.0/16"}})
	if s.ID == azHub {
		for _, sp := range []string{azSpoke, azDev} {
			name := map[string]string{azSpoke: "spoke", azDev: "dev"}[sp]
			e.Peerings = append(e.Peerings, model.Peering{Ref: ref(vnet+"/virtualNetworkPeerings/to-"+name, loc),
				RequesterVPC: vnet, RequesterAccount: s.ID, RequesterRegion: loc, AccepterVPC: vnetID(sp, "vnet-"+name), AccepterAccount: sp, AccepterRegion: loc, State: "connected"})
		}
	}
	if s.ID == azSpoke {
		e.Skipped = append(e.Skipped, model.Skip{Account: s.ID, Service: "network", Call: "list route tables", Error: "Azure 403", Denied: true})
	}
	return true
}

func TestScanAzureCachesBySubscription(t *testing.T) {
	f := &fakeAzure{reads: map[string]int{}, fail: map[string]bool{}}
	fc := FileCache{Dir: t.TempDir()}
	o := AzureOptions{Name: "az", Read: f.read, Cache: fc, Subscriptions: []AzureSubscription{
		{ID: azHub, Name: "hub"}, {ID: azSpoke, Name: "spoke"}, {ID: azDev, Name: "dev"}, {ID: azDenied, Name: "finance"}}}
	ctx := context.Background()

	e, err := ScanAzure(ctx, o)
	if err != nil {
		t.Fatal(err)
	}
	if e.Provider != model.ProviderAzure || len(e.Accounts) != 4 || len(f.reads) != 4 {
		t.Fatalf("provider %s, %d subscriptions, reads %v", e.Provider, len(e.Accounts), f.reads)
	}
	want := map[string]string{azHub: "ok/live", azSpoke: "partial/live", azDev: "ok/live", azDenied: "failed/live"}
	for id, s := range statuses(e) {
		if want[id] != s {
			t.Errorf("%s: %s, want %s", id, s, want[id])
		}
	}
	r := rolesOf(e)
	if r[azHub] != model.RoleHub || r[azSpoke] != model.RoleSpoke {
		t.Errorf("roles: %v", r)
	}
	if len(e.Regions) != 2 {
		t.Errorf("regions: %v", e.Regions)
	}
	// global peering: the remote side's location comes from the scanned VNet
	for _, p := range e.Peerings {
		if p.AccepterAccount == azDev && p.AccepterRegion != "northeurope" {
			t.Errorf("global peering region: %+v", p)
		}
	}
	// GUIDs are cache keys
	if ents := fc.Entries(); len(ents) != 4 {
		t.Fatalf("cache entries: %d", len(ents))
	}

	// The second scan reads only the partial and failed subscriptions.
	f.reads = map[string]int{}
	e2, err := ScanAzure(ctx, o)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.reads) != 2 || f.reads[azSpoke] != 1 || f.reads[azDenied] != 1 {
		t.Errorf("second scan reads: %v", f.reads)
	}
	if s := statuses(e2)[azHub]; s != "ok/cache" {
		t.Errorf("hub second time: %s", s)
	}

	// A rescan of the hub that cannot read it keeps the earlier data.
	f.reads = map[string]int{}
	f.fail[azHub] = true
	o.Only = []string{azHub}
	e3, err := ScanAzure(ctx, o)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.reads) != 1 || len(e3.VPCs) < 3 {
		t.Errorf("rescan reads %v, %d vnets", f.reads, len(e3.VPCs))
	}
	for _, a := range e3.Accounts {
		if a.ID == azHub && (a.Status != model.StatusFailed || !a.Scanned) {
			t.Errorf("failed rescan should keep the earlier scan: %+v", a)
		}
	}
}

func TestFileCacheAcceptsSubscriptionIDsOnly(t *testing.T) {
	fc := FileCache{Dir: t.TempDir()}
	if err := fc.Save(&CachedAccount{ID: azHub, Fragment: model.NewEstate("x")}); err != nil {
		t.Errorf("GUID: %v", err)
	}
	for _, bad := range []string{"../x", "a1b2c3d4-0000-4000-8000-00000000000g", "sub-1", ""} {
		if err := fc.Save(&CachedAccount{ID: bad}); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
}
