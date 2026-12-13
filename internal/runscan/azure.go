package runscan

import (
	"context"
	"errors"
	"path/filepath"

	"github.com/magnuscloud/pathsight/internal/auth"
	"github.com/magnuscloud/pathsight/internal/azure"
	"github.com/magnuscloud/pathsight/internal/collect"
	"github.com/magnuscloud/pathsight/internal/model"
	"github.com/magnuscloud/pathsight/internal/snapshot"
)

// AzureCache is where each subscription's last scan is kept.
func AzureCache(paths auth.Paths) collect.FileCache {
	return collect.FileCache{Dir: filepath.Join(filepath.Dir(paths.Cache), "azure")}
}

// RunAzure scans the chosen Azure subscriptions read-only and saves the
// snapshot. The Azure scan is its own snapshot until the analyzers combine
// AWS and Azure (milestone 5).
func RunAzure(ctx context.Context, paths auth.Paths, c *azure.Client, o Options) (string, *model.Estate, error) {
	st, err := c.LoadState()
	if err != nil {
		return "", nil, err
	}
	var subs []collect.AzureSubscription
	stages := map[string]string{}
	for _, s := range st.Subscriptions {
		if s.Selected {
			subs = append(subs, collect.AzureSubscription{ID: s.ID, Name: s.Name, Tenant: s.TenantID})
		}
		if s.Stage != "" {
			stages[s.ID] = s.Stage
		}
	}
	if len(subs) == 0 {
		return "", nil, errors.New("no subscriptions selected: sign in to Azure, then choose at least one subscription")
	}
	name := o.Name
	if name == "" {
		name = "azure"
	}
	read := o.AzureRead
	if read == nil {
		read = func(ctx context.Context, s collect.AzureSubscription, frag *model.Estate) bool {
			return (&azure.Collector{C: c, Tenant: s.Tenant, Subscription: s.ID}).Collect(ctx, frag)
		}
	}
	est, err := collect.ScanAzure(ctx, collect.AzureOptions{
		Name: name, Subscriptions: subs, Read: read, PinnedStages: stages, Progress: o.Progress,
		Cache: AzureCache(paths), Force: o.Force, Only: o.Only, MaxAge: o.MaxAge,
	})
	if err != nil {
		return "", nil, err
	}
	id, err := snapshot.NewStore(paths).Save(est)
	return id, est, err
}
