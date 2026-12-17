package collect

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/magnuscloud/pathsight/internal/auth"
	"github.com/magnuscloud/pathsight/internal/model"
)

// CachedAccount is everything read from one account in one scan, kept so the
// account is not scanned again until it needs to be: it is new, failed, only
// partly read, its role or regions changed, or the person asks for a rescan.
type CachedAccount struct {
	Schema int `json:"schema"`
	// Reads is the ReadsVersion of the scan that wrote the entry: an entry
	// written before the scan read something new is read again.
	Reads     int       `json:"reads,omitempty"`
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Role      string    `json:"role"`    // the role it was read with
	Regions   []string  `json:"regions"` // the regions asked for (empty: every enabled region)
	ScannedAt time.Time `json:"scannedAt"`
	Status    string    `json:"status"`
	Skips     int       `json:"skips"`
	Error     string    `json:"error,omitempty"`
	// Stage and Seen describe the data for the Connect page: the inferred environment
	// and the regions where the account has resources.
	Stage string   `json:"stage,omitempty"`
	Seen  []string `json:"seen,omitempty"`
	// Kept: the last rescan failed, so Fragment is the data from the scan before it.
	Kept bool `json:"kept,omitempty"`
	// Fragment is the account's raw data before it is merged with the others.
	Fragment *model.Estate `json:"fragment"`
}

// ReadsVersion goes up when a scan starts reading something new, so cached
// accounts are read again once. 2: instances, security groups, network ACLs
// (AWS) and network interfaces and network security groups (Azure).
// 3: firewall rule groups and rule collections, so rules can be evaluated.
const ReadsVersion = 3

// AccountCache stores one entry per account.
type AccountCache interface {
	Load(accountID string) (*CachedAccount, error) // nil, nil when there is none
	Save(*CachedAccount) error
	Forget(accountID string) error
}

// usable reports whether the entry can stand in for a live scan of the account.
func (c *CachedAccount) usable(a auth.Account, regions []string, now time.Time, maxAge time.Duration) bool {
	if c == nil || c.Schema != model.SchemaVersion || c.Fragment == nil {
		return false
	}
	if c.Role != a.Role || !sameSet(c.Regions, regions) {
		return false
	}
	return maxAge <= 0 || now.Sub(c.ScannedAt) <= maxAge
}

// SameRegions reports whether a cached entry was read with these regions,
// so a scan would reuse it rather than read the account again.
func SameRegions(cached, regions []string) bool { return sameSet(cached, regions) }

func sameSet(a, b []string) bool {
	x, y := slices.Clone(a), slices.Clone(b)
	sort.Strings(x)
	sort.Strings(y)
	return slices.Equal(x, y)
}

// statusOf classifies a fragment: failed when the account could not be signed
// in to, partial when anything was skipped, ok otherwise.
func statusOf(frag *model.Estate, signedIn bool) (status string, errText string) {
	if !signedIn {
		return model.StatusFailed, firstError(frag)
	}
	if len(frag.Skipped) > 0 {
		return model.StatusPartial, firstError(frag)
	}
	return model.StatusOK, ""
}

func firstError(frag *model.Estate) string {
	if len(frag.Skipped) == 0 {
		return ""
	}
	k := frag.Skipped[0]
	return strings.TrimSpace(k.Service + ":" + k.Call + " " + k.Error)
}

// FileCache keeps entries as JSON files readable only by the user.
type FileCache struct{ Dir string }

// An AWS account ID, or an Azure subscription ID (a GUID).
var idRE = regexp.MustCompile(`^(?:[0-9]{12}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$`)

func (c FileCache) path(id string) (string, error) {
	if !idRE.MatchString(id) {
		return "", fmt.Errorf("not an account or subscription id: %q", id)
	}
	return filepath.Join(c.Dir, id+".json"), nil
}

func (c FileCache) Load(id string) (*CachedAccount, error) {
	p, err := c.path(id)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var e CachedAccount
	if json.Unmarshal(b, &e) != nil {
		return nil, nil // unreadable entry: scan the account again
	}
	return &e, nil
}

func (c FileCache) Save(e *CachedAccount) error {
	p, err := c.path(e.ID)
	if err != nil {
		return err
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	return auth.WriteFileAtomic(p, b)
}

func (c FileCache) Forget(id string) error {
	p, err := c.path(id)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Entries lists the cached accounts without their data, for status screens.
func (c FileCache) Entries() []CachedAccount {
	ents, _ := os.ReadDir(c.Dir)
	var out []CachedAccount
	for _, e := range ents {
		id := strings.TrimSuffix(e.Name(), ".json")
		if ca, err := c.Load(id); err == nil && ca != nil {
			ca.Fragment = nil
			out = append(out, *ca)
		}
	}
	return out
}
