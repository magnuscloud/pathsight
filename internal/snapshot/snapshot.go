// Package snapshot saves scans as JSON under ~/.pathsight/scans so they can be
// opened, compared and traced offline. Files are readable only by the user:
// topology data on a laptop is sensitive.
package snapshot

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/magnuscloud/pathsight/internal/auth"
	"github.com/magnuscloud/pathsight/internal/model"
)

// Info describes one saved scan without loading it.
type Info struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	ScannedAt time.Time `json:"scannedAt"`
	Accounts  int       `json:"accounts"`
	Skipped   int       `json:"skipped"`
	Demo      bool      `json:"demo,omitempty"`
	Bytes     int64     `json:"bytes"`
	// Provider is aws, azure or multi (old scans without one are AWS).
	Provider string `json:"provider"`
}

var unsafeID = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

// Store is a folder of snapshots.
type Store struct{ Dir string }

// NewStore returns the store under the PathSight home.
func NewStore(p auth.Paths) Store { return Store{Dir: p.Scans} }

// Save writes the estate and returns its id (the file name without .json).
func (s Store) Save(e *model.Estate) (string, error) {
	slug := strings.Trim(unsafeID.ReplaceAllString(strings.ToLower(e.Name), "-"), "-")
	if slug == "" {
		slug = "scan"
	}
	id := e.ScannedAt.UTC().Format("20060102T150405Z") + "-" + slug
	b, err := json.Marshal(e)
	if err != nil {
		return "", err
	}
	if err := auth.WriteFileAtomic(filepath.Join(s.Dir, id+".json"), b); err != nil {
		return "", err
	}
	return id, nil
}

// ErrNotFound means there is no snapshot with that id.
var ErrNotFound = errors.New("no such scan")

// Load reads a snapshot by id. Ids are matched exactly: no path separators.
func (s Store) Load(id string) (*model.Estate, error) {
	if id == "" || id != unsafeID.ReplaceAllString(id, "") || strings.Contains(id, "..") {
		return nil, ErrNotFound
	}
	b, err := os.ReadFile(filepath.Join(s.Dir, id+".json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var e model.Estate
	if err := json.Unmarshal(b, &e); err != nil {
		return nil, fmt.Errorf("reading scan %s: %w", id, err)
	}
	if e.Schema > model.SchemaVersion {
		return nil, fmt.Errorf("scan %s was saved by a newer PathSight (schema %d); upgrade to open it", id, e.Schema)
	}
	return &e, nil
}

// List returns saved scans, newest first.
func (s Store) List() ([]Info, error) {
	ents, err := os.ReadDir(s.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Info
	for _, ent := range ents {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(ent.Name(), ".json")
		e, err := s.Load(id)
		if err != nil {
			continue
		}
		fi, _ := ent.Info()
		var size int64
		if fi != nil {
			size = fi.Size()
		}
		out = append(out, Info{ID: id, Name: e.Name, ScannedAt: e.ScannedAt, Accounts: len(e.Accounts), Skipped: len(e.Skipped), Demo: e.Demo, Bytes: size, Provider: providerOf(e)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ScannedAt.After(out[j].ScannedAt) })
	return out, nil
}

// Latest loads the newest snapshot, or ErrNotFound when there is none.
func (s Store) Latest() (*model.Estate, string, error) {
	list, err := s.List()
	if err != nil {
		return nil, "", err
	}
	if len(list) == 0 {
		return nil, "", ErrNotFound
	}
	e, err := s.Load(list[0].ID)
	return e, list[0].ID, err
}

func providerOf(e *model.Estate) string {
	if e.Provider == "" {
		return model.ProviderAWS
	}
	return e.Provider
}

// LatestEach returns the newest scan of each cloud, newest first.
func (s Store) LatestEach() ([]Info, error) {
	list, err := s.List()
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []Info
	for _, i := range list {
		if !seen[i.Provider] {
			seen[i.Provider] = true
			out = append(out, i)
		}
	}
	return out, nil
}
