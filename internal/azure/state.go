package azure

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/magnuscloud/pathsight/internal/auth"
)

// Choice is what the person decided about one subscription.
type Choice struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	TenantID string `json:"tenantId"`
	Access   string `json:"access"`
	Selected bool   `json:"selected"`
	Stage    string `json:"stage,omitempty"` // override of the inferred environment
}

// State is the saved list of subscriptions (no secrets).
type State struct {
	Subscriptions []Choice `json:"subscriptions"`
}

func statePath(dir string) string { return filepath.Join(dir, "subscriptions.json") }

// LoadState reads the saved choices; a missing file is empty.
func (c *Client) LoadState() (*State, error) {
	b, err := os.ReadFile(statePath(c.Dir))
	if errors.Is(err, os.ErrNotExist) {
		return &State{}, nil
	}
	if err != nil {
		return nil, err
	}
	var s State
	return &s, json.Unmarshal(b, &s)
}

// SaveState writes the choices atomically (0600).
func (c *Client) SaveState(s *State) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return auth.WriteFileAtomic(statePath(c.Dir), append(b, '\n'))
}

// Merge adds freshly listed subscriptions to the saved choices. Earlier
// choices (selection, stage) are kept; new subscriptions start selected only
// when they are enabled and read-only; subscriptions that disappeared are dropped.
func (s *State) Merge(listed []Subscription) {
	old := map[string]Choice{}
	for _, c := range s.Subscriptions {
		old[c.ID] = c
	}
	s.Subscriptions = nil
	for _, l := range listed {
		c, ok := old[l.ID]
		if !ok {
			c = Choice{ID: l.ID, Selected: (l.State == "" || l.State == "Enabled") && l.Access == AccessReadOnly}
		}
		c.Name, c.TenantID, c.Access = l.Name, l.TenantID, l.Access
		s.Subscriptions = append(s.Subscriptions, c)
	}
}
