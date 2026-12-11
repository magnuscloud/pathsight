// Package auth signs PathSight in to AWS through IAM Identity Center (SSO)
// or pasted STS keys, lists the accounts and roles the user can use, and
// remembers the choice. The sign-in code is shared with Kurix.
//
// Every call made here is read-only apart from the SSO sign-in itself.
// Files live under the PathSight home (~/.pathsight, or $PATHSIGHT_HOME),
// never in the repo, and the user's own ~/.aws/config is never read or changed.
package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// SessionName names the sso-session whose cached token PathSight uses, so it
// stays separate from any session the user set up themselves.
const SessionName = "pathsight"

// Paths are the files PathSight keeps.
type Paths struct {
	Home string // ~/.pathsight
	// State holds the SSO start URL and the accounts chosen (no secrets).
	State string // ~/.pathsight/setup.json
	// Credentials holds pasted STS keys (0600).
	Credentials string // ~/.pathsight/credentials
	// Scans holds saved estate snapshots.
	Scans string // ~/.pathsight/scans
	// Cache holds what was read from each account, so finished accounts are
	// not scanned again.
	Cache string // ~/.pathsight/cache/accounts
}

// DefaultHome is $PATHSIGHT_HOME, or ~/.pathsight.
func DefaultHome() (string, error) {
	if h := os.Getenv("PATHSIGHT_HOME"); h != "" {
		return h, nil
	}
	u, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("finding your home folder: %w", err)
	}
	return filepath.Join(u, ".pathsight"), nil
}

// PathsIn returns the paths under home.
func PathsIn(home string) Paths {
	return Paths{
		Home:        home,
		State:       filepath.Join(home, "setup.json"),
		Credentials: filepath.Join(home, "credentials"),
		Scans:       filepath.Join(home, "scans"),
		Cache:       filepath.Join(home, "cache", "accounts"),
	}
}

// DefaultPaths returns the paths under DefaultHome.
func DefaultPaths() (Paths, error) {
	h, err := DefaultHome()
	if err != nil {
		return Paths{}, err
	}
	return PathsIn(h), nil
}

// SSOConfig is the organisation's IAM Identity Center portal.
type SSOConfig struct {
	StartURL string `json:"startUrl"`
	Region   string `json:"region"`
}

// AuthSTS marks an account signed in with pasted STS credentials.
const AuthSTS = "sts"

// Account is an AWS account the signed-in user can reach.
type Account struct {
	ID    string   `json:"id"`
	Name  string   `json:"name"`
	Email string   `json:"email,omitempty"`
	Roles []string `json:"roles"`
	// Role is the permission set used for discovery.
	Role string `json:"role,omitempty"`
	// Stage is the person's override of the inferred environment (prod, uat, ...).
	Stage string `json:"stage,omitempty"`
	// Skip leaves the account out of a scan.
	Skip bool `json:"skip,omitempty"`
	// Auth is "" for SSO or AuthSTS for pasted credentials.
	Auth     string     `json:"auth,omitempty"`
	Identity string     `json:"identity,omitempty"`
	Expires  *time.Time `json:"expires,omitempty"`
}

// UsesSSO reports whether the account needs the SSO sign-in.
func (a Account) UsesSSO() bool { return a.Auth != AuthSTS }

// State is what PathSight remembers between runs. It holds no secrets.
type State struct {
	SSO      SSOConfig `json:"sso"`
	Regions  []string  `json:"regions,omitempty"` // empty: every enabled region
	Accounts []Account `json:"accounts,omitempty"`
}

// LoadState reads the state file; a missing file is an empty state.
func LoadState(p Paths) (*State, error) {
	b, err := os.ReadFile(p.State)
	if errors.Is(err, os.ErrNotExist) {
		return &State{}, nil
	}
	if err != nil {
		return nil, err
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("reading %s: %w", p.State, err)
	}
	return &s, nil
}

// SaveState writes the state file atomically, readable only by the user.
func SaveState(p Paths, s *State) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(p.State, append(b, '\n'))
}

// Account returns the saved account with the ID, or nil.
func (s *State) Account(id string) *Account {
	for i := range s.Accounts {
		if s.Accounts[i].ID == id {
			return &s.Accounts[i]
		}
	}
	return nil
}

// WriteFileAtomic writes data to path via a temporary file, mode 0600, and
// creates the folder (0700) if needed.
func WriteFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}
