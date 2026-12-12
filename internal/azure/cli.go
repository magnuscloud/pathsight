package azure

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"time"
)

// runAZ runs the Azure CLI. Only the two read-only subcommands below are ever used.
func runAZ(ctx context.Context, args ...string) ([]byte, error) {
	if len(args) < 2 || args[0] != "account" || (args[1] != "show" && args[1] != "get-access-token") {
		return nil, errors.New("refusing to run an Azure CLI command other than account show / get-access-token")
	}
	path, err := exec.LookPath("az")
	if err != nil {
		return nil, errors.New("the Azure CLI (az) was not found on this computer")
	}
	cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, path, append(args, "-o", "json")...).Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && len(ee.Stderr) > 0 {
			return nil, fmt.Errorf("az: %s", firstLine(string(ee.Stderr)))
		}
		return nil, err
	}
	return out, nil
}

// SignInWithCLI borrows an existing `az login`. PathSight stores no token:
// each use asks the Azure CLI for a short-lived one. It runs `az account show`
// to find the signed-in user and home tenant.
func (c *Client) SignInWithCLI(ctx context.Context) error {
	b, err := c.AZ(ctx, "account", "show")
	if err != nil {
		return fmt.Errorf("the Azure CLI is not signed in (run `az login`): %w", err)
	}
	var a struct {
		TenantID string                `json:"tenantId"`
		User     struct{ Name string } `json:"user"`
	}
	if err := json.Unmarshal(b, &a); err != nil || a.TenantID == "" {
		return errors.New("could not read the Azure CLI's current account")
	}
	return c.save(stored{Tenant: a.TenantID, User: a.User.Name, Mode: "cli"})
}

func (c *Client) cliToken(ctx context.Context, tenant string) (string, error) {
	c.mu.Lock()
	if t, ok := c.access[tenant]; ok && c.Now().Before(t.expires) {
		c.mu.Unlock()
		return t.token, nil
	}
	c.mu.Unlock()
	args := []string{"account", "get-access-token", "--resource", "https://management.azure.com"}
	if tenant != "" {
		args = append(args, "--tenant", tenant)
	}
	b, err := c.AZ(ctx, args...)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrNotSignedIn, err)
	}
	var t struct {
		AccessToken string `json:"accessToken"`
		ExpiresOn   string `json:"expiresOn"` // local time, "2006-01-02 15:04:05.000000"
	}
	if err := json.Unmarshal(b, &t); err != nil || t.AccessToken == "" {
		return "", errors.New("could not read a token from the Azure CLI")
	}
	exp := c.Now().Add(10 * time.Minute)
	if e, err := time.ParseInLocation("2006-01-02 15:04:05.000000", t.ExpiresOn, time.Local); err == nil && e.After(c.Now()) {
		exp = e.Add(-time.Minute)
	}
	c.mu.Lock()
	c.access[tenant] = cachedToken{t.AccessToken, exp}
	c.mu.Unlock()
	return t.AccessToken, nil
}
