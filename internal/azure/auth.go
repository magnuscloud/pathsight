// Package azure signs PathSight in to Microsoft Entra ID with the device-code
// flow and lists the tenants and subscriptions the person can read. Every
// Azure call is a GET (or the sign-in itself); nothing is ever changed.
//
// Tokens are kept in ~/.pathsight/azure/token.json (0600) and are never sent
// anywhere except Microsoft's own sign-in and management endpoints.
package azure

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/magnuscloud/pathsight/internal/auth"
)

// ClientID is Microsoft's public "Azure CLI" application, the same one
// `az login` uses. It is public information, not a secret, and it needs no
// app registration in the customer's tenant.
const ClientID = "04b07795-8ddb-461a-bbee-02f9e1bf7b46"

const scope = "https://management.azure.com/.default offline_access"

// Endpoints are overridable so tests never touch the network.
type Endpoints struct {
	Login string // https://login.microsoftonline.com
	ARM   string // https://management.azure.com
}

// Public is the Azure public cloud.
var Public = Endpoints{Login: "https://login.microsoftonline.com", ARM: "https://management.azure.com"}

// Device is a sign-in waiting for approval in the browser.
type Device struct {
	UserCode        string        `json:"userCode"`
	VerificationURL string        `json:"url"`
	ExpiresAt       time.Time     `json:"expiresAt"`
	Interval        time.Duration `json:"-"`
	deviceCode      string
	tenant          string
}

type stored struct {
	Tenant       string `json:"tenant"` // home tenant of the sign-in
	RefreshToken string `json:"refreshToken"`
	User         string `json:"user,omitempty"`
	// Mode is "" for PathSight's own device-code sign-in, or "cli" to borrow
	// the token of an existing `az login` (nothing is stored then).
	Mode string `json:"mode,omitempty"`
}

// Client signs in and calls Azure Resource Manager.
type Client struct {
	EP   Endpoints
	HTTP *http.Client
	Dir  string // ~/.pathsight/azure
	Now  func() time.Time
	// AZ runs the Azure CLI (read-only subcommands only) and returns stdout. Tests replace it.
	AZ func(ctx context.Context, args ...string) ([]byte, error)

	mu     sync.Mutex
	access map[string]cachedToken // by tenant
}

type cachedToken struct {
	token   string
	expires time.Time
}

// NewClient returns a client for the public cloud keeping its token under home.
func NewClient(home string) *Client {
	return &Client{EP: Public, HTTP: &http.Client{Timeout: 30 * time.Second}, Dir: filepath.Join(home, "azure"), Now: time.Now, AZ: runAZ, access: map[string]cachedToken{}}
}

func (c *Client) tokenFile() string { return filepath.Join(c.Dir, "token.json") }

type tokenResp struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int    `json:"expires_in"`
	IDToken      string `json:"id_token"`
	Error        string `json:"error"`
	Description  string `json:"error_description"`
}

func (c *Client) form(ctx context.Context, tenant, path string, v url.Values, out any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.EP.Login+"/"+tenant+path, strings.NewReader(v.Encode()))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return 0, fmt.Errorf("could not reach Microsoft sign-in: %w", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err := json.Unmarshal(b, out); err != nil {
		return resp.StatusCode, fmt.Errorf("unexpected reply from Microsoft sign-in (HTTP %d)", resp.StatusCode)
	}
	return resp.StatusCode, nil
}

// Start begins a device-code sign-in. tenant may be empty ("organizations": any work account).
func (c *Client) Start(ctx context.Context, tenant string) (*Device, error) {
	if tenant == "" {
		tenant = "organizations"
	}
	var r struct {
		DeviceCode      string `json:"device_code"`
		UserCode        string `json:"user_code"`
		VerificationURI string `json:"verification_uri"`
		ExpiresIn       int    `json:"expires_in"`
		Interval        int    `json:"interval"`
		Error           string `json:"error"`
		Description     string `json:"error_description"`
	}
	if _, err := c.form(ctx, tenant, "/oauth2/v2.0/devicecode", url.Values{"client_id": {ClientID}, "scope": {scope}}, &r); err != nil {
		return nil, err
	}
	if r.Error != "" || r.DeviceCode == "" {
		return nil, fmt.Errorf("Microsoft refused the sign-in: %s %s", r.Error, firstLine(r.Description))
	}
	iv := time.Duration(r.Interval) * time.Second
	if iv <= 0 {
		iv = 5 * time.Second
	}
	return &Device{UserCode: r.UserCode, VerificationURL: r.VerificationURI, ExpiresAt: c.Now().Add(time.Duration(r.ExpiresIn) * time.Second), Interval: iv, deviceCode: r.DeviceCode, tenant: tenant}, nil
}

// Wait polls until the person approves in the browser, then saves the refresh token.
func (c *Client) Wait(ctx context.Context, d *Device) error {
	interval := d.Interval
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval):
		}
		if c.Now().After(d.ExpiresAt) {
			return errors.New("the sign-in code expired; start again")
		}
		var r tokenResp
		_, err := c.form(ctx, d.tenant, "/oauth2/v2.0/token", url.Values{
			"grant_type": {"urn:ietf:params:oauth:grant-type:device_code"}, "client_id": {ClientID}, "device_code": {d.deviceCode}}, &r)
		if err != nil {
			return err
		}
		switch r.Error {
		case "":
			home := claim(r.IDToken, "tid")
			if home == "" {
				home = d.tenant
			}
			user := claim(r.IDToken, "preferred_username")
			if err := c.save(stored{Tenant: home, RefreshToken: r.RefreshToken, User: user}); err != nil {
				return err
			}
			c.put(home, r)
			return nil
		case "authorization_pending":
		case "slow_down":
			interval += 5 * time.Second
		case "authorization_declined":
			return errors.New("the sign-in was declined in the browser")
		case "expired_token":
			return errors.New("the sign-in code expired; start again")
		default:
			return fmt.Errorf("sign-in failed: %s %s", r.Error, firstLine(r.Description))
		}
	}
}

func (c *Client) put(tenant string, r tokenResp) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.access[tenant] = cachedToken{r.AccessToken, c.Now().Add(time.Duration(r.ExpiresIn-60) * time.Second)}
}

func (c *Client) save(s stored) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return auth.WriteFileAtomic(c.tokenFile(), append(b, '\n'))
}

func (c *Client) load() (stored, error) {
	var s stored
	b, err := os.ReadFile(c.tokenFile())
	if err != nil {
		return s, err
	}
	return s, json.Unmarshal(b, &s)
}

// SignedIn reports who is signed in ("" when nobody) and their home tenant.
func (c *Client) SignedIn() (user, tenant string) {
	s, err := c.load()
	if err != nil || (s.RefreshToken == "" && s.Mode != "cli") {
		return "", ""
	}
	return s.User, s.Tenant
}

// Logout forgets the saved sign-in.
func (c *Client) Logout() error {
	c.mu.Lock()
	c.access = map[string]cachedToken{}
	c.mu.Unlock()
	if err := os.Remove(c.tokenFile()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// ErrNotSignedIn means there is no saved sign-in, or it can no longer be renewed.
var ErrNotSignedIn = errors.New("not signed in to Azure")

// Token returns an access token for the tenant, renewing it from the saved refresh token.
func (c *Client) Token(ctx context.Context, tenant string) (string, error) {
	s, err := c.load()
	if err != nil || (s.RefreshToken == "" && s.Mode != "cli") {
		return "", ErrNotSignedIn
	}
	if tenant == "" {
		tenant = s.Tenant
	}
	if s.Mode == "cli" {
		return c.cliToken(ctx, tenant)
	}
	c.mu.Lock()
	if t, ok := c.access[tenant]; ok && c.Now().Before(t.expires) {
		c.mu.Unlock()
		return t.token, nil
	}
	c.mu.Unlock()
	var r tokenResp
	_, err = c.form(ctx, tenant, "/oauth2/v2.0/token", url.Values{
		"grant_type": {"refresh_token"}, "client_id": {ClientID}, "refresh_token": {s.RefreshToken}, "scope": {scope}}, &r)
	if err != nil {
		return "", err
	}
	if r.Error != "" {
		if r.Error == "invalid_grant" || r.Error == "interaction_required" {
			return "", fmt.Errorf("%w: %s", ErrNotSignedIn, firstLine(r.Description))
		}
		return "", fmt.Errorf("could not renew the Azure sign-in for tenant %s: %s %s", tenant, r.Error, firstLine(r.Description))
	}
	if r.RefreshToken != "" && r.RefreshToken != s.RefreshToken {
		s.RefreshToken = r.RefreshToken
		if err := c.save(s); err != nil {
			return "", err
		}
	}
	c.put(tenant, r)
	return r.AccessToken, nil
}

func firstLine(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	return s
}

// claim reads one string claim from a JWT without verifying it; it is only
// used to learn the tenant and user name of a token Microsoft just issued to us.
func claim(jwt, name string) string {
	parts := strings.Split(jwt, ".")
	if len(parts) < 2 {
		return ""
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return ""
	}
	s, _ := m[name].(string)
	return s
}
