package azure

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
)

// Get calls an ARM GET endpoint (path starts with /) and decodes the JSON reply into out.
// It is the only way PathSight talks to Azure Resource Manager.
func (c *Client) Get(ctx context.Context, tenant, path string, out any) error {
	tok, err := c.Token(ctx, tenant)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.EP.ARM+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error struct{ Code, Message string }
		}
		_ = json.Unmarshal(b, &e)
		return &APIError{Status: resp.StatusCode, Code: e.Error.Code, Message: firstLine(e.Error.Message)}
	}
	return json.Unmarshal(b, out)
}

// APIError is an error reply from Azure. Denied is true for 401/403.
type APIError struct {
	Status        int
	Code, Message string
}

func (e *APIError) Error() string { return fmt.Sprintf("Azure %d %s: %s", e.Status, e.Code, e.Message) }
func (e *APIError) Denied() bool  { return e.Status == 401 || e.Status == 403 }

// Subscription is one Azure subscription the person can see.
type Subscription struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	TenantID string `json:"tenantId"`
	State    string `json:"state"` // Enabled, Disabled, Warned, ...
	// Access summarises what the person's role allows: "read-only", "can change" or "unknown".
	Access string `json:"access"`
}

// Access values.
const (
	AccessReadOnly  = "read-only"
	AccessCanChange = "can change"
	AccessUnknown   = "unknown"
)

// Subscriptions lists the subscriptions visible to the signed-in person and classifies their access.
func (c *Client) Subscriptions(ctx context.Context) ([]Subscription, error) {
	var l struct {
		Value []struct {
			SubscriptionID string `json:"subscriptionId"`
			DisplayName    string `json:"displayName"`
			State          string `json:"state"`
			TenantID       string `json:"tenantId"`
		} `json:"value"`
	}
	if err := c.Get(ctx, "", "/subscriptions?api-version=2022-12-01", &l); err != nil {
		return nil, err
	}
	var out []Subscription
	for _, v := range l.Value {
		s := Subscription{ID: v.SubscriptionID, Name: v.DisplayName, State: v.State, TenantID: v.TenantID, Access: AccessUnknown}
		if s.State == "" || s.State == "Enabled" || s.State == "Warned" {
			var p struct {
				Value []Permission `json:"value"`
			}
			if err := c.Get(ctx, v.TenantID, "/subscriptions/"+v.SubscriptionID+"/providers/Microsoft.Authorization/permissions?api-version=2022-04-01", &p); err == nil {
				s.Access = Classify(p.Value)
			}
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out, nil
}

// Permission is one block of the caller's effective permissions.
type Permission struct {
	Actions    []string `json:"actions"`
	NotActions []string `json:"notActions"`
}

// Classify says whether every allowed action is a read. Reader is "*/read".
// A role that allows any write, delete or action (for example Network
// Contributor, Contributor, Owner) is "can change". PathSight only reads
// either way; this just helps you pick the safer role.
func Classify(perms []Permission) string {
	if len(perms) == 0 {
		return AccessUnknown
	}
	for _, p := range perms {
		for _, a := range p.Actions {
			if !strings.HasSuffix(strings.ToLower(a), "/read") {
				return AccessCanChange
			}
		}
	}
	return AccessReadOnly
}
