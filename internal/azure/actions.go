package azure

import (
	"encoding/json"
	"sort"
)

// Actions are every Azure permission PathSight's calls need. All are reads.
// The built-in Reader role covers them; deploy/azure/pathsight-reader-role.json
// is a narrower custom role made from this list (a test keeps the two, and the
// calls in this package, in step).
var Actions = []string{
	"Microsoft.Resources/subscriptions/read",                        // list subscriptions
	"Microsoft.Authorization/permissions/read",                      // check the role is Reader-level
	"Microsoft.Network/virtualNetworks/read",                        // VNets and their subnets
	"Microsoft.Network/virtualNetworks/virtualNetworkPeerings/read", // peerings
	"Microsoft.Network/routeTables/read",                            // user-defined routes
	"Microsoft.Network/azureFirewalls/read",                         // Azure Firewall
	"Microsoft.Network/firewallPolicies/read",                       // policy name
	"Microsoft.Network/firewallPolicies/ruleCollectionGroups/read",  // rule collection group names
}

// RoleDefinition is the custom role, in the form `az role definition create` takes.
func RoleDefinition() []byte {
	acts := append([]string(nil), Actions...)
	sort.Strings(acts)
	role := map[string]any{
		"Name":             "PathSight Network Reader",
		"IsCustom":         true,
		"Description":      "Read-only access to the network settings PathSight maps: VNets, peerings, route tables and Azure Firewall. Generated from internal/azure/actions.go.",
		"Actions":          acts,
		"NotActions":       []string{},
		"DataActions":      []string{},
		"NotDataActions":   []string{},
		"AssignableScopes": []string{"/subscriptions/00000000-0000-0000-0000-000000000000"},
	}
	b, _ := json.MarshalIndent(role, "", "  ")
	return append(b, '\n')
}
