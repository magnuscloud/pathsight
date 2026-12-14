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
	// Milestone 3: gateways, Virtual WAN and ExpressRoute.
	"Microsoft.Resources/subscriptions/resources/read",                    // find gateways and connections (listed per resource group otherwise)
	"Microsoft.Network/publicIPAddresses/read",                            // gateway public IPs
	"Microsoft.Network/virtualHubs/read",                                  // Virtual WAN hubs
	"Microsoft.Network/virtualHubs/hubVirtualNetworkConnections/read",     // hub to VNet connections
	"Microsoft.Network/virtualHubs/hubRouteTables/read",                   // hub route tables
	"Microsoft.Network/virtualHubs/routingIntent/read",                    // secured hub routing intent
	"Microsoft.Network/vpnGateways/read",                                  // Virtual WAN VPN gateways
	"Microsoft.Network/vpnGateways/vpnConnections/read",                   // their site connections
	"Microsoft.Network/vpnSites/read",                                     // Virtual WAN VPN sites
	"Microsoft.Network/expressRouteGateways/read",                         // Virtual WAN ExpressRoute gateways
	"Microsoft.Network/expressRouteGateways/expressRouteConnections/read", // their circuit connections
	"Microsoft.Network/expressRouteCircuits/read",                         // circuits and peerings
	"Microsoft.Network/virtualNetworkGateways/read",                       // VPN and ExpressRoute gateways in a VNet
	"Microsoft.Network/connections/read",                                  // gateway connections
	"Microsoft.Network/privateDnsZones/read",                              // Private DNS zones
	"Microsoft.Network/privateDnsZones/virtualNetworkLinks/read",          // their VNet links
	"Microsoft.Network/privateDnsZones/ALL/read",                          // their record sets
	"Microsoft.Network/dnsResolvers/read",                                 // DNS Private Resolver
	"Microsoft.Network/dnsResolvers/inboundEndpoints/read",                // inbound endpoints
	"Microsoft.Network/dnsResolvers/outboundEndpoints/read",               // outbound endpoints
	"Microsoft.Network/dnsForwardingRulesets/read",                        // forwarding rulesets
	"Microsoft.Network/dnsForwardingRulesets/forwardingRules/read",        // their rules
	"Microsoft.Network/dnsForwardingRulesets/virtualNetworkLinks/read",    // their VNet links
	"Microsoft.Network/localNetworkGateways/read",                         // on-prem ends of VPNs
	// Path Analyzer: VMs (through their network interfaces) and network security groups.
	"Microsoft.Network/networkInterfaces/read",     // VM addresses, subnets and the NSG on the NIC
	"Microsoft.Network/networkSecurityGroups/read", // NSG rules and the subnets they are on
}

// RoleDefinition is the custom role, in the form `az role definition create` takes.
func RoleDefinition() []byte {
	acts := append([]string(nil), Actions...)
	sort.Strings(acts)
	role := map[string]any{
		"Name":             "PathSight Network Reader",
		"IsCustom":         true,
		"Description":      "Read-only access to the network settings PathSight maps: VNets, peerings, route tables, Azure Firewall, Virtual WAN, VPN and ExpressRoute gateways, Private DNS, DNS Private Resolver, network interfaces and network security groups. Generated from internal/azure/actions.go.",
		"Actions":          acts,
		"NotActions":       []string{},
		"DataActions":      []string{},
		"NotDataActions":   []string{},
		"AssignableScopes": []string{"/subscriptions/00000000-0000-0000-0000-000000000000"},
	}
	b, _ := json.MarshalIndent(role, "", "  ")
	return append(b, '\n')
}
