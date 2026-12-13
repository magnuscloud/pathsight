# Azure support (plan)

Goal: scan a private Azure sandbox read-only and test every PathSight screen end to end there. Same rules as AWS: only GET/list calls, local-first, loopback UI, per-subscription cache, Redact, unscanned subscriptions are "unknown", never reachable/unreachable.

## Sign-in and picking (mirrors Connect AWS)
- Device-code sign-in against Microsoft Entra ID (no secrets stored; tokens in ~/.pathsight, 0600). Optional: reuse an existing `az login` token.
- List tenants and subscriptions, show the roles the person holds on each, pick subscriptions. Reader is the recommended role; Network-affecting roles are flagged like non-read-only AWS roles.
- Same incremental scan cache and Rescan semantics, keyed by subscription ID.

## Mapping onto the shared graph (Ref.Provider = "azure"; Account = subscription, Region = Azure location)
| Azure | Graph |
|---|---|
| VNet, subnets, route tables (UDRs), effective routes per NIC | VPC, subnets, route tables |
| VNet peering | peering edge (like TGW/VPC peering) |
| Virtual WAN, virtual hubs, hub route tables, connections | transit gateway, attachments, TGW route tables |
| Azure Firewall + Firewall Policy (rule collection group names only) | Network Firewall |
| VPN gateway, ExpressRoute circuits, peerings and BGP state, ER gateways | VPN, Direct Connect, VIFs |
| NAT gateway, public IPs, load balancers, Application Gateway / Front Door | internet ingress/egress edge |
| Private DNS zones and VNet links, DNS Private Resolver inbound/outbound endpoints and forwarding rulesets | Route 53 zones, Resolver endpoints and rules |

Out of scope at first: NSGs (same as AWS SGs/NACLs), Azure Firewall rule evaluation, Route Server, non-network services.

## Milestones
1. Auth + subscription picker + cache, and a demo Azure estate. (done)
2. Collectors: VNets, peering, route tables, effective routes, firewalls. (done; effective routes are calculated from UDRs and peerings, see below)
3. Virtual WAN and hubs, VPN/ExpressRoute.
4. Private DNS and DNS Private Resolver.
5. Path Analyzer and Findings use the shared graph, so AWS and Azure paths (including AWS<->Azure over on-prem or VPN) work together.

## What you need in the sandbox
- A subscription you own, and a user with Reader on it (Owner is fine, we only read).
- A small test network that makes the screens interesting: a hub VNet and two spoke VNets with peering, a UDR sending 0.0.0.0/0 to an Azure Firewall, a VNet gateway or a Virtual WAN hub (VPN gateway costs money; deallocate when done), a Private DNS zone linked to the VNets, and optionally a DNS Private Resolver. The first version (hub, two spokes, firewall, UDR, Private DNS; no gateway yet) is in [deploy/azure/sandbox](../deploy/azure/sandbox/README.md).
- Entra tenant ID and which subscriptions to include. Your sign-in must be allowed to use device-code flow (some tenants block it; tell me if so).
- Network access from the laptop to login.microsoftonline.com and management.azure.com.

## Effective routes
Azure returns a NIC's effective routes only through `Microsoft.Network/networkInterfaces/effectiveRouteTable/action`, a POST that Reader does not allow and that breaks the GET-only rule. PathSight therefore calculates each subnet's routes: the VNet's own ranges, connected peerings, Azure's default system routes (0.0.0.0/0 to Internet, reserved ranges to None), then the subnet's UDRs, which win on the same prefix. Routes learned over BGP from VPN or ExpressRoute gateways are not included until milestone 3. Calling the POST action would need an explicit, named exception to the read-only rule.

## Permissions
[deploy/azure/pathsight-reader-role.json](../deploy/azure/pathsight-reader-role.json) is generated from `internal/azure/actions.go`, and a test fails if the collectors call anything the role does not cover. The sandbox for testing is in [deploy/azure/sandbox](../deploy/azure/sandbox/README.md).
