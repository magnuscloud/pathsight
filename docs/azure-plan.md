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
3. Virtual WAN and hubs, VPN/ExpressRoute. (done; see Gateways below)
4. Private DNS and DNS Private Resolver. (done; see DNS below)
5. Path Analyzer and Findings use the shared graph, so AWS and Azure paths (including AWS<->Azure over on-prem or VPN) work together.

## What you need in the sandbox
- A subscription you own, and a user with Reader on it (Owner is fine, we only read).
- A small test network that makes the screens interesting: a hub VNet and two spoke VNets with peering, a UDR sending 0.0.0.0/0 to an Azure Firewall, a VNet gateway or a Virtual WAN hub (gateways cost money and take 30 to 45 minutes to create; delete when done), a Private DNS zone linked to the VNets, and optionally a DNS Private Resolver. The sandbox (hub, two spokes, firewall, UDR, Private DNS, and optional gateway and resolver parts with their cost) is in [deploy/azure/sandbox](../deploy/azure/sandbox/README.md).
- Entra tenant ID and which subscriptions to include. Your sign-in must be allowed to use device-code flow (some tenants block it; tell me if so).
- Network access from the laptop to login.microsoftonline.com and management.azure.com.

## Effective routes
Azure returns a NIC's effective routes only through `Microsoft.Network/networkInterfaces/effectiveRouteTable/action`, a POST that Reader does not allow and that breaks the GET-only rule. PathSight therefore calculates each subnet's routes: the VNet's own ranges, connected peerings, Azure's default system routes (0.0.0.0/0 to Internet, reserved ranges to None), then the subnet's UDRs, which win on the same prefix. Since milestone 3 the routes a subnet gets from gateways are added too (see Gateways). Calling the POST action would need an explicit, named exception to the read-only rule.

## Gateways (milestone 3)
PathSight reads, with GET only:
- Virtual WAN hubs (as transit gateways with kind `virtual-hub`), their VNet connections, hub route tables (static routes) and routing intent;
- Virtual WAN VPN gateways, their VPN connections and link connection status, VPN sites, and ExpressRoute gateways and their connections;
- VNet gateways (VPN and ExpressRoute, with SKU, active-active, BGP, public IPs), local network gateways and gateway connections (IPsec, VNet-to-VNet, ExpressRoute), found through the subscription's resource list;
- ExpressRoute circuits (provider, peering location, bandwidth, SKU) and their peerings (type, VLAN, primary and secondary peer addresses, route filter prefixes).

What Azure only serves through POST actions is **not** read: a gateway's learned routes and BGP peer status (`virtualNetworkGateways/getLearnedRoutes`, `getBgpPeerStatus`), a hub's effective routes (`virtualHubs/effectiveRoutes`) and a circuit's route tables and ARP tables (`expressRouteCircuits/peerings/routeTables`, `arpTables`). So BGP state of a circuit peering shows as **unknown**, never as up.

Instead PathSight calculates:
- **Gateway routes on a subnet:** a VNet uses its own gateways, and those of a peered VNet when its peering has "use remote gateways" on. A VPN connection adds the ranges on its local network gateway or VPN site; an ExpressRoute circuit adds the on-prem ranges of the client file, marked **assumed**. A route table with gateway route propagation off gets none of these. On the same prefix a UDR wins over a gateway route, which wins over a system route.
- **Hub routes:** each Virtual WAN hub route table gets the ranges of the connections that propagate into it (VNet address space, VPN site ranges, client-file ranges for ExpressRoute, assumed), and a VNet connected to a hub gets the hub's routes and its routing intent.
- **On-prem sites:** the ranges a VPN connection reaches become an on-prem site ("On-prem via Azure VPN").
- **Resilience:** the Hybrid Connectivity screen groups ExpressRoute circuits by gateway. A circuit is always two links at one peering location, so one circuit is "single location" and the next tier needs a second circuit at another location.

## DNS (milestone 4)
PathSight reads, with GET only:
- Private DNS zones (as private hosted zones), their record sets (A, AAAA, CNAME; SOA is left out) and their virtual network links, with auto-registration;
- DNS Private Resolvers with their inbound endpoints (private IPs and subnets) and outbound endpoints;
- DNS forwarding rulesets, their forwarding rules (domain, target servers and ports, disabled rules skipped) and their virtual network links (as rule associations);
- each VNet's custom DNS servers (as DHCP options, like AWS).

The **DNS Explorer** screen answers "which rule or zone decides this name from this VPC or VNet", with the same logic for AWS and Azure:
1. The VPC or VNet's DNS settings: the cloud's own resolver (AmazonProvidedDNS or 168.63.129.16) or custom DNS servers. With custom servers PathSight checks that the subnet has a route to them, and if a server is a Resolver inbound endpoint it carries on as if the query started in the resolver's VNet; any other server is "not checked" (on-prem or a VM).
2. The most specific private zone linked to the VNet and the most specific forwarding rule associated with it. A rule wins over a zone of the same or a shorter domain, and the zone is marked "overridden by the rule".
3. A forwarded query shows its outbound endpoint and the network path to the target, from the effective routes; the target DNS server itself is "not checked", because PathSight only reads the cloud side. A zone answers with its record, or NXDOMAIN, because a private zone does not fall through to public DNS. Otherwise the name is "resolved on the internet: not checked".
4. Gaps: other VPCs or VNets of the same cloud that miss the rule, private zones or rules for the name that exist but are not linked here, and custom DNS servers with no route.

Every answer is labelled calculated: PathSight never sends a DNS query.

## Permissions
[deploy/azure/pathsight-reader-role.json](../deploy/azure/pathsight-reader-role.json) is generated from `internal/azure/actions.go`, and a test fails if the collectors call anything the role does not cover. The sandbox for testing is in [deploy/azure/sandbox](../deploy/azure/sandbox/README.md).
