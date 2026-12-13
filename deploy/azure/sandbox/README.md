# PathSight Azure sandbox

A small hub-and-spoke network to test PathSight's Azure scan end to end. The commands below run with your own `az login`. It was first run on 13 Dec 2026: all four checks below matched, and the resource group was deleted the same sitting (about $0.40).

## What it creates (one resource group)

| Resource | Why |
|---|---|
| Hub VNet `10.50.0.0/16` with `AzureFirewallSubnet`, `AzureFirewallManagementSubnet`, `snet-shared` | the hub |
| Azure Firewall **Basic** + 2 Standard public IPs | firewall and its next-hop IP |
| Firewall policy (Basic) with one rule collection group `rcg-baseline` | PathSight shows its name only |
| Spoke A VNet `10.51.0.0/16`, route table sending `0.0.0.0/0` to the firewall | the UDR case |
| Spoke B VNet `10.52.0.0/16`, no route table | the deliberate gap (goes straight to the internet), like the demo |
| Peerings hub to each spoke, both directions, forwarded traffic allowed | hub/spoke detection |
| Private DNS zone `sandbox.pathsight.internal` linked to all three VNets | for the DNS milestone later |

No VMs, VPN or ExpressRoute gateways, Bastion or NAT gateways.

## Cost

| Item | Price (list, US regions; Central India may differ slightly) |
|---|---|
| Azure Firewall Basic | about $0.395 per hour, billed per started hour |
| 2 Standard static public IPs | about $0.005 per hour each |
| Firewall data processed | about $0.065 per GB (the test sends no traffic) |
| VNets, peerings, route tables, firewall policy | free (peering charges only for traffic) |
| Private DNS zone | about $0.50 per month, prorated |

So about **$0.41 an hour, roughly $10 a day** if left running. The cheapest way is to create it, scan, and delete the resource group in the same sitting: a 3-hour test costs about **$1.25**. Deleting the resource group stops every charge.

## Commands (PowerShell on Windows, from the repo root)

```powershell
az login
az account set --subscription "<your subscription name or ID>"

# 1. A $20 budget with e-mail alerts first (only warns, stops nothing)
$start = (Get-Date -Day 1).ToString("yyyy-MM-01")
az deployment sub create --name pathsight-budget --location centralindia `
  --template-file deploy/azure/sandbox/budget.bicep `
  --parameters contactEmail="<your e-mail>" startDate=$start

# 2. The resource group, then a dry run that creates nothing
az group create --name rg-pathsight-sandbox --location centralindia --tags Purpose=pathsight-test
az deployment group what-if --resource-group rg-pathsight-sandbox --template-file deploy/azure/sandbox/main.bicep

# 3. Create it (about 10 minutes, mostly the firewall; charges start here)
az deployment group create --resource-group rg-pathsight-sandbox --template-file deploy/azure/sandbox/main.bicep

# 4. Scan read-only: in the UI open Connect Azure, choose "Use my existing az login",
#    tick the subscription, press Scan. Or from the terminal:
node pathsight.cjs ui
#    pathsight scan --azure

# 5. Delete everything (stops the charges), then check it is gone
az group delete --name rg-pathsight-sandbox --yes
az group exists --name rg-pathsight-sandbox
```

If step 1 is refused on your subscription type, stop there and check the credit balance in the portal before going on. The budget can stay (it is free); to remove it: `az consumption budget delete --budget-name pathsight-sandbox-budget`.

## What the scan should show

- 3 VNets, peerings between the hub and each spoke (connected, forwarded traffic allowed), the hub subscription detected as the hub.
- Route table `pathsight-rt-spoke-a` sending `0.0.0.0/0` to the firewall's private IP; spoke B with no route table.
- `pathsight-fw` (Basic, its private IP) with policy `pathsight-fwpolicy` and the group name `rcg-baseline` only, no rules.
- Calculated effective routes: spoke A's internet traffic goes to the firewall, spoke B's straight out. `pathsight scan --azure` prints this per subnet, and the saved scan keeps every subnet's routes under `effectiveRoutes`.

# Hybrid sandbox (milestones 3 and 4)

`hybrid.bicep` adds what the Virtual WAN, VPN and DNS screens read. It is a separate template for a separate resource group, so it does not need the firewall sandbox above (or its cost). Nothing in it has been run yet.

## What it creates (resource group `rg-pathsight-hybrid`)

| Resource | Why |
|---|---|
| Hub VNet `10.60.0.0/16` with `GatewaySubnet`, two resolver subnets and `snet-shared` | the hybrid hub |
| VPN gateway **VpnGw1AZ**, route-based, BGP on (ASN 65515), one zone-redundant Standard public IP | gateway, SKU and BGP on the Hybrid screen |
| Local network gateway `10.70.0.0/16` at `203.0.113.10` and an IPsec connection to it | the on-prem site; that address is reserved for documentation and never answers, so the tunnel stays **down** on purpose, like the demo |
| Spoke VNet `10.61.0.0/16`, peered with the hub, using the hub's gateway, DNS server set to the resolver's inbound endpoint | gateway transit and custom DNS |
| Private DNS zone `hybrid.pathsight.internal` with `app` = `10.61.1.4`, linked to hub and spoke | the zone that answers |
| DNS Private Resolver: inbound endpoint `10.60.1.4`, outbound endpoint, a ruleset forwarding `corp.example` to `10.70.0.53`, linked to the hub | the rule that decides, and the path to on-prem DNS |
| Optional (`deployVwan`, on by default): a Standard Virtual WAN, hub `10.62.0.0/23`, and VNet `10.63.0.0/16` connected to it | Virtual WAN hub and its connection |

No ExpressRoute: a circuit needs a provider and is billed monthly, so the demo and the tests cover it. No VMs, so no traffic.

## Cost

I could not read Azure's own price list from here, so these are approximate list prices; check them in the [pricing calculator](https://azure.microsoft.com/pricing/calculator/) for your region before you start.

| Item | Approximate price |
|---|---|
| VPN gateway VpnGw1AZ | about $0.19 to $0.36 an hour (AZ gateways have been priced at or above the non-AZ VpnGw1 rate of about $0.19), billed per started hour |
| DNS Private Resolver | about $0.25 an hour per endpoint, so about $0.50 an hour for inbound plus outbound; the ruleset is about $2.50 a month |
| Standard Virtual WAN hub (optional) | about $0.25 an hour |
| Standard public IP | about $0.005 an hour |
| VNets, peerings, local network gateway, connection, private DNS zone | free or a few cents (the zone is about $0.50 a month, prorated) |

So about **$0.95 to $1.15 an hour** with the Virtual WAN hub, or **$0.70 to $0.90** without it. The gateway takes 30 to 45 minutes to create and about as long to delete, so a test sitting is about 3 hours, roughly **$3 to $4**. Left running for a day it is roughly **$23 to $28**, more than the $20 budget, which only warns. Delete the resource group in the same sitting.

## Commands (PowerShell, from the repo root)

```powershell
az login
az account set --subscription "<your subscription name or ID>"

# 1. The resource group, then a dry run that creates nothing
az group create --name rg-pathsight-hybrid --location centralindia --tags Purpose=pathsight-test
$key = [guid]::NewGuid().ToString("N")
az deployment group what-if --resource-group rg-pathsight-hybrid --template-file deploy/azure/sandbox/hybrid.bicep --parameters sharedKey=$key
#    Without the Virtual WAN hub: add  deployVwan=false

# 2. Create it (30 to 45 minutes, mostly the gateway; charges start here)
az deployment group create --resource-group rg-pathsight-hybrid --template-file deploy/azure/sandbox/hybrid.bicep --parameters sharedKey=$key

# 3. Scan read-only: Connect Azure, "Use my existing az login", tick the subscription, Scan.
#    Or: pathsight scan --azure

# 4. Delete everything (stops the charges; the gateway takes a while), then check it is gone
az group delete --name rg-pathsight-hybrid --yes
az group exists --name rg-pathsight-hybrid
```

If the Virtual WAN connection fails because the hub is still provisioning its router, run step 2 again; it only adds what is missing.

## What the scan should show

- **Hybrid Connectivity:** gateway `pathsight-vpngw` (VPN, VpnGw1AZ, BGP, ASN 65515), the on-prem site `10.70.0.0/16`, and connection `pathsight-cn-onprem` with its tunnel **down**. With `deployVwan`, the Virtual WAN hub `pathsight-vhub` with its connection to `pathsight-vnet-vwan-spoke`.
- **Topology map:** hub and spoke joined by peering with gateway transit, the gateway, the VPN link drawn as down to the on-prem site, and the Virtual WAN hub with its spoke.
- **DNS Explorer:** from the spoke, `app.hybrid.pathsight.internal` is answered by the private zone (`10.61.1.4`); `host.corp.example` is decided by the forwarding rule and sent to `10.70.0.53`, and the path to that server goes over the VPN that is down.
- **Path Analyzer:** spoke to on-prem goes through the hub's VPN gateway and shows the down tunnel.
- **Findings:** the down VPN tunnel.
