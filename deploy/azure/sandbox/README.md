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
