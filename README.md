# PathSight – Network & DNS Intelligence

PathSight maps how traffic and DNS queries flow between the accounts of an AWS hub-and-spoke estate, Azure subscriptions and on-prem. It is **strictly read-only**: it only makes `Describe`, `List`, `Get` and `Search` calls, its local API rejects everything but `GET` (apart from Connect, Quit and Update, which only change PathSight's own files on this computer), and it never sends a packet. Paths are *calculated* from saved configuration.

It is a sibling of [Wayfinder](https://github.com/magnuscloud/wayfinder) and [Kurix](https://github.com/magnuscloud/kurix): local-first, a Go engine with a React UI embedded via `go:embed`, a `pathsight.cjs` launcher, AWS SSO device flow, isolated per-user config, a demo estate and tests that never call AWS.

## Try it

```sh
node pathsight.cjs ui --demo     # builds on first run (needs Go 1.24+ and Node 18+), opens http://127.0.0.1:9200
# or
make build && ./bin/pathsight demo
./bin/pathsight demo --azure     # the Azure demo
./bin/pathsight demo --both      # AWS and Azure together, to trace paths across clouds
```

The demo is a Contoso-style estate with deliberate flaws (single-location Direct Connect LAG, a BGP session that is down, a firewall endpoint missing in one AZ, appliance mode off, a spoke without the on-prem DNS rule, overlapping CIDRs, a leaky TGW propagation, an account that could not be read).

## Start in the background, Update and Quit

### Run it in the background

```sh
node pathsight.cjs ui --background   # starts PathSight with no window and returns; -b for short
node pathsight.cjs stop              # stops it (add --port if you started it on another port)
```

Run these from the PathSight folder (your git clone). The flags you use with `ui` work here too, for example `node pathsight.cjs ui --background --demo` or `--redact`.

In the background PathSight keeps running after you close the terminal, and writes its log to `state/ui.log` in PathSight's folder (`~/.pathsight`, or `PATHSIGHT_HOME`). Running `ui` again while it runs just opens the browser; if the code has changed since, or you asked for `--demo` or `--redact` and the running one wasn't started that way, it restarts PathSight in its place.

**Windows (PowerShell).** From the PathSight folder:

```powershell
cd "C:\path\to\pathsight"
node pathsight.cjs ui --background
# later
node pathsight.cjs stop
```

The log is `$env:USERPROFILE\.pathsight\state\ui.log` (`Get-Content $env:USERPROFILE\.pathsight\state\ui.log -Tail 30` shows the end). To get a Desktop icon that starts PathSight in the background with no terminal window left open, run this once from the PathSight folder:

```powershell
$repo = (Get-Location).Path
$lnk  = Join-Path ([Environment]::GetFolderPath("Desktop")) "PathSight.lnk"
$sh   = (New-Object -ComObject WScript.Shell).CreateShortcut($lnk)
$sh.TargetPath       = (Get-Command node).Source
$sh.Arguments        = 'pathsight.cjs ui --background'
$sh.WindowStyle      = 7
$sh.WorkingDirectory = $repo
$sh.Description      = "PathSight - Network & DNS Intelligence"
$sh.Save()
```

Double-click it: PathSight starts in the background and the browser opens at http://127.0.0.1:9200. Double-click again later and it just opens the browser. Keep the folder where it is (move it and you re-run the snippet); re-running the snippet overwrites the old shortcut. For the demo estate use `'pathsight.cjs ui --background --demo'`.

**macOS and Linux.**

```sh
cd /path/to/pathsight
node pathsight.cjs ui --background
node pathsight.cjs stop
tail -n 30 ~/.pathsight/state/ui.log   # the log
```

To start it when you log in, add `cd /path/to/pathsight && node pathsight.cjs ui --background --no-browser` to a login item (macOS) or your desktop's autostart (Linux).

### Update and Quit in the UI

The version shows at the top left, beside the name, as `v0.1.0`; hover it to see the commit. The top right has two buttons:

- **Update** checks `main` on GitHub for a newer PathSight, lists what changed, and on **Update and restart** pulls it (fast-forward only), rebuilds and restarts. The page reloads by itself. If the build fails, your clone goes back to where it was and PathSight keeps running the old version. It shows **Update (N new)** when it finds new commits; it checks a few seconds after start and then every 6 hours.
- **Quit** stops PathSight on this computer. Your sign-ins, settings and saved scans stay. Start it again with `node pathsight.cjs ui --background` or your shortcut.

Update works only when PathSight was started with `node pathsight.cjs ui` (in the background or not) from a git clone on branch `main` with no uncommitted changes to tracked files; otherwise the button explains what is in the way and changes nothing. It needs `git`, Go and Node on your PATH, and uses your normal git sign-in without asking for a password. Started any other way (for example `./bin/pathsight serve`), Quit still works and Update says how to update by hand: `git pull`, then start it again.

Both buttons only answer PathSight's own page on this computer: a request from another website, another port, or without PathSight's own header is refused, and Quit and Update also need the confirmation that only their dialogs send (`node pathsight.cjs stop` sends it for you).

### Version

`node pathsight.cjs --version` (or `version`) prints the version with the commit it was built from, for example `pathsight 0.1.0+9c2be7d`. The number is kept by hand in `internal/version/version.go`. Raise it with every change pushed to `main`: the third number for fixes, the second for features, and end the commit subject with it in brackets, like `Add region picker (0.2.0)`.

## Scan a real estate

**In the UI:** run `node pathsight.cjs ui`, open **Connect AWS**, enter your SSO start URL and the Identity Center region (prefilled from a Wayfinder client file if you have one), and approve the code in your browser. PathSight then lists every account you can reach and the roles (permission sets) you have in each. Accounts with a read-only-looking role (ReadOnlyAccess, ViewOnlyAccess, SecurityAudit, ...) are ticked for you; you can change the role per account, and a role that may allow changes is flagged. Press **Scan** to read the chosen accounts.

**From the terminal:**

```sh
pathsight login --start-url https://my-org.awsapps.com/start --region eu-west-1   # SSO device flow
pathsight sts                       # or paste temporary credentials for one account
pathsight accounts                  # what can be scanned; --skip / --include to choose
pathsight scan                      # read-only; saves ~/.pathsight/scans/<time>-<name>.json
pathsight serve                     # the local UI on http://127.0.0.1:9200
```

- Wayfinder client files (`~/.wayfinder/clients/*.yaml`) are reused for the SSO portal and roles. An optional `pathsight:` block adds regions, on-prem sites and hub/spoke overrides:

  ```yaml
  pathsight:
    regions: [eu-west-1, eu-central-1]
    onprem:
      - name: HQ
        cidrs: [10.0.0.0/16]
        dns_servers: [10.0.0.53]
        dns_domains: [corp.example.com]
    accounts: ["222222222222", "333333333333"]   # allowlist: only these accounts are offered, scanned and shown
    profile:                                      # optional client settings, all plain variables
      stages: [prod, nonprod, dev]                # column order on the Overview
      stage_labels: { nonprod: INT }              # how a stage is named on screen
      requested_rules:                            # the firewall rules teams asked for, to compare with what is active
        source: request tool export
        file: requested-rules.yaml                # relative to this client file; or list `rules:` here
        sync_window: every 4 hours                # newer requests show as pending sync, older ones as missing
      dns:
        hub_vpcs: [vpc-0shared000000001]          # default: the VPCs with an inbound Resolver endpoint
        zone_suffixes: [internal.example.com]     # private zones are expected under these
        legacy_suffixes: [legacy.example.net]     # older domains teams should move off
  accounts:
    - { name: net-hub, id: "111111111111", role: ReadOnly, pathsight_role: hub }
  ```

  A requested rule has `destination` (a CIDR or a name), `proto`, `port` and optionally `ips`, `source`, `account`, `stage`, `region`, `rule_group`, `requested_at` (date or RFC 3339 time) and `removed: true` for a withdrawn request. Nothing in the profile is required, and no client is built in.
- **Regions.** By default a scan reads every region enabled in each account. To narrow it, press **Change regions** on Connect AWS, choose **Only these regions** and tick them. The list comes from the account itself (EC2 `DescribeRegions`, read-only), and each region shows what the last scan found there: resources, nothing, or every call refused. A region where every call was refused and nothing was found is marked blocked, and named "blocked by organisation policy" when AWS said an explicit deny or a service control policy refused it, so regions an SCP denies can be left out and stop filling **Skipped**. Shortcuts pick the regions with resources or everything except the blocked ones. The choice is saved in `~/.pathsight/setup.json` (`POST /api/v1/setup/regions`; `GET` lists the choices) and applies to every later scan; accounts read with other regions are scanned again. Which list a scan reads, in order: `pathsight scan --regions` for that one run, then `pathsight.regions` in the client file, then the choice saved in the UI, else every enabled region. Connect AWS shows which one is in force, and says so when the client file's list wins over the UI choice. Azure needs no region setting: PathSight reads each subscription with subscription-wide calls, so a region policy does not cause skipped calls there.
- The role is chosen per account; read-only permission sets are preferred. [`deploy/iam/pathsight-readonly.json`](deploy/iam/pathsight-readonly.json) is the narrow policy that covers every call (generated from the code by `deploy/iam/gen.py`, so it cannot drift).
- **Scans are incremental.** Each account's result is cached in `~/.pathsight/cache/accounts` with a status: `ok` (read completely), `partial` (some calls denied or failed) or `failed` (could not be read). The next scan skips `ok` accounts and reads only new, partial and failed ones, so the same accounts do not get re-read every time and the problem accounts stand out (Connect AWS, Topology and Diagnostics all show status, age and the first error). A changed role or region list also triggers a rescan, and so does an entry written before the scan read instances and filters (each such account is read once more). `pathsight scan --rescan <id,...>` reads just those accounts, `--refresh` reads everything, `--max-age 24h` treats older entries as stale, and `pathsight cache` shows or forgets entries. In the UI use the per-account **Rescan** button or **Rescan all**.
- A missing permission or failed call is recorded as **skipped** and shown as such, never as passed.
- Everything stays on your machine. Snapshots and the pasted-key file are mode `0600`, and the server refuses to listen on anything but loopback and answers only `localhost` Host headers (DNS-rebinding guard).

## Azure (milestones 1 to 5)

`pathsight demo --azure` shows a small Azure hub-and-spoke demo. With a real sign-in, open **Connect Azure**: sign in with a device code, or choose "Use my existing az login" to borrow the token of an `az login` already on this computer (nothing is stored; only `az account show` and `az account get-access-token` are ever run). Subscriptions are listed with a Reader-level check, and you choose which to scan and can set a stage.

Then press **Scan** on Connect Azure, or run `pathsight scan --azure`. PathSight reads VNets, subnets, VNet peerings (with their forwarding and gateway settings), route tables (UDRs), Azure Firewalls (SKU, private IP, and the firewall policy's rule collection groups with their network and application rules), Virtual WAN hubs with their connections, route tables and routing intent, VPN and ExpressRoute gateways, local network gateways and VPN sites, connections, ExpressRoute circuits with their peerings, Private DNS zones with their records and VNet links, DNS Private Resolvers with their endpoints, forwarding rulesets and their rules, and each VNet's custom DNS servers, plus network interfaces (with the VM each belongs to, its private IPs and application security groups) and network security groups with their rules, for Path Analyzer's VM pickers and port checks. Each subscription is cached with the same `ok` / `partial` / `failed` status as AWS accounts, and a denied call is recorded as skipped. Effective routes are calculated from the VNet, its peerings, its route table and the gateways or Virtual WAN hub it uses, because Azure only serves a NIC's effective routes, a gateway's learned routes and BGP status through POST actions, which PathSight never calls; ExpressRoute ranges come from the client file and are marked assumed, and BGP status shows as unknown. **Hybrid Connectivity** shows Direct Connect and ExpressRoute resilience tiers, virtual interfaces and circuit peerings with BGP, VPN tunnels, gateways, Virtual WAN hubs and on-prem sites for AWS and Azure. **DNS Explorer** resolves a name from a chosen VPC or VNet and shows, step by step, which forwarding rule or private zone decides it, the network path to the DNS server it forwards to, and gaps such as a VNet missing the rule (see [DNS](docs/azure-plan.md#dns-milestone-4)). Everything is read-only: Reader is enough, and [deploy/azure](deploy/azure/README.md) has a narrower custom role and a small [sandbox](deploy/azure/sandbox/README.md) with its cost.

## Path Analyzer and Findings

**Path Analyzer** traces a flow between a VPC or VNet, an on-prem site and the internet: the forward and return path hop by hop, the route that decided each hop, the firewall on the way, links crossed, and a verdict labelled *calculated*. It flags asymmetric paths and firewalls that only one direction goes through, and shows a hop behind an unscanned account as **unknown**, never as reachable. With an AWS scan and an Azure scan saved, the newest of each are joined, so AWS to Azure paths over on-prem can be traced (`pathsight demo --both` shows this). **Findings** lists what the rules (versioned, ruleset `2026.12.1`) found, by severity, with evidence, impact, a fix and a link to trace the path; checks that had nothing to look at are listed as skipped, never as passed.

**Instances, targets and ports.** Source and destination each offer, per VPC or VNet, *any address* in it or one of its EC2 instances or Azure VMs (by name and private IP); picking one traces from that instance's own subnet and address. The on-prem and internet groups list ready-made targets (a public DNS server on tcp/443 and each site's DNS servers on udp/53) and the ones you add under **Your internet and on-prem targets** (a name, internet or an on-prem site, an IPv4 address, a protocol and a port; kept in your browser only). Give a protocol and port (or ICMP) and the trace also checks the filters at both ends: security groups (stateful) and the subnet's network ACL (stateless, including the reply on ephemeral ports) on AWS, and the subnet's and the network interface's network security groups (priority order, service tags, default rules) on Azure. A port that a filter blocks makes the flow **not reachable** even where the routes connect; a filter that could not be read (for example `ec2:DescribeSecurityGroups` denied) is **skipped** and makes the verdict **unknown**, never reachable. The rules of AWS Network Firewall and Azure Firewall on the path are evaluated too (see below); on-prem filters and network ACLs on subnets the path only crosses are not, and the result says so. `GET /api/v1/paths/trace` takes `fromInstance`, `toInstance`, `proto` and `port` for the same thing. See [Paths and findings](docs/azure-plan.md#paths-and-findings-milestone-5).

## Overview, Firewall insights and DNS & domains

The sidebar is grouped into **Analyze** (Overview, Path analysis, Firewall insights, DNS & domains), **Explore** (Topology, Hybrid connectivity, DNS explorer, Findings, Reports) and **Collect** (Connect AWS, Connect Azure, Diagnostics). With a scan saved, the UI opens on the Overview.

- **Overview**: accounts scanned and those with permission gaps, networks and regions, transit attachments and routing findings, firewall rules read and to review, DNS zones and issues, and a stage by region grid of **healthy paths**. Healthy paths is the share of reachable paths, out of the paths traced from each scanned workload network (hubs, firewalls and shared services left out) to each on-prem site in the client file, to the inbound DNS resolver and, where there is internet egress, to the internet; it is calculated from routes and gateways, without ports. Click a cell for the failing paths and a link to trace each one. Below: top findings, a dependency snapshot and the collection run of every account.
- **Firewall insights**: each AWS Network Firewall and Azure Firewall with its policy, evaluation order, default action and rule groups; every rule in evaluation order, marked **shadowed** (an earlier rule always decides first), **broad** (wide sources and destinations), **not evaluated** (options PathSight does not read, such as packet content) and, with `requested_rules` set, **withdrawn but still active** or **not requested**. **Requested vs active** puts each requested rule next to what the firewall does with that flow: active, pending sync (newer than the sync window), missing, not effective (an earlier rule decides) or drift.
- **DNS & domains**: private zones with their records, linked networks and whether the hub is linked (on-prem lookups through the inbound Resolver need it), overlapping zones, a zone hidden by a forwarding rule, empty and unlinked zones, zones outside `zone_suffixes` or still under `legacy_suffixes`, and forwarding rules with the spokes that do not use them.
- **Path analysis** opens a result with the verdict (routes and port check together), the hops as a strip, the **first blocking evidence**, each firewall's rule evaluation (the rule that decided, or the default action and the closest rule that did not match, and every rule checked), the scan's age, and **Download evidence (JSON)**. The destination can be a DNS name: it is resolved as the source network would resolve it, and a name nothing private answers is traced to the internet with 203.0.113.10 standing in for its address, so firewall domain rules (TLS SNI, HTTP host, domain lists, Azure application rules) are checked by name.

Firewall rules are read with `network-firewall:DescribeRuleGroup` on AWS (in [`deploy/iam/pathsight-readonly.json`](deploy/iam/pathsight-readonly.json)) and `Microsoft.Network/firewallPolicies/ruleCollectionGroups/read` on Azure (in Reader). A rule group that could not be read leaves a firewall's verdict **unknown**, never allowed. Rule hit counts and "unused for 30 days" need flow logs, which PathSight does not read, so they show as not available; so do DNS query counts, which need Resolver query logs. The API is `GET /api/v1/overview`, `GET /api/v1/firewall/insights` and `GET /api/v1/dns/health`; `GET /api/v1/paths/trace` takes a name in `to`.

## Topology map and Reports

**Topology** opens with a map of the estate in columns: networks, hubs (Transit Gateways, Virtual WAN hubs, hub VNets), inspection and egress, gateways, hybrid links (Direct Connect, ExpressRoute, VPN) and on-prem sites and the internet. Each box and line has a status, and a network in an account that was not scanned is drawn as **unknown**. Pick a flow (or press **Show on the map** in Path Analyzer) and its forward and return path are drawn on the map, with asymmetry and firewall bypass called out. Click a box for its details. The inventory cards and tables follow below the map.

**Reports** builds a network resilience report from the current scan: summary, topology, hybrid connectivity tiers, findings with evidence, impact and fix, and the checks that were not run. Export it as Markdown, or print it to PDF; turn on the redacted copy before sharing it. **Saved scans** lists earlier scans, and **Compare** shows what changed against one: new and resolved findings, accounts now scanned or no longer scanned, and networks added or removed. The demo includes an earlier scan, a week older, to compare with. The API is `GET /api/v1/topology/graph`, `GET /api/v1/report` and `GET /api/v1/report/compare?base=<scan id>`.

In demo mode sign-in is switched off, so Connect AWS and Connect Azure show the demo's accounts or subscriptions read-only, with stage, access and last-scan status, as the picker shows them after a scan.

## Region and stage filters

Every screen that shows scanned data has a Stage and Region filter bar (it also narrows the account list on Connect AWS). The choice is kept in the browser and follows you between pages.

Stage (dev, test, uat, prod, nonprod, sandbox, shared) is worked out from the account name, then from VPC tags (`Environment`, `Env`, `Stage`). IAM Identity Center does not expose the Organizations OU, so OU-based inference is not available. To correct a guess, use the Stage dropdown on Connect AWS, or set `pathsight_stage` on the account in the Wayfinder client file. Shared network accounts (hub, inspection, egress, shared services) and accounts that could not be scanned are never hidden by a filter.

## Sharing a screen or log safely

The AWS side often sits on a client laptop, so feedback travels as photos of the screen. Turn on **Redact** (left of the UI, or start with `--redact`) and open **Diagnostics**: account IDs, ARNs, IPs, CIDRs (prefix lengths are kept), names and domains become stable placeholders such as `ACCT-03` and `NET-02/16`; resource IDs like `vpc-0abc` stay. The Diagnostics screen uses large type and numbers each failure (`S1`, `S2`...) so you can quote it. The terminal version is `pathsight diagnostics --redact`; `pathsight scan --redact` redacts what it prints (the saved scan is untouched).

## What is in the MVP (milestone 1 of the plan)

| Done | Next milestones |
| --- | --- |
| Scaffold, CLI, launcher, CI | Path Analyzer: route walk with longest-prefix match, forward and return paths, asymmetry, "calculated" label (done, AWS and Azure) |
| SSO / STS sign-in, Wayfinder client files | The five flow types (cloud→on-prem, on-prem→cloud, internet egress and cross-account done; internet ingress needs load balancer and public IP tracing) |
| Multi-account, multi-region discovery (6×6 worker pool, partial results) | DNS resolver: which rule or zone answers a name from a VPC (done: DNS Explorer) |
| One typed graph: VPC core, EC2 instances, security groups and network ACLs, Transit Gateway (attachments, route tables, associations, propagations, routes, prefix lists, RAM, peering), Direct Connect (links, LAGs, VIFs + BGP, DX gateways, allowed prefixes, proposals), VPN, Network Firewall, load balancers, CloudFront, Route 53 and Resolver | Findings engine (versioned rules) (done) |
| Hub / spoke role detection with overrides, on-prem boundaries derived from BGP | Topology map with flow overlays (done); the Hybrid and DNS screens are done |
| Snapshots, read-only API, UI shell with the estate overview | Markdown / PDF reports with scan compare (done), Connect-AWS setup page in the UI (done) |
| Demo estate, tests with AWS fakes | |

Out of the MVP: Cloud WAN, flow logs (rule hit counts), any write call (including Reachability Analyzer and FIS). Firewall rule evaluation was added later (Firewall insights).

## Plans

- [Azure support](docs/azure-plan.md)
- [Screen mockups](docs/mockups/README.md)
- [Backlog](docs/backlog.md) (DX resilience tiering)

## Layout

```
cmd/pathsight        the binary
internal/auth        SSO device flow, STS paste, accounts, Wayfinder client files (shared with Kurix)
internal/model       the graph: one Estate of typed resources (provider field on every Ref)
internal/collect     read-only AWS collectors, scan orchestrator, finalize (dedupe, roles, on-prem)
internal/demo        the demo estates (AWS, Azure, and both joined)
internal/trace       the path tracer (Path Analyzer)
internal/findings    the findings rules
internal/topology    the topology map and flow overlays
internal/report      the resilience report and scan compare
internal/resolve     the DNS resolver (DNS Explorer)
internal/hybrid      the hybrid connectivity view
internal/snapshot    saved scans
internal/api         read-only HTTP API + embedded UI
internal/appctl      Quit and Update for the running PathSight (git fast-forward, rebuild, restart)
internal/cli         cobra commands
web/                 React + Vite + TypeScript UI
```

`make help` lists the build and test targets.
