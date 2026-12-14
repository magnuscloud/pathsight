# Azure permissions

PathSight only makes GET calls to Azure Resource Manager. The built-in **Reader** role on each subscription is enough, and the safest built-in choice.

[`pathsight-reader-role.json`](pathsight-reader-role.json) is a narrower custom role with exactly the read permissions the scan uses. It is generated from `internal/azure/actions.go`, and a test fails if the code calls something the list does not cover, so it cannot drift. To use it, put your subscription ID in `AssignableScopes`, then:

```sh
az role definition create --role-definition deploy/azure/pathsight-reader-role.json
az role assignment create --assignee <user or group> --role "PathSight Network Reader" --scope /subscriptions/<id>
```

Notes:
- Reading a firewall policy's rule collection groups, and a firewall with classic rules, returns the rules in Azure's answer. PathSight keeps only the names of the groups and collections and drops the rules.
- Azure's "effective routes" of a network interface are only available through a POST action (`networkInterfaces/effectiveRouteTable/action`), which Reader does not allow and PathSight never calls. PathSight calculates the effective routes of each subnet from the VNet, its peerings, its route table and the gateways or Virtual WAN hub it uses instead.
- Gateways' learned routes and BGP peer status, a Virtual WAN hub's effective routes and an ExpressRoute circuit's route and ARP tables are POST actions too, so they are not read. BGP status of a circuit peering shows as unknown.
- Private DNS zones, DNS Private Resolvers and DNS forwarding rulesets are read with GET only; PathSight never sends a DNS query, so the DNS Explorer's answers are calculated.
- Network interfaces and network security groups (`networkInterfaces/read`, `networkSecurityGroups/read`) are read for Path Analyzer's VM pickers and port checks. A VM's name is taken from the ID its network interface points at, so no compute permission is needed. If either read is denied, port checks in that subscription show as skipped, never as allowed.
- VNet gateways, local network gateways and connections are found through the subscription's resource list (`Microsoft.Resources/subscriptions/resources/read`), then read one by one.

[`sandbox/`](sandbox/) holds a small test network and its cost.
