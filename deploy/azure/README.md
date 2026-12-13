# Azure permissions

PathSight only makes GET calls to Azure Resource Manager. The built-in **Reader** role on each subscription is enough, and the safest built-in choice.

[`pathsight-reader-role.json`](pathsight-reader-role.json) is a narrower custom role with exactly the read permissions the scan uses. It is generated from `internal/azure/actions.go`, and a test fails if the code calls something the list does not cover, so it cannot drift. To use it, put your subscription ID in `AssignableScopes`, then:

```sh
az role definition create --role-definition deploy/azure/pathsight-reader-role.json
az role assignment create --assignee <user or group> --role "PathSight Network Reader" --scope /subscriptions/<id>
```

Notes:
- Reading a firewall policy's rule collection groups, and a firewall with classic rules, returns the rules in Azure's answer. PathSight keeps only the names of the groups and collections and drops the rules.
- Azure's "effective routes" of a network interface are only available through a POST action (`networkInterfaces/effectiveRouteTable/action`), which Reader does not allow and PathSight never calls. PathSight calculates the effective routes of each subnet from the VNet, its peerings and its route table instead.

[`sandbox/`](sandbox/) holds a small test network and its cost.
