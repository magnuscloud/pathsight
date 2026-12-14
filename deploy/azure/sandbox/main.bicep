// PathSight Azure sandbox: a small hub-and-spoke network to test every
// PathSight screen against real Azure, at the lowest cost that still has an
// Azure Firewall. Deploy into one empty resource group and delete that group
// when the test is done. See README.md for the cost and the exact commands.
//
//   hub   10.50.0.0/16  Azure Firewall (Basic) + policy with one rule collection group
//   spoke-a 10.51.0.0/16  route table sends 0.0.0.0/0 to the firewall
//   spoke-b 10.52.0.0/16  no route table: deliberately goes straight out, like the demo's flaw
//   both spokes peered with the hub (forwarded traffic allowed)
//   private DNS zone sandbox.pathsight.internal linked to all three VNets
//
// No virtual machines, gateways or other per-hour resources besides the
// firewall and its two public IPs.

param location string = resourceGroup().location
param prefix string = 'pathsight'
param tags object = {
  Environment: 'sandbox'
  Purpose: 'pathsight-test'
}

resource hub 'Microsoft.Network/virtualNetworks@2023-09-01' = {
  name: '${prefix}-vnet-hub'
  location: location
  tags: tags
  properties: {
    addressSpace: { addressPrefixes: [ '10.50.0.0/16' ] }
    subnets: [
      { name: 'AzureFirewallSubnet', properties: { addressPrefix: '10.50.1.0/26' } }
      { name: 'AzureFirewallManagementSubnet', properties: { addressPrefix: '10.50.2.0/26' } }
      { name: 'snet-shared', properties: { addressPrefix: '10.50.10.0/24' } }
    ]
  }
}

resource pipData 'Microsoft.Network/publicIPAddresses@2023-09-01' = {
  name: '${prefix}-pip-fw'
  location: location
  tags: tags
  sku: { name: 'Standard' }
  properties: { publicIPAllocationMethod: 'Static' }
}

resource pipMgmt 'Microsoft.Network/publicIPAddresses@2023-09-01' = {
  name: '${prefix}-pip-fw-mgmt'
  location: location
  tags: tags
  sku: { name: 'Standard' }
  properties: { publicIPAllocationMethod: 'Static' }
}

resource policy 'Microsoft.Network/firewallPolicies@2023-09-01' = {
  name: '${prefix}-fwpolicy'
  location: location
  tags: tags
  properties: {
    sku: { tier: 'Basic' }
  }
}

resource rcg 'Microsoft.Network/firewallPolicies/ruleCollectionGroups@2023-09-01' = {
  parent: policy
  name: 'rcg-baseline'
  properties: {
    priority: 100
    ruleCollections: [
      {
        ruleCollectionType: 'FirewallPolicyFilterRuleCollection'
        name: 'allow-spoke-to-spoke'
        priority: 100
        action: { type: 'Allow' }
        rules: [
          {
            ruleType: 'NetworkRule'
            name: 'spokes-https'
            ipProtocols: [ 'TCP' ]
            sourceAddresses: [ '10.51.0.0/16', '10.52.0.0/16' ]
            destinationAddresses: [ '10.51.0.0/16', '10.52.0.0/16' ]
            destinationPorts: [ '443' ]
          }
        ]
      }
    ]
  }
}

resource fw 'Microsoft.Network/azureFirewalls@2023-09-01' = {
  name: '${prefix}-fw'
  location: location
  tags: tags
  dependsOn: [ rcg ]
  properties: {
    sku: { name: 'AZFW_VNet', tier: 'Basic' }
    firewallPolicy: { id: policy.id }
    ipConfigurations: [
      {
        name: 'ipconfig'
        properties: {
          subnet: { id: '${hub.id}/subnets/AzureFirewallSubnet' }
          publicIPAddress: { id: pipData.id }
        }
      }
    ]
    managementIpConfiguration: {
      name: 'mgmt'
      properties: {
        subnet: { id: '${hub.id}/subnets/AzureFirewallManagementSubnet' }
        publicIPAddress: { id: pipMgmt.id }
      }
    }
  }
}

resource rtSpokes 'Microsoft.Network/routeTables@2023-09-01' = {
  name: '${prefix}-rt-spoke-a'
  location: location
  tags: tags
  properties: {
    disableBgpRoutePropagation: true
    routes: [
      {
        name: 'default-via-firewall'
        properties: {
          addressPrefix: '0.0.0.0/0'
          nextHopType: 'VirtualAppliance'
          nextHopIpAddress: fw.properties.ipConfigurations[0].properties.privateIPAddress
        }
      }
    ]
  }
}

resource spokeA 'Microsoft.Network/virtualNetworks@2023-09-01' = {
  name: '${prefix}-vnet-spoke-a'
  location: location
  tags: tags
  properties: {
    addressSpace: { addressPrefixes: [ '10.51.0.0/16' ] }
    subnets: [
      { name: 'snet-app', properties: { addressPrefix: '10.51.1.0/24', routeTable: { id: rtSpokes.id } } }
    ]
  }
}

resource spokeB 'Microsoft.Network/virtualNetworks@2023-09-01' = {
  name: '${prefix}-vnet-spoke-b'
  location: location
  tags: tags
  properties: {
    addressSpace: { addressPrefixes: [ '10.52.0.0/16' ] }
    subnets: [
      { name: 'snet-app', properties: { addressPrefix: '10.52.1.0/24' } }
    ]
  }
}

// Peerings: one object on each side. The firewall is created first so the
// hub's subnets are not changed while peerings are being made.
resource hubToA 'Microsoft.Network/virtualNetworks/virtualNetworkPeerings@2023-09-01' = {
  parent: hub
  name: 'hub-to-spoke-a'
  dependsOn: [ fw ]
  properties: {
    remoteVirtualNetwork: { id: spokeA.id }
    allowVirtualNetworkAccess: true
    allowForwardedTraffic: true
  }
}

resource aToHub 'Microsoft.Network/virtualNetworks/virtualNetworkPeerings@2023-09-01' = {
  parent: spokeA
  name: 'spoke-a-to-hub'
  dependsOn: [ fw ]
  properties: {
    remoteVirtualNetwork: { id: hub.id }
    allowVirtualNetworkAccess: true
    allowForwardedTraffic: true
  }
}

resource hubToB 'Microsoft.Network/virtualNetworks/virtualNetworkPeerings@2023-09-01' = {
  parent: hub
  name: 'hub-to-spoke-b'
  dependsOn: [ hubToA ]
  properties: {
    remoteVirtualNetwork: { id: spokeB.id }
    allowVirtualNetworkAccess: true
    allowForwardedTraffic: true
  }
}

resource bToHub 'Microsoft.Network/virtualNetworks/virtualNetworkPeerings@2023-09-01' = {
  parent: spokeB
  name: 'spoke-b-to-hub'
  dependsOn: [ fw ]
  properties: {
    remoteVirtualNetwork: { id: hub.id }
    allowVirtualNetworkAccess: true
    allowForwardedTraffic: true
  }
}

resource zone 'Microsoft.Network/privateDnsZones@2020-06-01' = {
  name: 'sandbox.pathsight.internal'
  location: 'global'
  tags: tags
}

var linked = [
  { name: hub.name, id: hub.id }
  { name: spokeA.name, id: spokeA.id }
  { name: spokeB.name, id: spokeB.id }
]

resource links 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2020-06-01' = [for v in linked: {
  parent: zone
  name: 'link-${v.name}'
  location: 'global'
  properties: {
    registrationEnabled: false
    virtualNetwork: { id: v.id }
  }
}]

output firewallPrivateIp string = fw.properties.ipConfigurations[0].properties.privateIPAddress
