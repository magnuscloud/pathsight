// PathSight Azure hybrid sandbox: the parts that milestones 3 and 4 read,
// at the lowest cost that still has real gateways. Deploy into its own empty
// resource group and delete that group when the test is done. It is separate
// from main.bicep, so the firewall sandbox is not needed (or charged) for it.
// See README.md for the cost and the exact commands.
//
//   hub        10.60.0.0/16  VPN gateway (VpnGw1AZ, BGP on), DNS Private Resolver
//                            (inbound endpoint 10.60.1.4, outbound endpoint)
//   spoke      10.61.0.0/16  peered with the hub, uses the hub's gateway,
//                            custom DNS server = the resolver's inbound endpoint
//   on-prem    10.70.0.0/16  a local network gateway at 203.0.113.10, a
//                            documentation address that never answers, so the
//                            VPN connection stays down on purpose
//   DNS        private zone hybrid.pathsight.internal (A record app = 10.61.1.4)
//              linked to hub and spoke; a forwarding ruleset sending
//              corp.example to 10.70.0.53 over the VPN, linked to the hub
//   vWAN       (deployVwan) a Standard Virtual WAN hub 10.62.0.0/23 with one
//              VNet connection to vwan-spoke 10.63.0.0/16
//
// No ExpressRoute: a circuit needs a provider and is billed monthly, so the
// demo and the fakes cover it.

param location string = resourceGroup().location
param prefix string = 'pathsight'
@description('Pre-shared key for the VPN connection. Any random string; nothing ever connects.')
@secure()
param sharedKey string
@description('Also create a Standard Virtual WAN hub (about $0.25 an hour more).')
param deployVwan bool = true
param tags object = {
  Environment: 'sandbox'
  Purpose: 'pathsight-test'
}

var inboundIp = '10.60.1.4'

resource hub 'Microsoft.Network/virtualNetworks@2023-09-01' = {
  name: '${prefix}-vnet-hybrid-hub'
  location: location
  tags: tags
  properties: {
    addressSpace: { addressPrefixes: [ '10.60.0.0/16' ] }
    subnets: [
      { name: 'GatewaySubnet', properties: { addressPrefix: '10.60.0.0/27' } }
      {
        name: 'snet-dns-in'
        properties: {
          addressPrefix: '10.60.1.0/28'
          delegations: [ { name: 'dnsResolvers', properties: { serviceName: 'Microsoft.Network/dnsResolvers' } } ]
        }
      }
      {
        name: 'snet-dns-out'
        properties: {
          addressPrefix: '10.60.1.16/28'
          delegations: [ { name: 'dnsResolvers', properties: { serviceName: 'Microsoft.Network/dnsResolvers' } } ]
        }
      }
      { name: 'snet-shared', properties: { addressPrefix: '10.60.10.0/24' } }
    ]
  }
}

resource spoke 'Microsoft.Network/virtualNetworks@2023-09-01' = {
  name: '${prefix}-vnet-hybrid-spoke'
  location: location
  tags: tags
  properties: {
    addressSpace: { addressPrefixes: [ '10.61.0.0/16' ] }
    dhcpOptions: { dnsServers: [ inboundIp ] }
    subnets: [
      { name: 'snet-app', properties: { addressPrefix: '10.61.1.0/24' } }
    ]
  }
}

// --- VPN gateway, on-prem side and the connection (milestone 3) ---

resource pipGw 'Microsoft.Network/publicIPAddresses@2023-09-01' = {
  name: '${prefix}-pip-vpngw'
  location: location
  tags: tags
  sku: { name: 'Standard' }
  zones: [ '1', '2', '3' ]
  properties: { publicIPAllocationMethod: 'Static' }
}

resource vpngw 'Microsoft.Network/virtualNetworkGateways@2023-09-01' = {
  name: '${prefix}-vpngw'
  location: location
  tags: tags
  properties: {
    gatewayType: 'Vpn'
    vpnType: 'RouteBased'
    vpnGatewayGeneration: 'Generation1'
    sku: { name: 'VpnGw1AZ', tier: 'VpnGw1AZ' }
    activeActive: false
    enableBgp: true
    bgpSettings: { asn: 65515 }
    ipConfigurations: [
      {
        name: 'default'
        properties: {
          privateIPAllocationMethod: 'Dynamic'
          subnet: { id: '${hub.id}/subnets/GatewaySubnet' }
          publicIPAddress: { id: pipGw.id }
        }
      }
    ]
  }
}

resource lng 'Microsoft.Network/localNetworkGateways@2023-09-01' = {
  name: '${prefix}-lng-onprem'
  location: location
  tags: tags
  properties: {
    gatewayIpAddress: '203.0.113.10'
    localNetworkAddressSpace: { addressPrefixes: [ '10.70.0.0/16' ] }
  }
}

resource conn 'Microsoft.Network/connections@2023-09-01' = {
  name: '${prefix}-cn-onprem'
  location: location
  tags: tags
  properties: {
    connectionType: 'IPsec'
    connectionProtocol: 'IKEv2'
    virtualNetworkGateway1: { id: vpngw.id, properties: {} }
    localNetworkGateway2: { id: lng.id, properties: {} }
    sharedKey: sharedKey
    enableBgp: false
  }
}

// The spoke reaches on-prem through the hub's gateway, so the peerings wait
// for the gateway (useRemoteGateways fails without one).
resource hubToSpoke 'Microsoft.Network/virtualNetworks/virtualNetworkPeerings@2023-09-01' = {
  parent: hub
  name: 'hub-to-spoke'
  dependsOn: [ vpngw ]
  properties: {
    remoteVirtualNetwork: { id: spoke.id }
    allowVirtualNetworkAccess: true
    allowForwardedTraffic: true
    allowGatewayTransit: true
  }
}

resource spokeToHub 'Microsoft.Network/virtualNetworks/virtualNetworkPeerings@2023-09-01' = {
  parent: spoke
  name: 'spoke-to-hub'
  dependsOn: [ vpngw, hubToSpoke ]
  properties: {
    remoteVirtualNetwork: { id: hub.id }
    allowVirtualNetworkAccess: true
    allowForwardedTraffic: true
    useRemoteGateways: true
  }
}

// --- Private DNS and DNS Private Resolver (milestone 4) ---

resource zone 'Microsoft.Network/privateDnsZones@2020-06-01' = {
  name: 'hybrid.pathsight.internal'
  location: 'global'
  tags: tags
}

resource appRecord 'Microsoft.Network/privateDnsZones/A@2020-06-01' = {
  parent: zone
  name: 'app'
  properties: {
    ttl: 300
    aRecords: [ { ipv4Address: '10.61.1.4' } ]
  }
}

var zoneLinked = [
  { name: 'hub', id: hub.id }
  { name: 'spoke', id: spoke.id }
]

resource zoneLinks 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2020-06-01' = [for v in zoneLinked: {
  parent: zone
  name: 'link-${v.name}'
  location: 'global'
  tags: tags
  properties: {
    registrationEnabled: false
    virtualNetwork: { id: v.id }
  }
}]

resource resolver 'Microsoft.Network/dnsResolvers@2022-07-01' = {
  name: '${prefix}-dnsresolver'
  location: location
  tags: tags
  properties: {
    virtualNetwork: { id: hub.id }
  }
}

resource inbound 'Microsoft.Network/dnsResolvers/inboundEndpoints@2022-07-01' = {
  parent: resolver
  name: 'in'
  location: location
  tags: tags
  properties: {
    ipConfigurations: [
      {
        privateIpAllocationMethod: 'Static'
        privateIpAddress: inboundIp
        subnet: { id: '${hub.id}/subnets/snet-dns-in' }
      }
    ]
  }
}

resource outbound 'Microsoft.Network/dnsResolvers/outboundEndpoints@2022-07-01' = {
  parent: resolver
  name: 'out'
  location: location
  tags: tags
  properties: {
    subnet: { id: '${hub.id}/subnets/snet-dns-out' }
  }
}

resource ruleset 'Microsoft.Network/dnsForwardingRulesets@2022-07-01' = {
  name: '${prefix}-ruleset'
  location: location
  tags: tags
  properties: {
    dnsResolverOutboundEndpoints: [ { id: outbound.id } ]
  }
}

resource corpRule 'Microsoft.Network/dnsForwardingRulesets/forwardingRules@2022-07-01' = {
  parent: ruleset
  name: 'corp-example'
  properties: {
    domainName: 'corp.example.'
    forwardingRuleState: 'Enabled'
    targetDnsServers: [ { ipAddress: '10.70.0.53', port: 53 } ]
  }
}

resource rulesetLink 'Microsoft.Network/dnsForwardingRulesets/virtualNetworkLinks@2022-07-01' = {
  parent: ruleset
  name: 'link-hub'
  properties: {
    virtualNetwork: { id: hub.id }
  }
}

// --- Virtual WAN (milestone 3), optional ---

resource vwan 'Microsoft.Network/virtualWans@2023-09-01' = if (deployVwan) {
  name: '${prefix}-vwan'
  location: location
  tags: tags
  properties: {
    type: 'Standard'
    allowBranchToBranchTraffic: true
  }
}

resource vhub 'Microsoft.Network/virtualHubs@2023-09-01' = if (deployVwan) {
  name: '${prefix}-vhub'
  location: location
  tags: tags
  properties: {
    sku: 'Standard'
    addressPrefix: '10.62.0.0/23'
    virtualWan: { id: vwan.id }
  }
}

resource vwanSpoke 'Microsoft.Network/virtualNetworks@2023-09-01' = if (deployVwan) {
  name: '${prefix}-vnet-vwan-spoke'
  location: location
  tags: tags
  properties: {
    addressSpace: { addressPrefixes: [ '10.63.0.0/16' ] }
    subnets: [
      { name: 'snet-app', properties: { addressPrefix: '10.63.1.0/24' } }
    ]
  }
}

resource vhubConn 'Microsoft.Network/virtualHubs/hubVirtualNetworkConnections@2023-09-01' = if (deployVwan) {
  parent: vhub
  name: 'conn-vwan-spoke'
  properties: {
    remoteVirtualNetwork: { id: vwanSpoke.id }
    enableInternetSecurity: false
  }
}

output inboundDnsIp string = inboundIp
