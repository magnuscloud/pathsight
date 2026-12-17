// Package model is PathSight's single graph of the network: plain, JSON-ready
// structs for everything a scan reads. The flow tracer, the DNS resolver and
// the findings all walk this model offline, so the same analysis runs on a
// live scan, a saved snapshot or the demo estate, and tests never call AWS.
//
// Every resource carries a Ref with a Provider field so other clouds can be
// added later without changing the analyzers.
package model

import "time"

// SchemaVersion is bumped when a saved snapshot cannot be read by older code.
const SchemaVersion = 1

// Providers. AWS is collected today; Azure sign-in and discovery are being added.
const (
	ProviderAWS   = "aws"
	ProviderAzure = "azure"
)

// Ref identifies one resource.
type Ref struct {
	Provider string `json:"provider"`
	Account  string `json:"account"`
	Region   string `json:"region,omitempty"`
	ID       string `json:"id"`
	Name     string `json:"name,omitempty"`
}

// Key is a stable unique key for the resource.
func (r Ref) Key() string { return r.Provider + "/" + r.Account + "/" + r.Region + "/" + r.ID }

// Account roles in the hub-and-spoke design.
const (
	RoleHub            = "hub"
	RoleSpoke          = "spoke"
	RoleSharedServices = "shared-services"
	RoleEgress         = "egress"
	RoleInspection     = "inspection"
	RoleUnknown        = ""
)

// Account is one AWS account in the scan.
type Account struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Role    string `json:"role"`             // detected, or overridden in the client file
	Pinned  bool   `json:"pinned,omitempty"` // role came from the client file
	Scanned bool   `json:"scanned"`          // false: skipped or failed, see Estate.Skipped
	// Per-account scan status, so problem accounts stand out and finished ones
	// are not scanned again and again.
	Status    string    `json:"status,omitempty"`    // ok, partial or failed
	Source    string    `json:"source,omitempty"`    // live (read in this scan) or cache
	ScannedAt time.Time `json:"scannedAt,omitempty"` // when this account was actually read
	Skips     int       `json:"skips,omitempty"`     // calls that could not be read
	LastError string    `json:"lastError,omitempty"` // the first thing that went wrong
	// Stage is the environment (prod, uat, test, dev, nonprod, sandbox, shared):
	// the person's override if there is one, else inferred from the name or tags.
	Stage       string   `json:"stage,omitempty"`
	StagePinned bool     `json:"stagePinned,omitempty"`
	Regions     []string `json:"regions,omitempty"` // regions where the account has resources
	Reasons     []string `json:"reasons,omitempty"` // why the role was chosen
}

// Account scan statuses and sources.
const (
	StatusOK      = "ok"      // everything was read
	StatusPartial = "partial" // read, but some calls were denied or failed
	StatusFailed  = "failed"  // the account could not be read at all
	SourceLive    = "live"
	SourceCache   = "cache"
)

// Skip records something the scan could not read. A skipped check is never
// shown as passed.
type Skip struct {
	Account string `json:"account"`
	Region  string `json:"region,omitempty"`
	Service string `json:"service"`
	Call    string `json:"call,omitempty"`
	Error   string `json:"error"`
	Denied  bool   `json:"denied,omitempty"` // missing permission rather than a failure
}

// Tag is a resource tag.
type Tag struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// ---- VPC core ------------------------------------------------------------

type VPC struct {
	Ref
	CIDRs         []string `json:"cidrs"`
	IPv6CIDRs     []string `json:"ipv6Cidrs,omitempty"`
	DNSSupport    bool     `json:"dnsSupport"`
	DNSHostnames  bool     `json:"dnsHostnames"`
	DHCPOptionsID string   `json:"dhcpOptionsId,omitempty"`
	IsDefault     bool     `json:"isDefault,omitempty"`
	Tags          []Tag    `json:"tags,omitempty"`
}

type Subnet struct {
	Ref
	VPCID string `json:"vpcId"`
	AZ    string `json:"az"`
	CIDR  string `json:"cidr"`
	// Public is true when the subnet's route table sends 0.0.0.0/0 to an IGW.
	Public bool `json:"public,omitempty"`
	// EffectiveRoutes (Azure only) are calculated from the route tables and
	// peerings the scan read, not read from Azure; overridden routes keep
	// State "invalid". Longest prefix first.
	EffectiveRoutes []Route `json:"effectiveRoutes,omitempty"`
}

// Route is one route of a VPC or Transit Gateway route table. Destination is
// a CIDR, or a prefix list ID in DestinationPrefixList.
type Route struct {
	Destination           string `json:"destination,omitempty"`
	DestinationPrefixList string `json:"destinationPrefixList,omitempty"`
	// Target kinds: local, igw, egress-igw, nat, tgw, vgw, peering, endpoint
	// (gateway/gateway-load-balancer/interface endpoint), eni, instance,
	// blackhole, attachment (TGW routes).
	TargetKind string `json:"targetKind"`
	TargetID   string `json:"targetId,omitempty"`
	State      string `json:"state"`  // active, blackhole
	Origin     string `json:"origin"` // static, propagated, local, create-route-table
	// Attachment routes: the TGW attachment the route points at and its type.
	AttachmentType string `json:"attachmentType,omitempty"`
	// Resolved CIDRs when the destination was a prefix list.
	Expanded []string `json:"expanded,omitempty"`
}

type RouteTable struct {
	Ref
	VPCID   string   `json:"vpcId"`
	Main    bool     `json:"main,omitempty"`
	Subnets []string `json:"subnets,omitempty"` // explicit associations
	EdgeOf  string   `json:"edgeOf,omitempty"`  // IGW or VGW ID for an edge route table
	Routes  []Route  `json:"routes"`
	// NoGatewayRoutes (Azure) is set when the route table turns off "propagate
	// gateway routes": subnets using it get no routes from VPN or ExpressRoute
	// gateways.
	NoGatewayRoutes bool `json:"noGatewayRoutes,omitempty"`
}

type IGW struct {
	Ref
	VPCID string `json:"vpcId,omitempty"`
}

type NATGateway struct {
	Ref
	VPCID    string `json:"vpcId"`
	SubnetID string `json:"subnetId"`
	AZ       string `json:"az,omitempty"`
	Public   bool   `json:"public"`
	State    string `json:"state"`
}

type VPCEndpoint struct {
	Ref
	VPCID       string   `json:"vpcId"`
	Type        string   `json:"type"` // Interface, Gateway, GatewayLoadBalancer
	ServiceName string   `json:"serviceName"`
	SubnetIDs   []string `json:"subnetIds,omitempty"`
	State       string   `json:"state"`
}

type Peering struct {
	Ref
	RequesterVPC     string   `json:"requesterVpc"`
	RequesterAccount string   `json:"requesterAccount"`
	RequesterRegion  string   `json:"requesterRegion"`
	RequesterCIDRs   []string `json:"requesterCidrs,omitempty"`
	AccepterVPC      string   `json:"accepterVpc"`
	AccepterAccount  string   `json:"accepterAccount"`
	AccepterRegion   string   `json:"accepterRegion"`
	AccepterCIDRs    []string `json:"accepterCidrs,omitempty"`
	State            string   `json:"state"`
	// Azure VNet peering settings that decide what a hub can forward. Each side
	// of an Azure peering has its own settings; these are the requester side's.
	AllowForwardedTraffic bool `json:"allowForwardedTraffic,omitempty"`
	AllowGatewayTransit   bool `json:"allowGatewayTransit,omitempty"`
	UseRemoteGateways     bool `json:"useRemoteGateways,omitempty"`
}

type DHCPOptions struct {
	Ref
	DomainName string   `json:"domainName,omitempty"`
	DNSServers []string `json:"dnsServers,omitempty"` // "AmazonProvidedDNS" when default
	CustomDNS  bool     `json:"customDns,omitempty"`
}

type PrefixList struct {
	Ref
	AddressFamily string   `json:"addressFamily"`
	Entries       []string `json:"entries"`
	Owner         string   `json:"owner,omitempty"`
}

// ---- Transit Gateway -----------------------------------------------------

type TransitGateway struct {
	Ref
	Owner                   string   `json:"owner"`
	ASN                     int64    `json:"asn"`
	DefaultAssociationTable string   `json:"defaultAssociationTable,omitempty"`
	DefaultPropagationTable string   `json:"defaultPropagationTable,omitempty"`
	AutoAssociate           bool     `json:"autoAssociate"` // DefaultRouteTableAssociation
	AutoPropagate           bool     `json:"autoPropagate"` // DefaultRouteTablePropagation
	DNSSupport              bool     `json:"dnsSupport"`
	CIDRBlocks              []string `json:"cidrBlocks,omitempty"`
	State                   string   `json:"state"`
	// Azure Virtual WAN hubs are stored as transit gateways: Kind is
	// "virtual-hub", WAN is the Virtual WAN it belongs to, CIDRBlocks holds the
	// hub's address prefix and ASN its router's ASN (65515).
	Kind string `json:"kind,omitempty"`
	WAN  string `json:"wan,omitempty"`
	// RoutingIntent (secured hubs) sends traffic of a kind ("private",
	// "internet") to a next hop, usually the hub's Azure Firewall.
	RoutingIntent []RoutingPolicy `json:"routingIntent,omitempty"`
	// Firewall is the hub's Azure Firewall (secured hub).
	Firewall string `json:"firewall,omitempty"`
}

// Transit gateway kinds.
const (
	TGWKindVirtualHub = "virtual-hub"
)

// RoutingPolicy is one routing-intent policy of a Virtual WAN hub.
type RoutingPolicy struct {
	Traffic string `json:"traffic"` // private, internet
	NextHop string `json:"nextHop"`
}

// Attachment types.
const (
	AttVPC     = "vpc"
	AttVPN     = "vpn"
	AttDXGW    = "direct-connect-gateway"
	AttPeering = "peering"
	AttConnect = "connect"
)

type TGWAttachment struct {
	Ref
	TGWID          string `json:"tgwId"`
	Type           string `json:"type"`
	ResourceID     string `json:"resourceId"` // VPC, VPN or DXGW ID, or peer TGW ID
	ResourceOwner  string `json:"resourceOwner"`
	ResourceRegion string `json:"resourceRegion,omitempty"`
	State          string `json:"state"`
	// Association is the TGW route table this attachment uses.
	Association string `json:"association,omitempty"`
	// Propagations are the TGW route tables the attachment propagates into.
	Propagations []string `json:"propagations,omitempty"`
	// VPC attachments only.
	SubnetIDs     []string `json:"subnetIds,omitempty"`
	AZs           []string `json:"azs,omitempty"`
	ApplianceMode bool     `json:"applianceMode,omitempty"`
	// Peering attachments: the peer's region and account.
	PeerTGW string `json:"peerTgw,omitempty"`
}

type TGWRouteTable struct {
	Ref
	TGWID string `json:"tgwId"`
	// Segment names what the table represents (prod, non-prod, shared,
	// inspection, on-prem), taken from the Name or "segment" tag.
	Segment        string  `json:"segment,omitempty"`
	IsDefaultAssoc bool    `json:"isDefaultAssoc,omitempty"`
	IsDefaultProp  bool    `json:"isDefaultProp,omitempty"`
	Routes         []Route `json:"routes"`
}

type RAMShare struct {
	Ref
	OwnerAccount string   `json:"ownerAccount"`
	Status       string   `json:"status"`
	ResourceARNs []string `json:"resourceArns,omitempty"`
	ResourceType string   `json:"resourceType,omitempty"`
	// Principals are accounts or organisation ARNs the resource is shared with.
	Principals    []string `json:"principals,omitempty"`
	AllowExternal bool     `json:"allowExternal,omitempty"`
}

// ---- Direct Connect and VPN ---------------------------------------------

type DXConnection struct {
	Ref
	// Azure ExpressRoute circuits are stored as DX connections with Provider
	// set to the connectivity provider; a circuit is always a pair of links at
	// one peering location.
	ServiceProvider string `json:"serviceProvider,omitempty"`
	SKU             string `json:"sku,omitempty"`
	Location        string `json:"location"`
	Bandwidth       string `json:"bandwidth"`
	State           string `json:"state"`
	LagID           string `json:"lagId,omitempty"`
	Hosted          bool   `json:"hosted,omitempty"`
	OwnerAccount    string `json:"ownerAccount"`
	// Site names the on-prem site this link ends at (from the client file or location).
	Site string `json:"site,omitempty"`
}

type DXLag struct {
	Ref
	Location      string   `json:"location"`
	Bandwidth     string   `json:"bandwidth"`
	State         string   `json:"state"`
	MinimumLinks  int      `json:"minimumLinks"`
	ConnectionIDs []string `json:"connectionIds"`
	ConnectionsUp int      `json:"connectionsUp"`
}

type BGPPeer struct {
	ASN             int64  `json:"asn"`
	AddressFamily   string `json:"addressFamily"`
	AmazonAddress   string `json:"amazonAddress,omitempty"`
	CustomerAddress string `json:"customerAddress,omitempty"`
	BGPStatus       string `json:"bgpStatus"` // up, down, unknown
	State           string `json:"state"`
}

type VIF struct {
	Ref
	Type         string    `json:"type"` // private, transit, public
	ConnectionID string    `json:"connectionId"`
	VLAN         int32     `json:"vlan"`
	OwnerAccount string    `json:"ownerAccount"`
	State        string    `json:"state"`
	DXGatewayID  string    `json:"dxGatewayId,omitempty"`
	VGWID        string    `json:"vgwId,omitempty"`
	Peers        []BGPPeer `json:"peers,omitempty"`
	// Gateways (Azure ExpressRoute) are the gateways connected to this circuit
	// peering: virtual network gateways or Virtual WAN ExpressRoute gateways.
	Gateways []string `json:"gateways,omitempty"`
	// RouteFilterPrefixes are what the customer router advertises (public VIFs).
	RouteFilterPrefixes []string `json:"routeFilterPrefixes,omitempty"`
	CustomerASN         int64    `json:"customerAsn,omitempty"`
}

type DXGateway struct {
	Ref
	ASN   int64  `json:"asn"`
	Owner string `json:"owner"`
	State string `json:"state"`
}

// DXAssociation links a DX gateway to a TGW or VGW. AllowedPrefixes are what
// AWS advertises to on-prem; Region is where the TGW or VGW lives.
type DXAssociation struct {
	Ref
	DXGatewayID     string   `json:"dxGatewayId"`
	AssociatedID    string   `json:"associatedId"`   // TGW or VGW ID
	AssociatedKind  string   `json:"associatedKind"` // tgw, vgw
	AssociatedOwner string   `json:"associatedOwner"`
	AllowedPrefixes []string `json:"allowedPrefixes"`
	State           string   `json:"state"`
	Pending         bool     `json:"pending,omitempty"` // an unaccepted proposal
}

type VGW struct {
	Ref
	VPCID string `json:"vpcId,omitempty"`
	ASN   int64  `json:"asn"`
	State string `json:"state"`
	// Azure virtual network gateways are stored as VGWs. Kind is "vpn" or
	// "expressroute"; SKU, active-active and BGP come from the gateway, and
	// PublicIPs are its public addresses (a VPN from AWS ends at one of them).
	Kind         string   `json:"kind,omitempty"`
	SKU          string   `json:"sku,omitempty"`
	ActiveActive bool     `json:"activeActive,omitempty"`
	BGP          bool     `json:"bgp,omitempty"`
	PublicIPs    []string `json:"publicIps,omitempty"`
	SubnetID     string   `json:"subnetId,omitempty"`
	// Circuits are the ExpressRoute circuits connected to this gateway.
	Circuits []string `json:"circuits,omitempty"`
}

// VGW kinds (Azure).
const (
	GatewayVPN          = "vpn"
	GatewayExpressRoute = "expressroute"
)

type CustomerGateway struct {
	Ref
	IP  string `json:"ip"`
	ASN int64  `json:"asn"`
	// Azure local network gateways and VPN sites are stored as customer
	// gateways: CIDRs are the on-prem ranges configured on them.
	CIDRs []string `json:"cidrs,omitempty"`
	Site  string   `json:"site,omitempty"`
}

type VPNTunnel struct {
	OutsideIP string `json:"outsideIp"`
	Status    string `json:"status"` // UP, DOWN
	BGPRoutes int32  `json:"acceptedRoutes,omitempty"`
}

type VPNConnection struct {
	Ref
	CustomerGatewayID string      `json:"customerGatewayId"`
	TGWID             string      `json:"tgwId,omitempty"`
	VGWID             string      `json:"vgwId,omitempty"`
	StaticRoutesOnly  bool        `json:"staticRoutesOnly"`
	StaticRoutes      []string    `json:"staticRoutes,omitempty"`
	Tunnels           []VPNTunnel `json:"tunnels"`
	State             string      `json:"state"`
}

// ---- Ingress and egress --------------------------------------------------

type LoadBalancer struct {
	Ref
	Type      string   `json:"type"`   // application, network, gateway
	Scheme    string   `json:"scheme"` // internet-facing, internal
	VPCID     string   `json:"vpcId"`
	SubnetIDs []string `json:"subnetIds"`
	AZs       []string `json:"azs"`
	DNSName   string   `json:"dnsName"`
}

type CloudFrontDistribution struct {
	Ref
	Aliases []string `json:"aliases,omitempty"`
	Domain  string   `json:"domain"`
	Origins []string `json:"origins,omitempty"`
}

// ---- Network Firewall ----------------------------------------------------

type FirewallEndpoint struct {
	AZ         string `json:"az"`
	SubnetID   string `json:"subnetId"`
	EndpointID string `json:"endpointId"` // vpce id, or the Azure IP configuration ID
	Status     string `json:"status"`
	// IP is the private address traffic is sent to (Azure Firewall: the
	// next-hop IP that user-defined routes point at).
	IP string `json:"ip,omitempty"`
}

type FirewallPolicySummary struct {
	Name                string   `json:"name"`
	ARN                 string   `json:"arn,omitempty"`
	StatelessDefault    []string `json:"statelessDefaultActions,omitempty"`
	StatelessFragment   []string `json:"statelessFragmentDefaultActions,omitempty"`
	StatefulOrder       string   `json:"statefulRuleOrder,omitempty"` // strict, action
	StatefulDefault     []string `json:"statefulDefaultActions,omitempty"`
	StatefulRuleGroups  []string `json:"statefulRuleGroups,omitempty"`
	StatelessRuleGroups []string `json:"statelessRuleGroups,omitempty"`
	DomainAllow         []string `json:"domainAllow,omitempty"`
	DomainDeny          []string `json:"domainDeny,omitempty"`
	Capacity            int32    `json:"capacity,omitempty"`
	Empty               bool     `json:"empty,omitempty"`
	// Groups are the rule groups in evaluation order, with priorities; their
	// rules are in Estate.FirewallRuleGroups when they could be read.
	Groups []PolicyGroupRef `json:"groups,omitempty"`
	// Variables are policy-wide IP sets, such as HOME_NET.
	Variables map[string][]string `json:"variables,omitempty"`
	UpdatedAt time.Time           `json:"updatedAt,omitempty"`
}

type Firewall struct {
	Ref
	VPCID            string                `json:"vpcId"`
	Endpoints        []FirewallEndpoint    `json:"endpoints"`
	Policy           FirewallPolicySummary `json:"policy"`
	DeleteProtection bool                  `json:"deleteProtection"`
	LogDestinations  []string              `json:"logDestinations,omitempty"` // empty: no logging
	Status           string                `json:"status"`
	// SKU is the Azure Firewall tier (Basic, Standard, Premium).
	SKU string `json:"sku,omitempty"`
}

// ---- DNS -----------------------------------------------------------------

type ResolverEndpoint struct {
	Ref
	Direction string   `json:"direction"` // inbound, outbound
	VPCID     string   `json:"vpcId"`
	IPs       []string `json:"ips"`
	SubnetIDs []string `json:"subnetIds"`
	AZs       []string `json:"azs"`
	Status    string   `json:"status"`
}

type ResolverRule struct {
	Ref
	Domain     string   `json:"domain"`
	Type       string   `json:"type"` // forward, system, recursive
	Targets    []string `json:"targets,omitempty"`
	EndpointID string   `json:"endpointId,omitempty"`
	Owner      string   `json:"owner"`
	Shared     bool     `json:"shared,omitempty"`
}

type ResolverRuleAssociation struct {
	Ref
	RuleID string `json:"ruleId"`
	VPCID  string `json:"vpcId"`
	Status string `json:"status"`
}

type HostedZone struct {
	Ref
	Domain  string `json:"domain"`
	Private bool   `json:"private"`
	// VPCs a private zone is associated with ("account/region/vpc-id" is not
	// needed: VPC IDs are unique per region).
	VPCs    []ZoneVPC `json:"vpcs,omitempty"`
	Records int64     `json:"records"`
	// Names lists record names, so split-horizon and flow names can be resolved.
	Names      []string    `json:"names,omitempty"`
	RecordSets []DNSRecord `json:"recordSets,omitempty"`
	// AutoRegistration (Azure Private DNS) lists the linked VNets whose VMs
	// register their names in the zone.
	AutoRegistration []string `json:"autoRegistration,omitempty"`
}

type DNSRecord struct {
	Name   string   `json:"name"`
	Type   string   `json:"type"`
	Values []string `json:"values,omitempty"`
	Alias  string   `json:"alias,omitempty"`
}

type ZoneVPC struct {
	VPCID   string `json:"vpcId"`
	Region  string `json:"region"`
	Account string `json:"account,omitempty"`
}

type DNSFirewallAssociation struct {
	Ref
	RuleGroupID string `json:"ruleGroupId"`
	VPCID       string `json:"vpcId"`
	Priority    int32  `json:"priority"`
	Status      string `json:"status"`
}

// ---- Workloads and traffic filters ----------------------------------------

// Instance is a workload with an address in a VPC or VNet: an EC2 instance,
// or an Azure VM (read from its network interface; a NIC with no VM is kept
// under its own name). Path Analyzer offers them as sources and destinations.
type Instance struct {
	Ref
	VPCID      string   `json:"vpcId"`
	SubnetID   string   `json:"subnetId"`
	PrivateIPs []string `json:"privateIps"`
	PublicIP   string   `json:"publicIp,omitempty"`
	State      string   `json:"state,omitempty"` // running, stopped, ... (AWS)
	// SecurityGroups are the instance's security groups (AWS), or the network
	// security group on the VM's network interface (Azure).
	SecurityGroups []string `json:"securityGroups,omitempty"`
	// AppGroups are the Azure application security groups of the NIC.
	AppGroups []string `json:"appGroups,omitempty"`
}

// PortRange is an inclusive range of ports.
type PortRange struct {
	From int `json:"from"`
	To   int `json:"to"`
}

// FilterRule is one rule of a security group, a network ACL or an Azure
// network security group. Peers are the other side of the traffic: the
// source of an inbound rule, the destination of an outbound one.
type FilterRule struct {
	Inbound  bool   `json:"inbound"`
	Allow    bool   `json:"allow"`
	Priority int    `json:"priority,omitempty"` // NACL rule number or NSG priority; lower is evaluated first
	Protocol string `json:"protocol"`           // tcp, udp, icmp, all, or an IP protocol number
	// Ports is empty for every port.
	Ports []PortRange `json:"ports,omitempty"`
	// Peers are CIDRs, "*" or Azure service tags (VirtualNetwork, Internet, ...).
	Peers       []string `json:"peers,omitempty"`
	PrefixLists []string `json:"prefixLists,omitempty"`
	// Groups are referenced security groups (AWS) or application security
	// groups (Azure) on the peer side.
	Groups []string `json:"groups,omitempty"`
	// Locals (Azure) are the prefixes on this side: the destination of an
	// inbound rule, the source of an outbound one. Empty means any.
	Locals      []string `json:"locals,omitempty"`
	LocalGroups []string `json:"localGroups,omitempty"`
	// SourcePorts (Azure) is set when the rule only matches some source ports.
	SourcePorts bool   `json:"sourcePorts,omitempty"`
	Default     bool   `json:"default,omitempty"` // an Azure default rule
	Name        string `json:"name,omitempty"`
}

// Security group kinds.
const (
	GroupSG  = "sg"  // AWS security group: stateful, allow rules only
	GroupNSG = "nsg" // Azure network security group: stateful, allow and deny in priority order
)

// SecurityGroup is an AWS security group or an Azure network security group.
type SecurityGroup struct {
	Ref
	VPCID string `json:"vpcId,omitempty"`
	Kind  string `json:"kind"`
	// Subnets (Azure) are the subnets the network security group is attached to.
	Subnets []string     `json:"subnets,omitempty"`
	Rules   []FilterRule `json:"rules"`
}

// NetworkACL is an AWS network ACL: stateless, rules evaluated in rule-number
// order on the subnets it is associated with.
type NetworkACL struct {
	Ref
	VPCID   string       `json:"vpcId"`
	Default bool         `json:"default,omitempty"`
	Subnets []string     `json:"subnets,omitempty"`
	Rules   []FilterRule `json:"rules"`
}

// ---- On-prem -------------------------------------------------------------

// OnPremSite is a boundary: AWS APIs cannot see on-prem routing, so the CIDRs
// and DNS servers come from BGP advertisements and the client file.
type OnPremSite struct {
	Name       string   `json:"name"`
	CIDRs      []string `json:"cidrs"`
	DNSServers []string `json:"dnsServers,omitempty"`
	DNSDomains []string `json:"dnsDomains,omitempty"`
	Source     string   `json:"source"` // client-file, bgp
}

// ---- The estate ----------------------------------------------------------

// Estate is everything one scan read.
type Estate struct {
	Schema    int       `json:"schema"`
	Provider  string    `json:"provider"`
	Client    string    `json:"client,omitempty"`
	Name      string    `json:"name"`
	ScannedAt time.Time `json:"scannedAt"`
	Demo      bool      `json:"demo,omitempty"`
	// Redacted is set when identifying values were replaced (see internal/redact).
	Redacted bool     `json:"redacted,omitempty"`
	Regions  []string `json:"regions"`

	Accounts []Account `json:"accounts"`
	Skipped  []Skip    `json:"skipped,omitempty"`

	VPCs        []VPC         `json:"vpcs,omitempty"`
	Subnets     []Subnet      `json:"subnets,omitempty"`
	RouteTables []RouteTable  `json:"routeTables,omitempty"`
	IGWs        []IGW         `json:"igws,omitempty"`
	NATs        []NATGateway  `json:"nats,omitempty"`
	Endpoints   []VPCEndpoint `json:"endpoints,omitempty"`
	Peerings    []Peering     `json:"peerings,omitempty"`
	DHCP        []DHCPOptions `json:"dhcpOptions,omitempty"`
	PrefixLists []PrefixList  `json:"prefixLists,omitempty"`

	TGWs           []TransitGateway `json:"tgws,omitempty"`
	TGWAttachments []TGWAttachment  `json:"tgwAttachments,omitempty"`
	TGWRouteTables []TGWRouteTable  `json:"tgwRouteTables,omitempty"`
	RAMShares      []RAMShare       `json:"ramShares,omitempty"`

	DXConnections []DXConnection    `json:"dxConnections,omitempty"`
	DXLags        []DXLag           `json:"dxLags,omitempty"`
	VIFs          []VIF             `json:"vifs,omitempty"`
	DXGateways    []DXGateway       `json:"dxGateways,omitempty"`
	DXAssocs      []DXAssociation   `json:"dxAssociations,omitempty"`
	VGWs          []VGW             `json:"vgws,omitempty"`
	CGWs          []CustomerGateway `json:"customerGateways,omitempty"`
	VPNs          []VPNConnection   `json:"vpns,omitempty"`

	LoadBalancers []LoadBalancer           `json:"loadBalancers,omitempty"`
	CloudFront    []CloudFrontDistribution `json:"cloudFront,omitempty"`
	Firewalls     []Firewall               `json:"firewalls,omitempty"`
	// FirewallRuleGroups are the rules the firewalls' policies use.
	FirewallRuleGroups []FirewallRuleGroup `json:"firewallRuleGroups,omitempty"`

	ResolverEndpoints []ResolverEndpoint        `json:"resolverEndpoints,omitempty"`
	ResolverRules     []ResolverRule            `json:"resolverRules,omitempty"`
	RuleAssocs        []ResolverRuleAssociation `json:"resolverRuleAssociations,omitempty"`
	HostedZones       []HostedZone              `json:"hostedZones,omitempty"`
	DNSFirewall       []DNSFirewallAssociation  `json:"dnsFirewallAssociations,omitempty"`

	Instances      []Instance      `json:"instances,omitempty"`
	SecurityGroups []SecurityGroup `json:"securityGroups,omitempty"`
	NetworkACLs    []NetworkACL    `json:"networkAcls,omitempty"`

	OnPrem []OnPremSite `json:"onPrem,omitempty"`

	// Profile holds the optional client settings from the client file
	// (stage names, requested firewall rules, DNS conventions).
	Profile *Profile `json:"profile,omitempty"`
}

// NewEstate returns an empty estate stamped with the schema and provider.
func NewEstate(name string) *Estate {
	return &Estate{Schema: SchemaVersion, Provider: ProviderAWS, Name: name}
}
