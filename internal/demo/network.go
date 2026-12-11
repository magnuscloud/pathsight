package demo

import "github.com/magnuscloud/pathsight/internal/model"

const tgwHub = "tgw-0hub000000000001"

func (b *builder) network() {
	e := b.e
	// Spokes: private subnets in three AZs, default route to the TGW.
	b.vpc(Prod, "vpc-prod01", "prod-app", "10.20.0.0/16", 3, tgwHub)
	b.vpc(Data, "vpc-data01", "prod-data", "10.21.0.0/16", 3, tgwHub)
	b.vpc(NonProd, "vpc-nonprod01", "nonprod-app", "10.30.0.0/16", 3, tgwHub)
	b.vpc(Shared, "vpc-shared01", "shared-services", "10.50.0.0/16", 3, tgwHub)
	b.vpc(Sandbox, "vpc-sandbox01", "sandbox", "10.0.0.0/16", 2, tgwHub) // overlaps the on-prem HQ range

	// Prod also has public subnets behind an internet gateway for the web tier.
	e.IGWs = append(e.IGWs, model.IGW{Ref: ref(Prod, Region, "igw-prod01", "prod-igw"), VPCID: "vpc-prod01"})
	e.Subnets = append(e.Subnets, model.Subnet{Ref: ref(Prod, Region, "subnet-vpc-prod01-pub-a", "prod-public-a"), VPCID: "vpc-prod01", AZ: "eu-west-1a", CIDR: "10.20.100.0/24"})
	e.RouteTables = append(e.RouteTables, model.RouteTable{Ref: ref(Prod, Region, "rtb-vpc-prod01-pub", "prod-public"), VPCID: "vpc-prod01",
		Subnets: []string{"subnet-vpc-prod01-pub-a"},
		Routes: []model.Route{
			{Destination: "10.20.0.0/16", TargetKind: "local", TargetID: "local", State: "active", Origin: "create-route-table"},
			{Destination: "0.0.0.0/0", TargetKind: "igw", TargetID: "igw-prod01", State: "active", Origin: "static"},
		}})
	for i := range e.Subnets {
		if e.Subnets[i].ID == "subnet-vpc-prod01-pub-a" {
			e.Subnets[i].Public = true
		}
	}

	// Sandbox has its own DNS servers in DHCP options and a stray IGW outside the design.
	e.DHCP = append(e.DHCP,
		model.DHCPOptions{Ref: ref(Prod, Region, "dopt-default", "default"), DNSServers: []string{"AmazonProvidedDNS"}},
		model.DHCPOptions{Ref: ref(Sandbox, Region, "dopt-custom", "sandbox-dns"), DomainName: "sandbox.local", DNSServers: []string{"192.168.50.10"}, CustomDNS: true})
	for i := range e.VPCs {
		if e.VPCs[i].ID == "vpc-sandbox01" {
			e.VPCs[i].DHCPOptionsID = "dopt-custom"
		}
	}
	e.IGWs = append(e.IGWs, model.IGW{Ref: ref(Sandbox, Region, "igw-sandbox01", "sandbox-igw"), VPCID: "vpc-sandbox01"})

	// Inspection VPC in the hub account: TGW subnets send everything to the
	// firewall endpoint in their AZ; firewall subnets send it back to the TGW.
	// There are only two firewall endpoints for three AZs.
	b.vpc(Hub, "vpc-inspect01", "inspection", "10.100.0.0/24", 0, "")
	e.VPCs[len(e.VPCs)-1].DHCPOptionsID = "dopt-default"
	e.RouteTables = e.RouteTables[:len(e.RouteTables)-1] // drop the default table; the tables below replace it
	for i, az := range []string{"a", "b"} {
		tgwSub := "subnet-insp-tgw-" + az
		fwSub := "subnet-insp-fw-" + az
		e.Subnets = append(e.Subnets,
			model.Subnet{Ref: ref(Hub, Region, tgwSub, "inspection-tgw-"+az), VPCID: "vpc-inspect01", AZ: azs[i], CIDR: "10.100.0." + itoa(i*32) + "/28"},
			model.Subnet{Ref: ref(Hub, Region, fwSub, "inspection-fw-"+az), VPCID: "vpc-inspect01", AZ: azs[i], CIDR: "10.100.0." + itoa(i*32+16) + "/28"})
		e.RouteTables = append(e.RouteTables,
			model.RouteTable{Ref: ref(Hub, Region, "rtb-insp-tgw-"+az, "inspection-tgw-"+az), VPCID: "vpc-inspect01", Subnets: []string{tgwSub},
				Routes: []model.Route{
					{Destination: "10.100.0.0/24", TargetKind: "local", TargetID: "local", State: "active", Origin: "create-route-table"},
					{Destination: "0.0.0.0/0", TargetKind: "endpoint", TargetID: "vpce-fw-" + az, State: "active", Origin: "static"},
				}},
			model.RouteTable{Ref: ref(Hub, Region, "rtb-insp-fw-"+az, "inspection-fw-"+az), VPCID: "vpc-inspect01", Subnets: []string{fwSub},
				Routes: []model.Route{
					{Destination: "10.100.0.0/24", TargetKind: "local", TargetID: "local", State: "active", Origin: "create-route-table"},
					{Destination: "0.0.0.0/0", TargetKind: "tgw", TargetID: tgwHub, State: "active", Origin: "static"},
				}})
	}

	// Central egress VPC: NAT in one AZ only, IGW out, 10/8 back to the TGW.
	e.VPCs = append(e.VPCs, model.VPC{Ref: ref(Hub, Region, "vpc-egress01", "egress"), CIDRs: []string{"10.100.1.0/24"}, DNSSupport: true, DNSHostnames: true, DHCPOptionsID: "dopt-default"})
	e.IGWs = append(e.IGWs, model.IGW{Ref: ref(Hub, Region, "igw-egress01", "egress-igw"), VPCID: "vpc-egress01"})
	e.Subnets = append(e.Subnets,
		model.Subnet{Ref: ref(Hub, Region, "subnet-egress-pub-a", "egress-public-a"), VPCID: "vpc-egress01", AZ: "eu-west-1a", CIDR: "10.100.1.0/27", Public: true},
		model.Subnet{Ref: ref(Hub, Region, "subnet-egress-tgw-a", "egress-tgw-a"), VPCID: "vpc-egress01", AZ: "eu-west-1a", CIDR: "10.100.1.32/27"},
		model.Subnet{Ref: ref(Hub, Region, "subnet-egress-tgw-b", "egress-tgw-b"), VPCID: "vpc-egress01", AZ: "eu-west-1b", CIDR: "10.100.1.64/27"})
	e.NATs = append(e.NATs, model.NATGateway{Ref: ref(Hub, Region, "nat-egress-a", "egress-nat-a"), VPCID: "vpc-egress01", SubnetID: "subnet-egress-pub-a", AZ: "eu-west-1a", Public: true, State: "available"})
	e.RouteTables = append(e.RouteTables,
		model.RouteTable{Ref: ref(Hub, Region, "rtb-egress-pub", "egress-public"), VPCID: "vpc-egress01", Subnets: []string{"subnet-egress-pub-a"},
			Routes: []model.Route{
				{Destination: "10.100.1.0/24", TargetKind: "local", TargetID: "local", State: "active", Origin: "create-route-table"},
				{Destination: "0.0.0.0/0", TargetKind: "igw", TargetID: "igw-egress01", State: "active", Origin: "static"},
				{Destination: "10.0.0.0/8", TargetKind: "tgw", TargetID: tgwHub, State: "active", Origin: "static"},
			}},
		model.RouteTable{Ref: ref(Hub, Region, "rtb-egress-tgw", "egress-tgw"), VPCID: "vpc-egress01", Subnets: []string{"subnet-egress-tgw-a", "subnet-egress-tgw-b"},
			Routes: []model.Route{
				{Destination: "10.100.1.0/24", TargetKind: "local", TargetID: "local", State: "active", Origin: "create-route-table"},
				{Destination: "0.0.0.0/0", TargetKind: "nat", TargetID: "nat-egress-a", State: "active", Origin: "static"},
			}})

	// An unmanaged VPC peering between prod and data bypasses the TGW.
	e.Peerings = append(e.Peerings, model.Peering{Ref: ref(Prod, Region, "pcx-prod-data", "prod-to-data"),
		RequesterVPC: "vpc-prod01", RequesterAccount: Prod, RequesterRegion: Region, RequesterCIDRs: []string{"10.20.0.0/16"},
		AccepterVPC: "vpc-data01", AccepterAccount: Data, AccepterRegion: Region, AccepterCIDRs: []string{"10.21.0.0/16"}, State: "active"})

	e.PrefixLists = append(e.PrefixLists, model.PrefixList{Ref: ref(Hub, Region, "pl-onprem01", "onprem-ranges"), AddressFamily: "IPv4",
		Entries: []string{"10.0.0.0/16", "10.1.0.0/16"}, Owner: Hub})
}
