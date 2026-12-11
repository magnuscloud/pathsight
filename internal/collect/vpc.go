package collect

import (
	"context"
	"sort"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"

	"github.com/magnuscloud/pathsight/internal/model"
)

// vpcCore reads VPCs, subnets, route tables, gateways, endpoints, peering,
// DHCP options and managed prefix lists in one account and region.
func (s *scope) vpcCore(ctx context.Context, api EC2API) {
	vpcs := ec2.NewDescribeVpcsPaginator(api, &ec2.DescribeVpcsInput{})
	for vpcs.HasMorePages() {
		out, err := vpcs.NextPage(ctx)
		if err != nil {
			s.skip("ec2", "DescribeVpcs", err)
			return // without VPCs nothing else in this region is meaningful
		}
		for _, v := range out.Vpcs {
			id := aws.ToString(v.VpcId)
			m := model.VPC{Ref: s.ref(id, name(v.Tags)), DHCPOptionsID: aws.ToString(v.DhcpOptionsId),
				IsDefault: aws.ToBool(v.IsDefault), Tags: modelTags(v.Tags)}
			for _, a := range v.CidrBlockAssociationSet {
				m.CIDRs = append(m.CIDRs, aws.ToString(a.CidrBlock))
			}
			if len(m.CIDRs) == 0 {
				m.CIDRs = []string{aws.ToString(v.CidrBlock)}
			}
			for _, a := range v.Ipv6CidrBlockAssociationSet {
				m.IPv6CIDRs = append(m.IPv6CIDRs, aws.ToString(a.Ipv6CidrBlock))
			}
			m.DNSSupport = s.vpcAttr(ctx, api, id, ec2types.VpcAttributeNameEnableDnsSupport)
			m.DNSHostnames = s.vpcAttr(ctx, api, id, ec2types.VpcAttributeNameEnableDnsHostnames)
			s.est.VPCs = append(s.est.VPCs, m)
		}
	}

	subnets := ec2.NewDescribeSubnetsPaginator(api, &ec2.DescribeSubnetsInput{})
	for subnets.HasMorePages() {
		out, err := subnets.NextPage(ctx)
		if err != nil {
			s.skip("ec2", "DescribeSubnets", err)
			break
		}
		for _, sn := range out.Subnets {
			s.est.Subnets = append(s.est.Subnets, model.Subnet{Ref: s.ref(aws.ToString(sn.SubnetId), name(sn.Tags)),
				VPCID: aws.ToString(sn.VpcId), AZ: aws.ToString(sn.AvailabilityZone), CIDR: aws.ToString(sn.CidrBlock)})
		}
	}

	rts := ec2.NewDescribeRouteTablesPaginator(api, &ec2.DescribeRouteTablesInput{})
	for rts.HasMorePages() {
		out, err := rts.NextPage(ctx)
		if err != nil {
			s.skip("ec2", "DescribeRouteTables", err)
			break
		}
		for _, rt := range out.RouteTables {
			m := model.RouteTable{Ref: s.ref(aws.ToString(rt.RouteTableId), name(rt.Tags)), VPCID: aws.ToString(rt.VpcId)}
			for _, a := range rt.Associations {
				switch {
				case aws.ToBool(a.Main):
					m.Main = true
				case a.SubnetId != nil:
					m.Subnets = append(m.Subnets, aws.ToString(a.SubnetId))
				case a.GatewayId != nil:
					m.EdgeOf = aws.ToString(a.GatewayId)
				}
			}
			for _, r := range rt.Routes {
				m.Routes = append(m.Routes, vpcRoute(r))
			}
			s.est.RouteTables = append(s.est.RouteTables, m)
		}
	}
	s.markPublicSubnets()

	igws := ec2.NewDescribeInternetGatewaysPaginator(api, &ec2.DescribeInternetGatewaysInput{})
	for igws.HasMorePages() {
		out, err := igws.NextPage(ctx)
		if err != nil {
			s.skip("ec2", "DescribeInternetGateways", err)
			break
		}
		for _, g := range out.InternetGateways {
			m := model.IGW{Ref: s.ref(aws.ToString(g.InternetGatewayId), name(g.Tags))}
			if len(g.Attachments) > 0 {
				m.VPCID = aws.ToString(g.Attachments[0].VpcId)
			}
			s.est.IGWs = append(s.est.IGWs, m)
		}
	}

	nats := ec2.NewDescribeNatGatewaysPaginator(api, &ec2.DescribeNatGatewaysInput{})
	for nats.HasMorePages() {
		out, err := nats.NextPage(ctx)
		if err != nil {
			s.skip("ec2", "DescribeNatGateways", err)
			break
		}
		for _, n := range out.NatGateways {
			s.est.NATs = append(s.est.NATs, model.NATGateway{Ref: s.ref(aws.ToString(n.NatGatewayId), name(n.Tags)),
				VPCID: aws.ToString(n.VpcId), SubnetID: aws.ToString(n.SubnetId),
				Public: n.ConnectivityType != ec2types.ConnectivityTypePrivate, State: string(n.State)})
		}
	}

	eps := ec2.NewDescribeVpcEndpointsPaginator(api, &ec2.DescribeVpcEndpointsInput{})
	for eps.HasMorePages() {
		out, err := eps.NextPage(ctx)
		if err != nil {
			s.skip("ec2", "DescribeVpcEndpoints", err)
			break
		}
		for _, e := range out.VpcEndpoints {
			s.est.Endpoints = append(s.est.Endpoints, model.VPCEndpoint{Ref: s.ref(aws.ToString(e.VpcEndpointId), name(e.Tags)),
				VPCID: aws.ToString(e.VpcId), Type: string(e.VpcEndpointType), ServiceName: aws.ToString(e.ServiceName),
				SubnetIDs: e.SubnetIds, State: string(e.State)})
		}
	}

	peers := ec2.NewDescribeVpcPeeringConnectionsPaginator(api, &ec2.DescribeVpcPeeringConnectionsInput{})
	for peers.HasMorePages() {
		out, err := peers.NextPage(ctx)
		if err != nil {
			s.skip("ec2", "DescribeVpcPeeringConnections", err)
			break
		}
		for _, p := range out.VpcPeeringConnections {
			m := model.Peering{Ref: s.ref(aws.ToString(p.VpcPeeringConnectionId), name(p.Tags))}
			if p.Status != nil {
				m.State = string(p.Status.Code)
			}
			if r := p.RequesterVpcInfo; r != nil {
				m.RequesterVPC, m.RequesterAccount, m.RequesterRegion = aws.ToString(r.VpcId), aws.ToString(r.OwnerId), aws.ToString(r.Region)
				m.RequesterCIDRs = peerCIDRs(r)
			}
			if r := p.AccepterVpcInfo; r != nil {
				m.AccepterVPC, m.AccepterAccount, m.AccepterRegion = aws.ToString(r.VpcId), aws.ToString(r.OwnerId), aws.ToString(r.Region)
				m.AccepterCIDRs = peerCIDRs(r)
			}
			s.est.Peerings = append(s.est.Peerings, m)
		}
	}

	dhcp := ec2.NewDescribeDhcpOptionsPaginator(api, &ec2.DescribeDhcpOptionsInput{})
	for dhcp.HasMorePages() {
		out, err := dhcp.NextPage(ctx)
		if err != nil {
			s.skip("ec2", "DescribeDhcpOptions", err)
			break
		}
		for _, d := range out.DhcpOptions {
			m := model.DHCPOptions{Ref: s.ref(aws.ToString(d.DhcpOptionsId), name(d.Tags))}
			for _, c := range d.DhcpConfigurations {
				var vals []string
				for _, v := range c.Values {
					vals = append(vals, aws.ToString(v.Value))
				}
				switch aws.ToString(c.Key) {
				case "domain-name":
					if len(vals) > 0 {
						m.DomainName = vals[0]
					}
				case "domain-name-servers":
					m.DNSServers = vals
					for _, v := range vals {
						if v != "AmazonProvidedDNS" {
							m.CustomDNS = true
						}
					}
				}
			}
			s.est.DHCP = append(s.est.DHCP, m)
		}
	}

	s.prefixLists(ctx, api)
}

func (s *scope) vpcAttr(ctx context.Context, api EC2API, id string, attr ec2types.VpcAttributeName) bool {
	out, err := api.DescribeVpcAttribute(ctx, &ec2.DescribeVpcAttributeInput{VpcId: aws.String(id), Attribute: attr})
	if err != nil {
		s.skip("ec2", "DescribeVpcAttribute", err)
		return false
	}
	if attr == ec2types.VpcAttributeNameEnableDnsSupport && out.EnableDnsSupport != nil {
		return aws.ToBool(out.EnableDnsSupport.Value)
	}
	if attr == ec2types.VpcAttributeNameEnableDnsHostnames && out.EnableDnsHostnames != nil {
		return aws.ToBool(out.EnableDnsHostnames.Value)
	}
	return false
}

func peerCIDRs(v *ec2types.VpcPeeringConnectionVpcInfo) []string {
	var out []string
	for _, c := range v.CidrBlockSet {
		out = append(out, aws.ToString(c.CidrBlock))
	}
	if len(out) == 0 && v.CidrBlock != nil {
		out = []string{aws.ToString(v.CidrBlock)}
	}
	return out
}

func vpcRoute(r ec2types.Route) model.Route {
	m := model.Route{State: string(r.State), Origin: string(r.Origin)}
	switch {
	case r.DestinationCidrBlock != nil:
		m.Destination = aws.ToString(r.DestinationCidrBlock)
	case r.DestinationIpv6CidrBlock != nil:
		m.Destination = aws.ToString(r.DestinationIpv6CidrBlock)
	case r.DestinationPrefixListId != nil:
		m.DestinationPrefixList = aws.ToString(r.DestinationPrefixListId)
	}
	switch {
	case r.GatewayId != nil && aws.ToString(r.GatewayId) == "local":
		m.TargetKind, m.TargetID = "local", "local"
	case r.GatewayId != nil && len(aws.ToString(r.GatewayId)) >= 4 && aws.ToString(r.GatewayId)[:4] == "igw-":
		m.TargetKind, m.TargetID = "igw", aws.ToString(r.GatewayId)
	case r.GatewayId != nil && len(aws.ToString(r.GatewayId)) >= 4 && aws.ToString(r.GatewayId)[:4] == "vgw-":
		m.TargetKind, m.TargetID = "vgw", aws.ToString(r.GatewayId)
	case r.GatewayId != nil && len(aws.ToString(r.GatewayId)) >= 5 && aws.ToString(r.GatewayId)[:5] == "vpce-":
		m.TargetKind, m.TargetID = "endpoint", aws.ToString(r.GatewayId)
	case r.GatewayId != nil:
		m.TargetKind, m.TargetID = "gateway", aws.ToString(r.GatewayId)
	case r.NatGatewayId != nil:
		m.TargetKind, m.TargetID = "nat", aws.ToString(r.NatGatewayId)
	case r.TransitGatewayId != nil:
		m.TargetKind, m.TargetID = "tgw", aws.ToString(r.TransitGatewayId)
	case r.VpcPeeringConnectionId != nil:
		m.TargetKind, m.TargetID = "peering", aws.ToString(r.VpcPeeringConnectionId)
	case r.EgressOnlyInternetGatewayId != nil:
		m.TargetKind, m.TargetID = "egress-igw", aws.ToString(r.EgressOnlyInternetGatewayId)
	case r.NetworkInterfaceId != nil:
		m.TargetKind, m.TargetID = "eni", aws.ToString(r.NetworkInterfaceId)
	case r.InstanceId != nil:
		m.TargetKind, m.TargetID = "instance", aws.ToString(r.InstanceId)
	case r.CarrierGatewayId != nil, r.LocalGatewayId != nil, r.CoreNetworkArn != nil:
		m.TargetKind = "other"
	default:
		m.TargetKind = "blackhole"
	}
	if r.State == ec2types.RouteStateBlackhole {
		m.TargetKind = "blackhole"
	}
	return m
}

// markPublicSubnets flags subnets whose effective route table sends the
// default route to an internet gateway.
func (s *scope) markPublicSubnets() {
	hasIGWDefault := func(rt model.RouteTable) bool {
		for _, r := range rt.Routes {
			if (r.Destination == "0.0.0.0/0") && r.TargetKind == "igw" && r.State == "active" {
				return true
			}
		}
		return false
	}
	explicit := map[string]model.RouteTable{}
	mainOf := map[string]model.RouteTable{}
	for _, rt := range s.est.RouteTables {
		for _, sn := range rt.Subnets {
			explicit[sn] = rt
		}
		if rt.Main {
			mainOf[rt.VPCID] = rt
		}
	}
	for i := range s.est.Subnets {
		sn := &s.est.Subnets[i]
		rt, ok := explicit[sn.ID]
		if !ok {
			rt, ok = mainOf[sn.VPCID]
		}
		sn.Public = ok && hasIGWDefault(rt)
	}
}

func (s *scope) prefixLists(ctx context.Context, api EC2API) {
	pls := ec2.NewDescribeManagedPrefixListsPaginator(api, &ec2.DescribeManagedPrefixListsInput{})
	for pls.HasMorePages() {
		out, err := pls.NextPage(ctx)
		if err != nil {
			s.skip("ec2", "DescribeManagedPrefixLists", err)
			return
		}
		for _, p := range out.PrefixLists {
			id := aws.ToString(p.PrefixListId)
			if aws.ToString(p.OwnerId) == "AWS" { // AWS-managed lists are service ranges, not the estate
				continue
			}
			m := model.PrefixList{Ref: s.ref(id, aws.ToString(p.PrefixListName)), AddressFamily: aws.ToString(p.AddressFamily), Owner: aws.ToString(p.OwnerId)}
			ents := ec2.NewGetManagedPrefixListEntriesPaginator(api, &ec2.GetManagedPrefixListEntriesInput{PrefixListId: aws.String(id)})
			for ents.HasMorePages() {
				eo, err := ents.NextPage(ctx)
				if err != nil {
					s.skip("ec2", "GetManagedPrefixListEntries", err)
					break
				}
				for _, e := range eo.Entries {
					m.Entries = append(m.Entries, aws.ToString(e.Cidr))
				}
			}
			sort.Strings(m.Entries)
			s.est.PrefixLists = append(s.est.PrefixLists, m)
		}
	}
}
