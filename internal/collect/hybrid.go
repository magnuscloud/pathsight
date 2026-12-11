package collect

import (
	"context"
	"strconv"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/directconnect"
	dxtypes "github.com/aws/aws-sdk-go-v2/service/directconnect/types"
	"github.com/aws/aws-sdk-go-v2/service/ec2"

	"github.com/magnuscloud/pathsight/internal/model"
)

// directConnect reads connections, LAGs, virtual interfaces with BGP status,
// Direct Connect gateways, their associations and allowed prefixes, and
// pending cross-account association proposals. BGP status is the field Direct
// Connect returns for each peer, so no metrics are needed.
func (s *scope) directConnect(ctx context.Context, api DXAPI) {
	conns, err := api.DescribeConnections(ctx, &directconnect.DescribeConnectionsInput{})
	if err != nil {
		s.skip("directconnect", "DescribeConnections", err)
	} else {
		for _, c := range conns.Connections {
			if c.ConnectionState == dxtypes.ConnectionStateDeleted || c.ConnectionState == dxtypes.ConnectionStateRejected {
				continue
			}
			s.est.DXConnections = append(s.est.DXConnections, model.DXConnection{
				Ref: s.ref(aws.ToString(c.ConnectionId), aws.ToString(c.ConnectionName)), Location: aws.ToString(c.Location),
				Bandwidth: aws.ToString(c.Bandwidth), State: string(c.ConnectionState), LagID: aws.ToString(c.LagId),
				Hosted: aws.ToString(c.PartnerName) != "", OwnerAccount: aws.ToString(c.OwnerAccount)})
		}
	}

	lags, err := api.DescribeLags(ctx, &directconnect.DescribeLagsInput{})
	if err != nil {
		s.skip("directconnect", "DescribeLags", err)
	} else {
		for _, l := range lags.Lags {
			if l.LagState == dxtypes.LagStateDeleted {
				continue
			}
			m := model.DXLag{Ref: s.ref(aws.ToString(l.LagId), aws.ToString(l.LagName)), Location: aws.ToString(l.Location),
				Bandwidth: aws.ToString(l.ConnectionsBandwidth), State: string(l.LagState), MinimumLinks: int(l.MinimumLinks)}
			for _, c := range l.Connections {
				m.ConnectionIDs = append(m.ConnectionIDs, aws.ToString(c.ConnectionId))
				if c.ConnectionState == dxtypes.ConnectionStateAvailable {
					m.ConnectionsUp++
				}
			}
			s.est.DXLags = append(s.est.DXLags, m)
		}
	}

	vifs, err := api.DescribeVirtualInterfaces(ctx, &directconnect.DescribeVirtualInterfacesInput{})
	if err != nil {
		s.skip("directconnect", "DescribeVirtualInterfaces", err)
	} else {
		for _, v := range vifs.VirtualInterfaces {
			if v.VirtualInterfaceState == dxtypes.VirtualInterfaceStateDeleted || v.VirtualInterfaceState == dxtypes.VirtualInterfaceStateDeleting {
				continue
			}
			m := model.VIF{Ref: s.ref(aws.ToString(v.VirtualInterfaceId), aws.ToString(v.VirtualInterfaceName)),
				Type: aws.ToString(v.VirtualInterfaceType), ConnectionID: aws.ToString(v.ConnectionId), VLAN: v.Vlan,
				OwnerAccount: aws.ToString(v.OwnerAccount), State: string(v.VirtualInterfaceState),
				DXGatewayID: aws.ToString(v.DirectConnectGatewayId), VGWID: aws.ToString(v.VirtualGatewayId), CustomerASN: int64(v.Asn)}
			for _, p := range v.BgpPeers {
				m.Peers = append(m.Peers, model.BGPPeer{ASN: int64(p.Asn), AddressFamily: string(p.AddressFamily),
					AmazonAddress: aws.ToString(p.AmazonAddress), CustomerAddress: aws.ToString(p.CustomerAddress),
					BGPStatus: string(p.BgpStatus), State: string(p.BgpPeerState)})
			}
			for _, r := range v.RouteFilterPrefixes {
				m.RouteFilterPrefixes = append(m.RouteFilterPrefixes, aws.ToString(r.Cidr))
			}
			s.est.VIFs = append(s.est.VIFs, m)
		}
	}

	gws, err := api.DescribeDirectConnectGateways(ctx, &directconnect.DescribeDirectConnectGatewaysInput{})
	if err != nil {
		s.skip("directconnect", "DescribeDirectConnectGateways", err)
		return
	}
	for _, g := range gws.DirectConnectGateways {
		if g.DirectConnectGatewayState == dxtypes.DirectConnectGatewayStateDeleted {
			continue
		}
		id := aws.ToString(g.DirectConnectGatewayId)
		s.est.DXGateways = append(s.est.DXGateways, model.DXGateway{Ref: s.ref(id, aws.ToString(g.DirectConnectGatewayName)),
			ASN: aws.ToInt64(g.AmazonSideAsn), Owner: aws.ToString(g.OwnerAccount), State: string(g.DirectConnectGatewayState)})

		as, err := api.DescribeDirectConnectGatewayAssociations(ctx, &directconnect.DescribeDirectConnectGatewayAssociationsInput{DirectConnectGatewayId: aws.String(id)})
		if err != nil {
			s.skip("directconnect", "DescribeDirectConnectGatewayAssociations", err)
		} else {
			for _, a := range as.DirectConnectGatewayAssociations {
				if a.AssociationState == dxtypes.DirectConnectGatewayAssociationStateDisassociated {
					continue
				}
				m := model.DXAssociation{Ref: s.ref(aws.ToString(a.AssociationId), ""), DXGatewayID: id, State: string(a.AssociationState)}
				if ag := a.AssociatedGateway; ag != nil {
					m.AssociatedID, m.AssociatedOwner = aws.ToString(ag.Id), aws.ToString(ag.OwnerAccount)
					m.AssociatedKind = gatewayKind(ag.Type)
					m.Region = aws.ToString(ag.Region)
				}
				for _, p := range a.AllowedPrefixesToDirectConnectGateway {
					m.AllowedPrefixes = append(m.AllowedPrefixes, aws.ToString(p.Cidr))
				}
				s.est.DXAssocs = append(s.est.DXAssocs, m)
			}
		}

		ps, err := api.DescribeDirectConnectGatewayAssociationProposals(ctx, &directconnect.DescribeDirectConnectGatewayAssociationProposalsInput{DirectConnectGatewayId: aws.String(id)})
		if err != nil {
			s.skip("directconnect", "DescribeDirectConnectGatewayAssociationProposals", err)
			continue
		}
		for _, p := range ps.DirectConnectGatewayAssociationProposals {
			if p.ProposalState != dxtypes.DirectConnectGatewayAssociationProposalStateRequested {
				continue
			}
			m := model.DXAssociation{Ref: s.ref(aws.ToString(p.ProposalId), ""), DXGatewayID: id, State: "proposed", Pending: true}
			if ag := p.AssociatedGateway; ag != nil {
				m.AssociatedID, m.AssociatedOwner, m.AssociatedKind = aws.ToString(ag.Id), aws.ToString(ag.OwnerAccount), gatewayKind(ag.Type)
				m.Region = aws.ToString(ag.Region)
			}
			for _, c := range p.RequestedAllowedPrefixesToDirectConnectGateway {
				m.AllowedPrefixes = append(m.AllowedPrefixes, aws.ToString(c.Cidr))
			}
			s.est.DXAssocs = append(s.est.DXAssocs, m)
		}
	}
}

func gatewayKind(t dxtypes.GatewayType) string {
	if t == dxtypes.GatewayTypeTransitGateway {
		return "tgw"
	}
	return "vgw"
}

// vpn reads virtual private gateways, customer gateways and Site-to-Site VPN
// connections with tunnel status.
func (s *scope) vpn(ctx context.Context, api EC2API) {
	vgws, err := api.DescribeVpnGateways(ctx, &ec2.DescribeVpnGatewaysInput{})
	if err != nil {
		s.skip("ec2", "DescribeVpnGateways", err)
	} else {
		for _, g := range vgws.VpnGateways {
			if string(g.State) == "deleted" {
				continue
			}
			m := model.VGW{Ref: s.ref(aws.ToString(g.VpnGatewayId), name(g.Tags)), ASN: aws.ToInt64(g.AmazonSideAsn), State: string(g.State)}
			for _, a := range g.VpcAttachments {
				if string(a.State) == "attached" {
					m.VPCID = aws.ToString(a.VpcId)
				}
			}
			s.est.VGWs = append(s.est.VGWs, m)
		}
	}
	cgws, err := api.DescribeCustomerGateways(ctx, &ec2.DescribeCustomerGatewaysInput{})
	if err != nil {
		s.skip("ec2", "DescribeCustomerGateways", err)
	} else {
		for _, g := range cgws.CustomerGateways {
			asn, _ := strconv.ParseInt(aws.ToString(g.BgpAsn), 10, 64)
			s.est.CGWs = append(s.est.CGWs, model.CustomerGateway{Ref: s.ref(aws.ToString(g.CustomerGatewayId), name(g.Tags)), IP: aws.ToString(g.IpAddress), ASN: asn})
		}
	}
	vpns, err := api.DescribeVpnConnections(ctx, &ec2.DescribeVpnConnectionsInput{})
	if err != nil {
		s.skip("ec2", "DescribeVpnConnections", err)
		return
	}
	for _, v := range vpns.VpnConnections {
		if string(v.State) == "deleted" || string(v.State) == "deleting" {
			continue
		}
		m := model.VPNConnection{Ref: s.ref(aws.ToString(v.VpnConnectionId), name(v.Tags)), CustomerGatewayID: aws.ToString(v.CustomerGatewayId),
			TGWID: aws.ToString(v.TransitGatewayId), VGWID: aws.ToString(v.VpnGatewayId), State: string(v.State)}
		if v.Options != nil {
			m.StaticRoutesOnly = aws.ToBool(v.Options.StaticRoutesOnly)
		}
		for _, r := range v.Routes {
			m.StaticRoutes = append(m.StaticRoutes, aws.ToString(r.DestinationCidrBlock))
		}
		for _, t := range v.VgwTelemetry {
			m.Tunnels = append(m.Tunnels, model.VPNTunnel{OutsideIP: aws.ToString(t.OutsideIpAddress), Status: string(t.Status), BGPRoutes: aws.ToInt32(t.AcceptedRouteCount)})
		}
		s.est.VPNs = append(s.est.VPNs, m)
	}
}
