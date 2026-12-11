package collect

import (
	"context"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"

	"github.com/magnuscloud/pathsight/internal/model"
)

// transit reads Transit Gateways, their attachments, route tables,
// associations, propagations and routes. Route tables, associations and
// routes are only visible in the account that owns the gateway (the hub); a
// spoke account sees just its own attachments.
func (s *scope) transit(ctx context.Context, api EC2API) {
	owned := map[string]bool{}
	tgws := ec2.NewDescribeTransitGatewaysPaginator(api, &ec2.DescribeTransitGatewaysInput{})
	for tgws.HasMorePages() {
		out, err := tgws.NextPage(ctx)
		if err != nil {
			s.skip("ec2", "DescribeTransitGateways", err)
			return
		}
		for _, t := range out.TransitGateways {
			if t.State == ec2types.TransitGatewayStateDeleted {
				continue
			}
			m := model.TransitGateway{Ref: s.ref(aws.ToString(t.TransitGatewayId), name(t.Tags)), Owner: aws.ToString(t.OwnerId), State: string(t.State)}
			if o := t.Options; o != nil {
				m.ASN = aws.ToInt64(o.AmazonSideAsn)
				m.DefaultAssociationTable = aws.ToString(o.AssociationDefaultRouteTableId)
				m.DefaultPropagationTable = aws.ToString(o.PropagationDefaultRouteTableId)
				m.AutoAssociate = o.DefaultRouteTableAssociation == ec2types.DefaultRouteTableAssociationValueEnable
				m.AutoPropagate = o.DefaultRouteTablePropagation == ec2types.DefaultRouteTablePropagationValueEnable
				m.DNSSupport = o.DnsSupport == ec2types.DnsSupportValueEnable
				m.CIDRBlocks = o.TransitGatewayCidrBlocks
			}
			if m.Owner == s.account {
				owned[m.ID] = true
			}
			s.est.TGWs = append(s.est.TGWs, m)
		}
	}

	atts := ec2.NewDescribeTransitGatewayAttachmentsPaginator(api, &ec2.DescribeTransitGatewayAttachmentsInput{})
	byID := map[string]int{}
	for atts.HasMorePages() {
		out, err := atts.NextPage(ctx)
		if err != nil {
			s.skip("ec2", "DescribeTransitGatewayAttachments", err)
			break
		}
		for _, a := range out.TransitGatewayAttachments {
			if a.State == ec2types.TransitGatewayAttachmentStateDeleted {
				continue
			}
			m := model.TGWAttachment{Ref: s.ref(aws.ToString(a.TransitGatewayAttachmentId), name(a.Tags)),
				TGWID: aws.ToString(a.TransitGatewayId), Type: attType(a.ResourceType),
				ResourceID: aws.ToString(a.ResourceId), ResourceOwner: aws.ToString(a.ResourceOwnerId), State: string(a.State)}
			if a.Association != nil {
				m.Association = aws.ToString(a.Association.TransitGatewayRouteTableId)
			}
			byID[m.ID] = len(s.est.TGWAttachments)
			s.est.TGWAttachments = append(s.est.TGWAttachments, m)
		}
	}

	vatts := ec2.NewDescribeTransitGatewayVpcAttachmentsPaginator(api, &ec2.DescribeTransitGatewayVpcAttachmentsInput{})
	for vatts.HasMorePages() {
		out, err := vatts.NextPage(ctx)
		if err != nil {
			s.skip("ec2", "DescribeTransitGatewayVpcAttachments", err)
			break
		}
		for _, a := range out.TransitGatewayVpcAttachments {
			i, ok := byID[aws.ToString(a.TransitGatewayAttachmentId)]
			if !ok {
				continue
			}
			s.est.TGWAttachments[i].SubnetIDs = a.SubnetIds
			if a.Options != nil {
				s.est.TGWAttachments[i].ApplianceMode = a.Options.ApplianceModeSupport == ec2types.ApplianceModeSupportValueEnable
			}
		}
	}

	peers, err := api.DescribeTransitGatewayPeeringAttachments(ctx, &ec2.DescribeTransitGatewayPeeringAttachmentsInput{})
	if err != nil {
		s.skip("ec2", "DescribeTransitGatewayPeeringAttachments", err)
	} else {
		for _, p := range peers.TransitGatewayPeeringAttachments {
			i, ok := byID[aws.ToString(p.TransitGatewayAttachmentId)]
			if !ok {
				continue
			}
			// The peer is whichever side is not the local gateway.
			peer := p.AccepterTgwInfo
			if p.AccepterTgwInfo != nil && owned[aws.ToString(p.AccepterTgwInfo.TransitGatewayId)] {
				peer = p.RequesterTgwInfo
			}
			if peer != nil {
				s.est.TGWAttachments[i].PeerTGW = aws.ToString(peer.TransitGatewayId)
				s.est.TGWAttachments[i].ResourceRegion = aws.ToString(peer.Region)
				s.est.TGWAttachments[i].ResourceOwner = aws.ToString(peer.OwnerId)
			}
		}
	}

	rts := ec2.NewDescribeTransitGatewayRouteTablesPaginator(api, &ec2.DescribeTransitGatewayRouteTablesInput{})
	for rts.HasMorePages() {
		out, err := rts.NextPage(ctx)
		if err != nil {
			s.skip("ec2", "DescribeTransitGatewayRouteTables", err)
			break
		}
		for _, rt := range out.TransitGatewayRouteTables {
			if rt.State == ec2types.TransitGatewayRouteTableStateDeleted {
				continue
			}
			id := aws.ToString(rt.TransitGatewayRouteTableId)
			m := model.TGWRouteTable{Ref: s.ref(id, name(rt.Tags)), TGWID: aws.ToString(rt.TransitGatewayId),
				IsDefaultAssoc: aws.ToBool(rt.DefaultAssociationRouteTable), IsDefaultProp: aws.ToBool(rt.DefaultPropagationRouteTable)}
			m.Segment = tagValue(rt.Tags, "segment")
			if m.Segment == "" {
				m.Segment = strings.ToLower(m.Name)
			}
			s.tgwAssocProps(ctx, api, id, byID)
			m.Routes = s.tgwRoutes(ctx, api, id)
			s.est.TGWRouteTables = append(s.est.TGWRouteTables, m)
		}
	}
}

func (s *scope) tgwAssocProps(ctx context.Context, api EC2API, rtID string, byID map[string]int) {
	as := ec2.NewGetTransitGatewayRouteTableAssociationsPaginator(api, &ec2.GetTransitGatewayRouteTableAssociationsInput{TransitGatewayRouteTableId: aws.String(rtID)})
	for as.HasMorePages() {
		out, err := as.NextPage(ctx)
		if err != nil {
			s.skip("ec2", "GetTransitGatewayRouteTableAssociations", err)
			break
		}
		for _, a := range out.Associations {
			if i, ok := byID[aws.ToString(a.TransitGatewayAttachmentId)]; ok {
				s.est.TGWAttachments[i].Association = rtID
			}
		}
	}
	ps := ec2.NewGetTransitGatewayRouteTablePropagationsPaginator(api, &ec2.GetTransitGatewayRouteTablePropagationsInput{TransitGatewayRouteTableId: aws.String(rtID)})
	for ps.HasMorePages() {
		out, err := ps.NextPage(ctx)
		if err != nil {
			s.skip("ec2", "GetTransitGatewayRouteTablePropagations", err)
			break
		}
		for _, p := range out.TransitGatewayRouteTablePropagations {
			if i, ok := byID[aws.ToString(p.TransitGatewayAttachmentId)]; ok && p.State == ec2types.TransitGatewayPropagationStateEnabled {
				s.est.TGWAttachments[i].Propagations = append(s.est.TGWAttachments[i].Propagations, rtID)
			}
		}
	}
}

func (s *scope) tgwRoutes(ctx context.Context, api EC2API, rtID string) []model.Route {
	out, err := api.SearchTransitGatewayRoutes(ctx, &ec2.SearchTransitGatewayRoutesInput{
		TransitGatewayRouteTableId: aws.String(rtID),
		Filters:                    []ec2types.Filter{{Name: aws.String("state"), Values: []string{"active", "blackhole"}}},
		MaxResults:                 aws.Int32(1000),
	})
	if err != nil {
		s.skip("ec2", "SearchTransitGatewayRoutes", err)
		return nil
	}
	if aws.ToBool(out.AdditionalRoutesAvailable) {
		// More than 1000 routes: say so rather than trace on a partial table.
		s.skip("ec2", "SearchTransitGatewayRoutes", errTruncated(rtID))
	}
	var routes []model.Route
	for _, r := range out.Routes {
		m := model.Route{Destination: aws.ToString(r.DestinationCidrBlock), DestinationPrefixList: aws.ToString(r.PrefixListId),
			State: string(r.State), Origin: string(r.Type), TargetKind: "attachment"}
		if r.State == ec2types.TransitGatewayRouteStateBlackhole {
			m.TargetKind = "blackhole"
		}
		if len(r.TransitGatewayAttachments) > 0 {
			a := r.TransitGatewayAttachments[0]
			m.TargetID = aws.ToString(a.TransitGatewayAttachmentId)
			m.AttachmentType = attType(a.ResourceType)
		}
		routes = append(routes, m)
	}
	return routes
}

type errTruncated string

func (e errTruncated) Error() string {
	return "route table " + string(e) + " has more than 1000 routes: only the first 1000 were read"
}

func attType(t ec2types.TransitGatewayAttachmentResourceType) string {
	switch t {
	case ec2types.TransitGatewayAttachmentResourceTypeVpc:
		return model.AttVPC
	case ec2types.TransitGatewayAttachmentResourceTypeVpn:
		return model.AttVPN
	case ec2types.TransitGatewayAttachmentResourceTypeDirectConnectGateway:
		return model.AttDXGW
	case ec2types.TransitGatewayAttachmentResourceTypePeering, ec2types.TransitGatewayAttachmentResourceTypeTgwPeering:
		return model.AttPeering
	case ec2types.TransitGatewayAttachmentResourceTypeConnect:
		return model.AttConnect
	}
	return string(t)
}
