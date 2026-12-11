package demo

import "github.com/magnuscloud/pathsight/internal/model"

// IDs the tests and the tracer refer to.
const (
	attProd    = "tgw-attach-prod"
	attData    = "tgw-attach-data"
	attNonProd = "tgw-attach-nonprod"
	attShared  = "tgw-attach-shared"
	attSandbox = "tgw-attach-sandbox"
	attInspect = "tgw-attach-inspect"
	attEgress  = "tgw-attach-egress"
	attDXGW    = "tgw-attach-dxgw"
	attVPN     = "tgw-attach-vpn"
	attPeer    = "tgw-attach-peer-dr"

	rtProd    = "tgw-rtb-prod"
	rtNonProd = "tgw-rtb-nonprod"
	rtShared  = "tgw-rtb-shared"
	rtOnPrem  = "tgw-rtb-onprem"
	rtInspect = "tgw-rtb-inspection"
	rtEgress  = "tgw-rtb-egress"
)

func (b *builder) transit() {
	e := b.e
	e.TGWs = append(e.TGWs,
		model.TransitGateway{Ref: ref(Hub, Region, tgwHub, "hub-tgw"), Owner: Hub, ASN: 64512, DNSSupport: true, State: "available",
			CIDRBlocks: []string{"169.254.100.0/24"}},
		model.TransitGateway{Ref: ref(Hub, DRRegion, "tgw-0dr0000000000001", "dr-tgw"), Owner: Hub, ASN: 64513, DNSSupport: true, State: "available",
			AutoAssociate: false, AutoPropagate: false})
	// The hub TGW keeps default association and propagation on: every attachment
	// that is not placed explicitly lands in the default table.
	e.TGWs[0].AutoAssociate, e.TGWs[0].AutoPropagate = true, true
	e.TGWs[0].DefaultAssociationTable, e.TGWs[0].DefaultPropagationTable = rtShared, rtShared

	vpcAtt := func(id, name, acct, vpc string, subnets []string, assoc string, props []string, appliance bool) {
		e.TGWAttachments = append(e.TGWAttachments, model.TGWAttachment{Ref: ref(acct, Region, id, name), TGWID: tgwHub, Type: model.AttVPC,
			ResourceID: vpc, ResourceOwner: acct, State: "available", Association: assoc, Propagations: props, SubnetIDs: subnets, ApplianceMode: appliance})
	}
	sub := func(vpc string, n int) []string {
		var out []string
		for i := 0; i < n; i++ {
			out = append(out, "subnet-"+vpc+"-"+string(rune('a'+i)))
		}
		return out
	}
	vpcAtt(attProd, "prod-app", Prod, "vpc-prod01", sub("vpc-prod01", 3), rtProd, []string{rtInspect}, false)
	vpcAtt(attData, "prod-data", Data, "vpc-data01", sub("vpc-data01", 3), rtProd, []string{rtInspect}, false)
	vpcAtt(attNonProd, "nonprod-app", NonProd, "vpc-nonprod01", sub("vpc-nonprod01", 3), rtNonProd, []string{rtInspect}, false)
	vpcAtt(attShared, "shared-services", Shared, "vpc-shared01", sub("vpc-shared01", 3), rtShared, []string{rtInspect}, false)
	// The sandbox is placed in the non-prod segment but also propagates into
	// prod: a leak, and its 10.0.0.0/16 overlaps the on-prem HQ range.
	vpcAtt(attSandbox, "sandbox", Sandbox, "vpc-sandbox01", sub("vpc-sandbox01", 2), rtNonProd, []string{rtInspect, rtProd}, false)
	// The inspection attachment has appliance mode off, which breaks stateful
	// inspection when return traffic crosses AZs.
	vpcAtt(attInspect, "inspection", Hub, "vpc-inspect01", []string{"subnet-insp-tgw-a", "subnet-insp-tgw-b"}, rtInspect, nil, false)
	vpcAtt(attEgress, "egress", Hub, "vpc-egress01", []string{"subnet-egress-tgw-a", "subnet-egress-tgw-b"}, rtEgress, nil, true)
	e.TGWAttachments = append(e.TGWAttachments,
		model.TGWAttachment{Ref: ref(Hub, Region, attDXGW, "dx-gateway"), TGWID: tgwHub, Type: model.AttDXGW, ResourceID: "dxgw-0001", ResourceOwner: Hub,
			State: "available", Association: rtOnPrem, Propagations: []string{rtInspect}},
		model.TGWAttachment{Ref: ref(Hub, Region, attVPN, "hq-vpn-backup"), TGWID: tgwHub, Type: model.AttVPN, ResourceID: "vpn-0001", ResourceOwner: Hub,
			State: "available", Association: rtOnPrem, Propagations: []string{rtInspect}},
		model.TGWAttachment{Ref: ref(Hub, Region, attPeer, "peer-to-dr"), TGWID: tgwHub, Type: model.AttPeering, ResourceID: "tgw-0dr0000000000001", ResourceOwner: Hub,
			ResourceRegion: DRRegion, PeerTGW: "tgw-0dr0000000000001", State: "available", Association: rtInspect})

	rt := func(id, name, segment string, routes ...model.Route) {
		e.TGWRouteTables = append(e.TGWRouteTables, model.TGWRouteTable{Ref: ref(Hub, Region, id, name), TGWID: tgwHub, Segment: segment, Routes: routes})
	}
	toInspect := model.Route{Destination: "0.0.0.0/0", TargetKind: "attachment", TargetID: attInspect, AttachmentType: model.AttVPC, State: "active", Origin: "static"}
	prop := func(cidr, att, typ string) model.Route {
		return model.Route{Destination: cidr, TargetKind: "attachment", TargetID: att, AttachmentType: typ, State: "active", Origin: "propagated"}
	}
	static := func(cidr, att, typ string) model.Route {
		return model.Route{Destination: cidr, TargetKind: "attachment", TargetID: att, AttachmentType: typ, State: "active", Origin: "static"}
	}
	rt(rtProd, "prod", "prod", toInspect,
		model.Route{Destination: "10.30.0.0/16", TargetKind: "blackhole", State: "blackhole", Origin: "static"}, // prod must not reach non-prod
		prop("10.0.0.0/16", attSandbox, model.AttVPC))                                                           // the leak
	rt(rtNonProd, "non-prod", "non-prod", toInspect)
	rt(rtShared, "shared", "shared", toInspect)
	rt(rtOnPrem, "on-prem", "on-prem",
		static("10.20.0.0/16", attInspect, model.AttVPC), static("10.21.0.0/16", attInspect, model.AttVPC),
		static("10.30.0.0/16", attInspect, model.AttVPC), static("10.50.0.0/16", attInspect, model.AttVPC))
	rt(rtInspect, "inspection", "inspection",
		prop("10.20.0.0/16", attProd, model.AttVPC), prop("10.21.0.0/16", attData, model.AttVPC),
		prop("10.30.0.0/16", attNonProd, model.AttVPC), prop("10.50.0.0/16", attShared, model.AttVPC),
		prop("10.0.0.0/16", attSandbox, model.AttVPC),
		prop("10.0.0.0/16", attDXGW, model.AttDXGW), prop("10.1.0.0/16", attDXGW, model.AttDXGW),
		static("10.1.0.0/16", attVPN, model.AttVPN),
		static("0.0.0.0/0", attEgress, model.AttVPC), static("10.60.0.0/16", attPeer, model.AttPeering))
	rt(rtEgress, "egress", "egress", static("10.0.0.0/8", attInspect, model.AttVPC))

	e.RAMShares = append(e.RAMShares,
		model.RAMShare{Ref: ref(Hub, Region, "share-tgw", "hub-tgw-share"), OwnerAccount: Hub, Status: "ACTIVE", ResourceType: "ec2:TransitGateway",
			ResourceARNs: []string{"arn:aws:ec2:eu-west-1:" + Hub + ":transit-gateway/" + tgwHub}, Principals: []string{"arn:aws:organizations::000000000000:organization/o-demo123456"}},
		model.RAMShare{Ref: ref(Hub, Region, "share-tgw-partner", "partner-tgw-share"), OwnerAccount: Hub, Status: "ACTIVE", ResourceType: "ec2:TransitGateway",
			ResourceARNs: []string{"arn:aws:ec2:eu-west-1:" + Hub + ":transit-gateway/" + tgwHub}, Principals: []string{"999999999999"}, AllowExternal: true})
}
