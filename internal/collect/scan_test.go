package collect

import (
	"context"
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/directconnect"
	dxtypes "github.com/aws/aws-sdk-go-v2/service/directconnect/types"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/smithy-go"

	"github.com/magnuscloud/pathsight/internal/auth"
	"github.com/magnuscloud/pathsight/internal/model"
)

// hubEC2 is a hub account with one Transit Gateway, one spoke attachment and
// one route table; spokeEC2 is a spoke VPC that sees only its own attachment.
type hubEC2 struct{ emptyEC2 }

func (hubEC2) DescribeRegions(context.Context, *ec2.DescribeRegionsInput, ...func(*ec2.Options)) (*ec2.DescribeRegionsOutput, error) {
	return &ec2.DescribeRegionsOutput{Regions: []ec2types.Region{{RegionName: aws.String("eu-west-1")}}}, nil
}
func (hubEC2) DescribeTransitGateways(context.Context, *ec2.DescribeTransitGatewaysInput, ...func(*ec2.Options)) (*ec2.DescribeTransitGatewaysOutput, error) {
	return &ec2.DescribeTransitGatewaysOutput{TransitGateways: []ec2types.TransitGateway{{
		TransitGatewayId: aws.String("tgw-1"), OwnerId: aws.String("111111111111"), State: ec2types.TransitGatewayStateAvailable,
		Options: &ec2types.TransitGatewayOptions{AmazonSideAsn: aws.Int64(64512), DefaultRouteTableAssociation: ec2types.DefaultRouteTableAssociationValueEnable},
	}}}, nil
}
func (hubEC2) DescribeTransitGatewayAttachments(context.Context, *ec2.DescribeTransitGatewayAttachmentsInput, ...func(*ec2.Options)) (*ec2.DescribeTransitGatewayAttachmentsOutput, error) {
	return &ec2.DescribeTransitGatewayAttachmentsOutput{TransitGatewayAttachments: []ec2types.TransitGatewayAttachment{{
		TransitGatewayAttachmentId: aws.String("tgw-attach-1"), TransitGatewayId: aws.String("tgw-1"), ResourceType: ec2types.TransitGatewayAttachmentResourceTypeVpc,
		ResourceId: aws.String("vpc-spoke"), ResourceOwnerId: aws.String("222222222222"), State: ec2types.TransitGatewayAttachmentStateAvailable,
	}}}, nil
}
func (hubEC2) DescribeTransitGatewayRouteTables(context.Context, *ec2.DescribeTransitGatewayRouteTablesInput, ...func(*ec2.Options)) (*ec2.DescribeTransitGatewayRouteTablesOutput, error) {
	return &ec2.DescribeTransitGatewayRouteTablesOutput{TransitGatewayRouteTables: []ec2types.TransitGatewayRouteTable{{
		TransitGatewayRouteTableId: aws.String("tgw-rtb-1"), TransitGatewayId: aws.String("tgw-1"),
		Tags: []ec2types.Tag{{Key: aws.String("Name"), Value: aws.String("Prod")}},
	}}}, nil
}
func (hubEC2) GetTransitGatewayRouteTableAssociations(context.Context, *ec2.GetTransitGatewayRouteTableAssociationsInput, ...func(*ec2.Options)) (*ec2.GetTransitGatewayRouteTableAssociationsOutput, error) {
	return &ec2.GetTransitGatewayRouteTableAssociationsOutput{Associations: []ec2types.TransitGatewayRouteTableAssociation{{TransitGatewayAttachmentId: aws.String("tgw-attach-1")}}}, nil
}
func (hubEC2) GetTransitGatewayRouteTablePropagations(context.Context, *ec2.GetTransitGatewayRouteTablePropagationsInput, ...func(*ec2.Options)) (*ec2.GetTransitGatewayRouteTablePropagationsOutput, error) {
	return &ec2.GetTransitGatewayRouteTablePropagationsOutput{TransitGatewayRouteTablePropagations: []ec2types.TransitGatewayRouteTablePropagation{
		{TransitGatewayAttachmentId: aws.String("tgw-attach-1"), State: ec2types.TransitGatewayPropagationStateEnabled}}}, nil
}
func (hubEC2) SearchTransitGatewayRoutes(context.Context, *ec2.SearchTransitGatewayRoutesInput, ...func(*ec2.Options)) (*ec2.SearchTransitGatewayRoutesOutput, error) {
	return &ec2.SearchTransitGatewayRoutesOutput{Routes: []ec2types.TransitGatewayRoute{
		{DestinationCidrBlock: aws.String("10.20.0.0/16"), State: ec2types.TransitGatewayRouteStateActive, Type: ec2types.TransitGatewayRouteTypePropagated,
			TransitGatewayAttachments: []ec2types.TransitGatewayRouteAttachment{{TransitGatewayAttachmentId: aws.String("tgw-attach-1"), ResourceType: ec2types.TransitGatewayAttachmentResourceTypeVpc}}},
		{DestinationCidrBlock: aws.String("10.30.0.0/16"), State: ec2types.TransitGatewayRouteStateBlackhole, Type: ec2types.TransitGatewayRouteTypeStatic},
	}}, nil
}

type spokeEC2 struct{ emptyEC2 }

func (spokeEC2) DescribeVpcs(context.Context, *ec2.DescribeVpcsInput, ...func(*ec2.Options)) (*ec2.DescribeVpcsOutput, error) {
	return &ec2.DescribeVpcsOutput{Vpcs: []ec2types.Vpc{{VpcId: aws.String("vpc-spoke"), CidrBlock: aws.String("10.20.0.0/16")}}}, nil
}
func (spokeEC2) DescribeVpcAttribute(_ context.Context, in *ec2.DescribeVpcAttributeInput, _ ...func(*ec2.Options)) (*ec2.DescribeVpcAttributeOutput, error) {
	return &ec2.DescribeVpcAttributeOutput{EnableDnsSupport: &ec2types.AttributeBooleanValue{Value: aws.Bool(true)}}, nil
}
func (spokeEC2) DescribeSubnets(context.Context, *ec2.DescribeSubnetsInput, ...func(*ec2.Options)) (*ec2.DescribeSubnetsOutput, error) {
	return &ec2.DescribeSubnetsOutput{Subnets: []ec2types.Subnet{{SubnetId: aws.String("subnet-a"), VpcId: aws.String("vpc-spoke"), AvailabilityZone: aws.String("eu-west-1a"), CidrBlock: aws.String("10.20.0.0/24")}}}, nil
}
func (spokeEC2) DescribeRouteTables(context.Context, *ec2.DescribeRouteTablesInput, ...func(*ec2.Options)) (*ec2.DescribeRouteTablesOutput, error) {
	return &ec2.DescribeRouteTablesOutput{RouteTables: []ec2types.RouteTable{{RouteTableId: aws.String("rtb-1"), VpcId: aws.String("vpc-spoke"),
		Associations: []ec2types.RouteTableAssociation{{Main: aws.Bool(true)}},
		Routes: []ec2types.Route{
			{DestinationCidrBlock: aws.String("10.20.0.0/16"), GatewayId: aws.String("local"), State: ec2types.RouteStateActive, Origin: ec2types.RouteOriginCreateRouteTable},
			{DestinationCidrBlock: aws.String("0.0.0.0/0"), TransitGatewayId: aws.String("tgw-1"), State: ec2types.RouteStateActive, Origin: ec2types.RouteOriginCreateRoute},
		}}}}, nil
}
func (spokeEC2) DescribeTransitGatewayAttachments(context.Context, *ec2.DescribeTransitGatewayAttachmentsInput, ...func(*ec2.Options)) (*ec2.DescribeTransitGatewayAttachmentsOutput, error) {
	return &ec2.DescribeTransitGatewayAttachmentsOutput{TransitGatewayAttachments: []ec2types.TransitGatewayAttachment{{
		TransitGatewayAttachmentId: aws.String("tgw-attach-1"), TransitGatewayId: aws.String("tgw-1"), ResourceType: ec2types.TransitGatewayAttachmentResourceTypeVpc,
		ResourceId: aws.String("vpc-spoke"), ResourceOwnerId: aws.String("222222222222"),
	}}}, nil
}
func (spokeEC2) DescribeTransitGatewayVpcAttachments(context.Context, *ec2.DescribeTransitGatewayVpcAttachmentsInput, ...func(*ec2.Options)) (*ec2.DescribeTransitGatewayVpcAttachmentsOutput, error) {
	return &ec2.DescribeTransitGatewayVpcAttachmentsOutput{TransitGatewayVpcAttachments: []ec2types.TransitGatewayVpcAttachment{{
		TransitGatewayAttachmentId: aws.String("tgw-attach-1"), SubnetIds: []string{"subnet-a"},
		Options: &ec2types.TransitGatewayVpcAttachmentOptions{ApplianceModeSupport: ec2types.ApplianceModeSupportValueEnable},
	}}}, nil
}

// deniedEC2 refuses everything useful: the account has no network read access.
type deniedEC2 struct{ emptyEC2 }

func (deniedEC2) DescribeVpcs(context.Context, *ec2.DescribeVpcsInput, ...func(*ec2.Options)) (*ec2.DescribeVpcsOutput, error) {
	return nil, &smithy.GenericAPIError{Code: "UnauthorizedOperation", Message: "not authorized to perform ec2:DescribeVpcs"}
}

type fakeDX struct{ emptyDX }

func (fakeDX) DescribeVirtualInterfaces(context.Context, *directconnect.DescribeVirtualInterfacesInput, ...func(*directconnect.Options)) (*directconnect.DescribeVirtualInterfacesOutput, error) {
	return &directconnect.DescribeVirtualInterfacesOutput{VirtualInterfaces: []dxtypes.VirtualInterface{{
		VirtualInterfaceId: aws.String("dxvif-1"), VirtualInterfaceType: aws.String("transit"), VirtualInterfaceState: dxtypes.VirtualInterfaceStateAvailable,
		DirectConnectGatewayId: aws.String("dxgw-1"),
		BgpPeers:               []dxtypes.BGPPeer{{Asn: 65010, AddressFamily: dxtypes.AddressFamilyIPv4, BgpStatus: dxtypes.BGPStatusDown}},
	}}}, nil
}

type fakeClients struct {
	ec2 map[string]EC2API // by account
}

func (f fakeClients) EC2(c aws.Config) EC2API {
	// The test config carries the account in its Region field's sibling: see cfgFor.
	return f.ec2[c.AppID]
}
func (fakeClients) DX(aws.Config) DXAPI             { return fakeDX{} }
func (fakeClients) NFW(aws.Config) NFWAPI           { return emptyNFW{} }
func (fakeClients) R53(aws.Config) R53API           { return emptyR53{} }
func (fakeClients) Resolver(aws.Config) ResolverAPI { return emptyResolver{} }
func (fakeClients) RAM(aws.Config) RAMAPI           { return emptyRAM{} }
func (fakeClients) ELB(aws.Config) ELBAPI           { return emptyELB{} }
func (fakeClients) CF(aws.Config) CFAPI             { return emptyCF{} }

// cfgFor smuggles the account ID to the fake through aws.Config.AppID.
func cfgFor(a auth.Account, region string) aws.Config {
	return aws.Config{Region: region, AppID: a.ID, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		if a.ID == "999999999999" {
			return aws.Credentials{}, errors.New("no role")
		}
		return aws.Credentials{AccessKeyID: "x", SecretAccessKey: "y"}, nil
	})}
}

func TestScanMergesHubAndSpokeAndRecordsSkips(t *testing.T) {
	clients := fakeClients{ec2: map[string]EC2API{
		"111111111111": hubEC2{}, "222222222222": spokeEC2{}, "333333333333": deniedEC2{}, "999999999999": emptyEC2{},
	}}
	est, err := Scan(context.Background(), Options{
		Name: "t", Clients: clients, Config: cfgFor, Regions: []string{"eu-west-1"},
		Accounts: []auth.Account{{ID: "111111111111", Name: "hub"}, {ID: "222222222222", Name: "spoke"}, {ID: "333333333333", Name: "denied"}, {ID: "999999999999", Name: "norole"}, {ID: "444444444444", Name: "skipped", Skip: true}},
	})
	if err != nil {
		t.Fatal(err)
	}

	// The attachment is seen from the hub and from the spoke: one copy, with the
	// hub's association and propagation and the spoke's subnets and AZs.
	if len(est.TGWAttachments) != 1 {
		t.Fatalf("want 1 attachment after dedupe, got %d", len(est.TGWAttachments))
	}
	att := est.TGWAttachments[0]
	if att.Association != "tgw-rtb-1" || len(att.Propagations) != 1 || att.Propagations[0] != "tgw-rtb-1" {
		t.Errorf("association/propagation not taken from the hub: %+v", att)
	}
	if !att.ApplianceMode || len(att.SubnetIDs) != 1 || len(att.AZs) != 1 || att.AZs[0] != "eu-west-1a" {
		t.Errorf("subnets, appliance mode and AZs not taken from the spoke: %+v", att)
	}
	if att.Account != "222222222222" {
		t.Errorf("a VPC attachment belongs to the VPC's account, got %s", att.Account)
	}

	// Routes: blackhole kept as a blackhole, segment from the Name tag.
	if len(est.TGWRouteTables) != 1 || est.TGWRouteTables[0].Segment != "prod" || len(est.TGWRouteTables[0].Routes) != 2 {
		t.Fatalf("route table not read as expected: %+v", est.TGWRouteTables)
	}
	if r := est.TGWRouteTables[0].Routes[1]; r.TargetKind != "blackhole" || r.State != "blackhole" {
		t.Errorf("blackhole route lost: %+v", r)
	}

	// Roles.
	roles := map[string]string{}
	scanned := map[string]bool{}
	for _, a := range est.Accounts {
		roles[a.ID], scanned[a.ID] = a.Role, a.Scanned
	}
	if roles["111111111111"] != model.RoleHub || roles["222222222222"] != model.RoleSpoke {
		t.Errorf("roles not detected: %v", roles)
	}
	if scanned["999999999999"] {
		t.Error("an account whose sign-in failed must not count as scanned")
	}
	if _, ok := scanned["444444444444"]; ok {
		t.Error("a skipped account must not be scanned or listed as scanned")
	}

	// Skips: a denied call and a failed sign-in are recorded, not hidden.
	var denied, signin bool
	for _, s := range est.Skipped {
		if s.Account == "333333333333" && s.Call == "DescribeVpcs" && s.Denied {
			denied = true
		}
		if s.Account == "999999999999" && s.Service == "credentials" {
			signin = true
		}
	}
	if !denied || !signin {
		t.Errorf("missing skips (denied=%v signin=%v): %+v", denied, signin, est.Skipped)
	}

	// BGP down is read from Direct Connect, not guessed.
	if len(est.VIFs) != 1 || est.VIFs[0].Peers[0].BGPStatus != "down" {
		t.Errorf("BGP status not read: %+v", est.VIFs)
	}
	if len(est.VPCs) != 1 || !est.VPCs[0].DNSSupport {
		t.Errorf("VPC not read: %+v", est.VPCs)
	}
}

func TestVPCRouteTargets(t *testing.T) {
	cases := []struct {
		r    ec2types.Route
		kind string
	}{
		{ec2types.Route{GatewayId: aws.String("local"), State: ec2types.RouteStateActive}, "local"},
		{ec2types.Route{GatewayId: aws.String("igw-1"), State: ec2types.RouteStateActive}, "igw"},
		{ec2types.Route{NatGatewayId: aws.String("nat-1"), State: ec2types.RouteStateActive}, "nat"},
		{ec2types.Route{TransitGatewayId: aws.String("tgw-1"), State: ec2types.RouteStateActive}, "tgw"},
		{ec2types.Route{VpcPeeringConnectionId: aws.String("pcx-1"), State: ec2types.RouteStateActive}, "peering"},
		{ec2types.Route{GatewayId: aws.String("vpce-1"), State: ec2types.RouteStateActive}, "endpoint"},
		{ec2types.Route{TransitGatewayId: aws.String("tgw-1"), State: ec2types.RouteStateBlackhole}, "blackhole"},
	}
	for _, c := range cases {
		if got := vpcRoute(c.r).TargetKind; got != c.kind {
			t.Errorf("route %+v: got %s, want %s", c.r, got, c.kind)
		}
	}
}
