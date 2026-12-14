package collect

import (
	"context"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/smithy-go"
)

type workloadEC2 struct{ emptyEC2 }

func (workloadEC2) DescribeInstances(context.Context, *ec2.DescribeInstancesInput, ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error) {
	inst := func(id, name, state, ip string, vpc *string) ec2types.Instance {
		return ec2types.Instance{InstanceId: aws.String(id), VpcId: vpc, SubnetId: aws.String("subnet-a"), PrivateIpAddress: aws.String(ip),
			State: &ec2types.InstanceState{Name: ec2types.InstanceStateName(state)}, Tags: []ec2types.Tag{{Key: aws.String("Name"), Value: aws.String(name)}},
			SecurityGroups: []ec2types.GroupIdentifier{{GroupId: aws.String("sg-app")}},
			NetworkInterfaces: []ec2types.InstanceNetworkInterface{{PrivateIpAddresses: []ec2types.InstancePrivateIpAddress{
				{PrivateIpAddress: aws.String(ip)}, {PrivateIpAddress: aws.String("10.0.0.99")}}}}}
	}
	vpc := aws.String("vpc-1")
	return &ec2.DescribeInstancesOutput{Reservations: []ec2types.Reservation{{Instances: []ec2types.Instance{
		inst("i-1", "app-1", "running", "10.0.0.10", vpc),
		inst("i-2", "old", "terminated", "10.0.0.11", vpc),
		inst("i-3", "classic", "running", "10.0.0.12", nil),
	}}}}, nil
}

func (workloadEC2) DescribeSecurityGroups(context.Context, *ec2.DescribeSecurityGroupsInput, ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupsOutput, error) {
	return &ec2.DescribeSecurityGroupsOutput{SecurityGroups: []ec2types.SecurityGroup{{GroupId: aws.String("sg-app"), GroupName: aws.String("app"), VpcId: aws.String("vpc-1"),
		IpPermissions: []ec2types.IpPermission{
			{IpProtocol: aws.String("tcp"), FromPort: aws.Int32(443), ToPort: aws.Int32(443), IpRanges: []ec2types.IpRange{{CidrIp: aws.String("0.0.0.0/0")}}},
			{IpProtocol: aws.String("tcp"), FromPort: aws.Int32(8080), ToPort: aws.Int32(8080), UserIdGroupPairs: []ec2types.UserIdGroupPair{{GroupId: aws.String("sg-web")}}},
		},
		IpPermissionsEgress: []ec2types.IpPermission{{IpProtocol: aws.String("-1"), IpRanges: []ec2types.IpRange{{CidrIp: aws.String("0.0.0.0/0")}}}},
	}}}, nil
}

func (workloadEC2) DescribeNetworkAcls(context.Context, *ec2.DescribeNetworkAclsInput, ...func(*ec2.Options)) (*ec2.DescribeNetworkAclsOutput, error) {
	return &ec2.DescribeNetworkAclsOutput{NetworkAcls: []ec2types.NetworkAcl{{NetworkAclId: aws.String("acl-1"), VpcId: aws.String("vpc-1"), IsDefault: aws.Bool(true),
		Associations: []ec2types.NetworkAclAssociation{{SubnetId: aws.String("subnet-a")}},
		Entries: []ec2types.NetworkAclEntry{
			{RuleNumber: aws.Int32(32767), Protocol: aws.String("-1"), RuleAction: ec2types.RuleActionDeny, CidrBlock: aws.String("0.0.0.0/0"), Egress: aws.Bool(false)},
			{RuleNumber: aws.Int32(100), Protocol: aws.String("6"), RuleAction: ec2types.RuleActionAllow, CidrBlock: aws.String("0.0.0.0/0"), Egress: aws.Bool(false),
				PortRange: &ec2types.PortRange{From: aws.Int32(443), To: aws.Int32(443)}},
			{RuleNumber: aws.Int32(110), Protocol: aws.String("-1"), RuleAction: ec2types.RuleActionAllow, Ipv6CidrBlock: aws.String("::/0"), Egress: aws.Bool(false)},
		}}}}, nil
}

type deniedWorkloadEC2 struct{ emptyEC2 }

func denied(call string) error {
	return &smithy.GenericAPIError{Code: "UnauthorizedOperation", Message: "not authorized to perform ec2:" + call}
}

func (deniedWorkloadEC2) DescribeInstances(context.Context, *ec2.DescribeInstancesInput, ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error) {
	return nil, denied("DescribeInstances")
}
func (deniedWorkloadEC2) DescribeSecurityGroups(context.Context, *ec2.DescribeSecurityGroupsInput, ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupsOutput, error) {
	return nil, denied("DescribeSecurityGroups")
}
func (deniedWorkloadEC2) DescribeNetworkAcls(context.Context, *ec2.DescribeNetworkAclsInput, ...func(*ec2.Options)) (*ec2.DescribeNetworkAclsOutput, error) {
	return nil, denied("DescribeNetworkAcls")
}

func TestWorkloadsReadsInstancesGroupsAndACLs(t *testing.T) {
	s := newScope("111111111111", "eu-west-1")
	s.workloads(context.Background(), workloadEC2{})
	e := s.est
	if len(e.Instances) != 1 {
		t.Fatalf("want 1 instance (terminated and VPC-less left out), got %+v", e.Instances)
	}
	in := e.Instances[0]
	if in.Name != "app-1" || in.VPCID != "vpc-1" || in.SubnetID != "subnet-a" || len(in.PrivateIPs) != 2 || in.PrivateIPs[0] != "10.0.0.10" ||
		len(in.SecurityGroups) != 1 || in.State != "running" {
		t.Errorf("instance: %+v", in)
	}
	if len(e.SecurityGroups) != 1 {
		t.Fatalf("security groups: %+v", e.SecurityGroups)
	}
	g := e.SecurityGroups[0]
	if g.Name != "app" || g.Kind != "sg" || len(g.Rules) != 3 {
		t.Fatalf("group: %+v", g)
	}
	if r := g.Rules[1]; !r.Inbound || len(r.Groups) != 1 || r.Groups[0] != "sg-web" || r.Ports[0].From != 8080 {
		t.Errorf("group reference rule: %+v", r)
	}
	if r := g.Rules[2]; r.Inbound || r.Protocol != "all" || len(r.Ports) != 0 {
		t.Errorf("egress rule: %+v", r)
	}
	if len(e.NetworkACLs) != 1 {
		t.Fatalf("ACLs: %+v", e.NetworkACLs)
	}
	a := e.NetworkACLs[0]
	if !a.Default || len(a.Subnets) != 1 || len(a.Rules) != 2 || a.Rules[0].Priority != 100 || a.Rules[1].Priority != 32767 || a.Rules[0].Protocol != "tcp" {
		t.Errorf("ACL (IPv6 entries left out, sorted by number): %+v", a)
	}
	if len(e.Skipped) != 0 {
		t.Errorf("no skips expected: %+v", e.Skipped)
	}
}

func TestWorkloadsDeniedIsSkipped(t *testing.T) {
	s := newScope("111111111111", "eu-west-1")
	s.workloads(context.Background(), deniedWorkloadEC2{})
	calls := map[string]bool{}
	for _, k := range s.est.Skipped {
		if !k.Denied {
			t.Errorf("skip should be marked denied: %+v", k)
		}
		calls[k.Call] = true
	}
	for _, c := range []string{"DescribeInstances", "DescribeSecurityGroups", "DescribeNetworkAcls"} {
		if !calls[c] {
			t.Errorf("missing skip for %s: %+v", c, s.est.Skipped)
		}
	}
}
