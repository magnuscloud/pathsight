package collect

import (
	"context"
	"sort"
	"strconv"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"

	"github.com/magnuscloud/pathsight/internal/model"
)

// workloads reads EC2 instances (name, addresses, subnet and security
// groups), security groups and network ACLs in one account and region, so
// Path Analyzer can offer instances as ends and check a port. Terminated
// instances are left out.
func (s *scope) workloads(ctx context.Context, api EC2API) {
	insts := ec2.NewDescribeInstancesPaginator(api, &ec2.DescribeInstancesInput{})
	for insts.HasMorePages() {
		out, err := insts.NextPage(ctx)
		if err != nil {
			s.skip("ec2", "DescribeInstances", err)
			break
		}
		for _, r := range out.Reservations {
			for _, in := range r.Instances {
				if in.State != nil && (in.State.Name == ec2types.InstanceStateNameTerminated || in.State.Name == ec2types.InstanceStateNameShuttingDown) {
					continue
				}
				if in.VpcId == nil {
					continue
				}
				m := model.Instance{Ref: s.ref(aws.ToString(in.InstanceId), name(in.Tags)), VPCID: aws.ToString(in.VpcId),
					SubnetID: aws.ToString(in.SubnetId), PublicIP: aws.ToString(in.PublicIpAddress)}
				if in.State != nil {
					m.State = string(in.State.Name)
				}
				if ip := aws.ToString(in.PrivateIpAddress); ip != "" {
					m.PrivateIPs = append(m.PrivateIPs, ip)
				}
				for _, ni := range in.NetworkInterfaces {
					for _, a := range ni.PrivateIpAddresses {
						if ip := aws.ToString(a.PrivateIpAddress); ip != "" && !contains(m.PrivateIPs, ip) {
							m.PrivateIPs = append(m.PrivateIPs, ip)
						}
					}
				}
				for _, g := range in.SecurityGroups {
					m.SecurityGroups = append(m.SecurityGroups, aws.ToString(g.GroupId))
				}
				s.est.Instances = append(s.est.Instances, m)
			}
		}
	}

	sgs := ec2.NewDescribeSecurityGroupsPaginator(api, &ec2.DescribeSecurityGroupsInput{})
	for sgs.HasMorePages() {
		out, err := sgs.NextPage(ctx)
		if err != nil {
			s.skip("ec2", "DescribeSecurityGroups", err)
			break
		}
		for _, g := range out.SecurityGroups {
			n := name(g.Tags)
			if n == "" {
				n = aws.ToString(g.GroupName)
			}
			m := model.SecurityGroup{Ref: s.ref(aws.ToString(g.GroupId), n), VPCID: aws.ToString(g.VpcId), Kind: model.GroupSG}
			for _, p := range g.IpPermissions {
				m.Rules = append(m.Rules, sgRule(p, true))
			}
			for _, p := range g.IpPermissionsEgress {
				m.Rules = append(m.Rules, sgRule(p, false))
			}
			s.est.SecurityGroups = append(s.est.SecurityGroups, m)
		}
	}

	acls := ec2.NewDescribeNetworkAclsPaginator(api, &ec2.DescribeNetworkAclsInput{})
	for acls.HasMorePages() {
		out, err := acls.NextPage(ctx)
		if err != nil {
			s.skip("ec2", "DescribeNetworkAcls", err)
			break
		}
		for _, a := range out.NetworkAcls {
			m := model.NetworkACL{Ref: s.ref(aws.ToString(a.NetworkAclId), name(a.Tags)), VPCID: aws.ToString(a.VpcId), Default: aws.ToBool(a.IsDefault)}
			for _, as := range a.Associations {
				if id := aws.ToString(as.SubnetId); id != "" {
					m.Subnets = append(m.Subnets, id)
				}
			}
			for _, en := range a.Entries {
				if en.CidrBlock == nil { // IPv6 entries: PathSight traces IPv4
					continue
				}
				r := model.FilterRule{Inbound: !aws.ToBool(en.Egress), Allow: en.RuleAction == ec2types.RuleActionAllow,
					Priority: int(aws.ToInt32(en.RuleNumber)), Protocol: protoName(aws.ToString(en.Protocol)), Peers: []string{aws.ToString(en.CidrBlock)}}
				if en.PortRange != nil && (r.Protocol == "tcp" || r.Protocol == "udp") {
					r.Ports = []model.PortRange{{From: int(aws.ToInt32(en.PortRange.From)), To: int(aws.ToInt32(en.PortRange.To))}}
				}
				m.Rules = append(m.Rules, r)
			}
			sort.SliceStable(m.Rules, func(i, j int) bool { return m.Rules[i].Priority < m.Rules[j].Priority })
			s.est.NetworkACLs = append(s.est.NetworkACLs, m)
		}
	}
}

// sgRule turns one security group permission into a rule.
func sgRule(p ec2types.IpPermission, inbound bool) model.FilterRule {
	r := model.FilterRule{Inbound: inbound, Allow: true, Protocol: protoName(aws.ToString(p.IpProtocol))}
	if (r.Protocol == "tcp" || r.Protocol == "udp") && p.FromPort != nil && p.ToPort != nil {
		if from, to := int(aws.ToInt32(p.FromPort)), int(aws.ToInt32(p.ToPort)); !(from <= 0 && to >= 65535) && from >= 0 {
			r.Ports = []model.PortRange{{From: from, To: to}}
		}
	}
	for _, c := range p.IpRanges {
		r.Peers = append(r.Peers, aws.ToString(c.CidrIp))
		if r.Name == "" {
			r.Name = aws.ToString(c.Description)
		}
	}
	for _, c := range p.Ipv6Ranges {
		r.Peers = append(r.Peers, aws.ToString(c.CidrIpv6))
	}
	for _, pl := range p.PrefixListIds {
		r.PrefixLists = append(r.PrefixLists, aws.ToString(pl.PrefixListId))
	}
	for _, g := range p.UserIdGroupPairs {
		r.Groups = append(r.Groups, aws.ToString(g.GroupId))
	}
	return r
}

// protoName maps AWS protocol values ("-1", "6", "tcp") to tcp, udp, icmp or all.
func protoName(p string) string {
	switch strings.ToLower(p) {
	case "-1", "all":
		return "all"
	case "6", "tcp":
		return "tcp"
	case "17", "udp":
		return "udp"
	case "1", "icmp":
		return "icmp"
	}
	if _, err := strconv.Atoi(p); err == nil {
		return p
	}
	return strings.ToLower(p)
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
