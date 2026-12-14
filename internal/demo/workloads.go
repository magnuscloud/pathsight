package demo

import (
	"strings"

	"github.com/magnuscloud/pathsight/internal/azure"
	"github.com/magnuscloud/pathsight/internal/model"
)

// Demo instances and VMs, for Path Analyzer's pickers and port checks.
const (
	WebIP     = "10.20.100.10" // prod web server, public subnet
	AppIP     = "10.20.0.10"   // prod app server
	DBIP      = "10.21.0.20"   // prod database
	NonProdIP = "10.30.0.10"   // nonprod app server
	AzAPIIP   = "10.201.11.4"  // Azure prod API VM
	AzWebIP   = "10.201.10.4"  // Azure prod web VM
)

func allPorts(inbound bool, peers ...string) model.FilterRule {
	return model.FilterRule{Inbound: inbound, Allow: true, Protocol: "all", Peers: peers}
}

func tcp(inbound bool, from, to int, peers ...string) model.FilterRule {
	return model.FilterRule{Inbound: inbound, Allow: true, Protocol: "tcp", Ports: []model.PortRange{{From: from, To: to}}, Peers: peers}
}

// workloads adds EC2 instances, their security groups and network ACLs. Every
// VPC gets a default network ACL that allows everything; prod-data has a
// tighter one on its database subnets. Deliberate flaws: the database's
// security group only lets prod in on 5432, so nonprod and on-prem are
// blocked, and the data ACL only lets replies go back to prod.
func (b *builder) workloads() {
	e := b.e
	inst := func(acct, id, name, vpc, subnet, ip, state string, sgs ...string) {
		e.Instances = append(e.Instances, model.Instance{Ref: ref(acct, Region, id, name), VPCID: vpc, SubnetID: subnet,
			PrivateIPs: []string{ip}, State: state, SecurityGroups: sgs})
	}
	sg := func(acct, id, name, vpc string, rules ...model.FilterRule) {
		e.SecurityGroups = append(e.SecurityGroups, model.SecurityGroup{Ref: ref(acct, Region, id, name), VPCID: vpc, Kind: model.GroupSG,
			Rules: append(rules, allPorts(false, "0.0.0.0/0"))})
	}
	inst(Prod, "i-0web000000000001", "prod-web-1", "vpc-prod01", "subnet-vpc-prod01-pub-a", WebIP, "running", "sg-0web")
	inst(Prod, "i-0app000000000001", "prod-app-1", "vpc-prod01", "subnet-vpc-prod01-a", AppIP, "running", "sg-0app")
	inst(Prod, "i-0app000000000002", "prod-app-2", "vpc-prod01", "subnet-vpc-prod01-b", "10.20.1.10", "running", "sg-0app")
	inst(Data, "i-0db0000000000001", "prod-db-1", "vpc-data01", "subnet-vpc-data01-a", DBIP, "running", "sg-0db")
	inst(NonProd, "i-0np0000000000001", "nonprod-app-1", "vpc-nonprod01", "subnet-vpc-nonprod01-a", NonProdIP, "running", "sg-0nonprod")
	inst(NonProd, "i-0np0000000000002", "nonprod-batch-1", "vpc-nonprod01", "subnet-vpc-nonprod01-b", "10.30.1.25", "stopped", "sg-0nonprod")
	inst(Shared, "i-0ad0000000000001", "shared-ad-1", "vpc-shared01", "subnet-vpc-shared01-a", "10.50.0.53", "running", "sg-0shared")
	inst(Sandbox, "i-0sb0000000000001", "sandbox-test-1", "vpc-sandbox01", "subnet-vpc-sandbox01-a", "10.0.0.10", "running", "sg-0sandbox")

	sg(Prod, "sg-0web", "prod-web", "vpc-prod01", tcp(true, 443, 443, "0.0.0.0/0"), tcp(true, 80, 80, "0.0.0.0/0"))
	sg(Prod, "sg-0app", "prod-app", "vpc-prod01",
		model.FilterRule{Inbound: true, Allow: true, Protocol: "tcp", Ports: []model.PortRange{{From: 8080, To: 8080}}, Groups: []string{"sg-0web"}},
		tcp(true, 22, 22, "10.0.0.0/16"), tcp(true, 8443, 8443, "10.200.0.0/14"))
	sg(Data, "sg-0db", "prod-db", "vpc-data01",
		model.FilterRule{Inbound: true, Allow: true, Protocol: "tcp", Ports: []model.PortRange{{From: 5432, To: 5432}}, Peers: []string{"10.20.0.0/16"}, Name: "app tier"})
	sg(NonProd, "sg-0nonprod", "nonprod-app", "vpc-nonprod01", tcp(true, 443, 443, "10.0.0.0/8"), tcp(true, 22, 22, "10.0.0.0/16"))
	sg(Shared, "sg-0shared", "shared-dns", "vpc-shared01",
		model.FilterRule{Inbound: true, Allow: true, Protocol: "udp", Ports: []model.PortRange{{From: 53, To: 53}}, Peers: []string{"10.0.0.0/8"}},
		tcp(true, 53, 53, "10.0.0.0/8"), tcp(true, 389, 389, "10.0.0.0/8"))
	sg(Sandbox, "sg-0sandbox", "sandbox-open", "vpc-sandbox01", allPorts(true, "0.0.0.0/0"))

	// A default network ACL in every VPC: allow everything both ways.
	for _, v := range e.VPCs {
		if v.Provider != model.ProviderAWS {
			continue
		}
		acl := model.NetworkACL{Ref: ref(v.Account, v.Region, "acl-"+strings.TrimPrefix(v.ID, "vpc-"), ""), VPCID: v.ID, Default: true,
			Rules: []model.FilterRule{
				{Inbound: true, Allow: true, Priority: 100, Protocol: "all", Peers: []string{"0.0.0.0/0"}},
				{Inbound: true, Allow: false, Priority: 32767, Protocol: "all", Peers: []string{"0.0.0.0/0"}},
				{Inbound: false, Allow: true, Priority: 100, Protocol: "all", Peers: []string{"0.0.0.0/0"}},
				{Inbound: false, Allow: false, Priority: 32767, Protocol: "all", Peers: []string{"0.0.0.0/0"}},
			}}
		for _, s := range e.Subnets {
			if s.VPCID == v.ID && !(v.ID == "vpc-data01" && strings.HasPrefix(s.ID, "subnet-vpc-data01-")) {
				acl.Subnets = append(acl.Subnets, s.ID)
			}
		}
		e.NetworkACLs = append(e.NetworkACLs, acl)
	}
	// prod-data's database subnets: 5432 from prod only, replies on ephemeral
	// ports, and HTTPS out.
	e.NetworkACLs = append(e.NetworkACLs, model.NetworkACL{Ref: ref(Data, Region, "acl-data-db", "prod-data-db"), VPCID: "vpc-data01",
		Subnets: []string{"subnet-vpc-data01-a", "subnet-vpc-data01-b", "subnet-vpc-data01-c"},
		Rules: []model.FilterRule{
			{Inbound: true, Allow: true, Priority: 100, Protocol: "tcp", Ports: []model.PortRange{{From: 5432, To: 5432}}, Peers: []string{"10.20.0.0/16"}},
			{Inbound: true, Allow: true, Priority: 110, Protocol: "tcp", Ports: []model.PortRange{{From: 1024, To: 65535}}, Peers: []string{"0.0.0.0/0"}},
			{Inbound: true, Allow: false, Priority: 32767, Protocol: "all", Peers: []string{"0.0.0.0/0"}},
			{Inbound: false, Allow: true, Priority: 100, Protocol: "tcp", Ports: []model.PortRange{{From: 1024, To: 65535}}, Peers: []string{"10.20.0.0/16"}},
			{Inbound: false, Allow: true, Priority: 110, Protocol: "tcp", Ports: []model.PortRange{{From: 443, To: 443}}, Peers: []string{"0.0.0.0/0"}},
			{Inbound: false, Allow: false, Priority: 32767, Protocol: "all", Peers: []string{"0.0.0.0/0"}},
		}})
}

// azureWorkloads adds VMs (as their network interfaces) and network security
// groups to the Azure demo. Prod's workload subnet NSG allows HTTPS from the
// VNet and SSH from HQ only; the API VM's NIC NSG only lets the web subnet in
// on 8443 (so on-prem and AWS are blocked there). Dev has no NSG at all.
func azureWorkloads(e *model.Estate) {
	prod := azID(AzProd, "virtualNetworks", "vnet-prod")
	dev := azID(AzNonProd, "virtualNetworks", "vnet-dev")
	apps := azID(AzProd, "virtualNetworks", "vnet-apps-neu")
	nic := func(sub, region, vnet, subnet, vm, ip string, nsg string) {
		in := model.Instance{Ref: azref(sub, region, azID(sub, "networkInterfaces", vm+"-nic"), vm), VPCID: vnet, SubnetID: vnet + "/subnets/" + subnet,
			PrivateIPs: []string{ip}}
		if nsg != "" {
			in.SecurityGroups = []string{nsg}
		}
		e.Instances = append(e.Instances, in)
	}
	nsgSubnet := azID(AzProd, "networkSecurityGroups", "nsg-prod-snet-a")
	nsgAPI := azID(AzProd, "networkSecurityGroups", "nsg-vm-prod-api")
	nic(AzProd, AzRegion, prod, "snet-a", "vm-prod-web", AzWebIP, "")
	nic(AzProd, AzRegion, prod, "snet-b", "vm-prod-api", AzAPIIP, nsgAPI)
	nic(AzNonProd, AzRegion, dev, "snet-a", "vm-dev-1", "10.202.10.4", "")
	nic(AzProd, AzRegion2, apps, "snet-a", "vm-apps-neu-1", "10.203.10.4", "")

	rule := func(inbound, allow bool, prio int, name, proto string, port int, peers ...string) model.FilterRule {
		r := model.FilterRule{Inbound: inbound, Allow: allow, Priority: prio, Name: name, Protocol: proto, Peers: peers}
		if port > 0 {
			r.Ports = []model.PortRange{{From: port, To: port}}
		}
		return r
	}
	e.SecurityGroups = append(e.SecurityGroups,
		model.SecurityGroup{Ref: azref(AzProd, AzRegion, nsgSubnet, "nsg-prod-snet-a"), VPCID: prod, Kind: model.GroupNSG,
			Subnets: []string{prod + "/subnets/snet-a", prod + "/subnets/snet-b"},
			Rules: append([]model.FilterRule{
				rule(true, true, 100, "allow-https-vnet", "tcp", 443, "VirtualNetwork"),
				rule(true, true, 110, "allow-api-vnet", "tcp", 8443, "VirtualNetwork"),
				rule(true, true, 200, "allow-ssh-hq", "tcp", 22, "10.0.0.0/16"),
				rule(true, false, 300, "deny-rdp", "tcp", 3389, "*"),
			}, azure.DefaultNSGRules()...)},
		model.SecurityGroup{Ref: azref(AzProd, AzRegion, nsgAPI, "nsg-vm-prod-api"), VPCID: prod, Kind: model.GroupNSG,
			Rules: append([]model.FilterRule{
				rule(true, true, 100, "allow-api-from-web", "tcp", 8443, "10.201.10.0/24"),
				rule(true, false, 4000, "deny-vnet-in", "all", 0, "VirtualNetwork"),
			}, azure.DefaultNSGRules()...)})
}
