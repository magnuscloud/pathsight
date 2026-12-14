package trace

import (
	"sort"
	"strings"

	"github.com/magnuscloud/pathsight/internal/model"
)

// Place is somewhere a trace can start or end: a VPC, a VNet or an on-prem
// site.
type Place struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Kind     string   `json:"kind"` // vpc, vnet, site
	Account  string   `json:"account,omitempty"`
	Region   string   `json:"region,omitempty"`
	Provider string   `json:"provider,omitempty"`
	CIDRs    []string `json:"cidrs"`
	// Example is an address inside the place to prefill.
	Example string `json:"example"`
	// Instances are the EC2 instances or Azure VMs in a VPC or VNet.
	Instances []Workload `json:"instances,omitempty"`
}

// Workload is an instance or VM offered as an end.
type Workload struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	IP     string `json:"ip"`
	Subnet string `json:"subnet,omitempty"`
	State  string `json:"state,omitempty"`
}

// Target is an internet or on-prem address offered as an end, with the port
// usually checked on it. The person can add their own in the UI.
type Target struct {
	Name  string `json:"name"`
	Kind  string `json:"kind"` // internet, onprem
	IP    string `json:"ip"`
	Site  string `json:"site,omitempty"`
	Proto string `json:"proto,omitempty"`
	Port  int    `json:"port,omitempty"`
}

// Preset is a ready-made trace worth trying.
type Preset struct {
	Label    string `json:"label"`
	From     string `json:"from"`
	FromVPC  string `json:"fromVpc,omitempty"`
	FromSite string `json:"fromSite,omitempty"`
	FromInst string `json:"fromInstance,omitempty"`
	To       string `json:"to"`
	ToVPC    string `json:"toVpc,omitempty"`
	ToSite   string `json:"toSite,omitempty"`
	ToInst   string `json:"toInstance,omitempty"`
	Proto    string `json:"proto,omitempty"`
	Port     int    `json:"port,omitempty"`
}

// Choices are what the Path Analyzer offers.
type Choices struct {
	Clouds  []Place  `json:"clouds"`
	Sites   []Place  `json:"sites"`
	Targets []Target `json:"targets"`
	Presets []Preset `json:"presets"`
}

// Options lists the VPCs, VNets and on-prem sites of an estate and a few
// traces worth trying: a production network to each on-prem site, to its
// neighbours, across clouds and to the internet.
func Options(e *model.Estate) Choices {
	c := Choices{Clouds: []Place{}, Sites: []Place{}, Targets: []Target{}, Presets: []Preset{}}
	for _, v := range e.VPCs {
		kind := "vpc"
		if v.Provider == model.ProviderAzure {
			kind = "vnet"
		}
		c.Clouds = append(c.Clouds, Place{ID: v.ID, Name: acctName(e, v.Account) + " · " + name(v.Ref), Kind: kind,
			Account: v.Account, Region: v.Region, Provider: v.Provider, CIDRs: v.CIDRs, Example: example(e, v.ID), Instances: workloadsIn(e, v.ID)})
	}
	sort.SliceStable(c.Clouds, func(i, j int) bool {
		if c.Clouds[i].Provider != c.Clouds[j].Provider {
			return c.Clouds[i].Provider < c.Clouds[j].Provider
		}
		return c.Clouds[i].Name < c.Clouds[j].Name
	})
	for _, s := range e.OnPrem {
		if len(s.CIDRs) == 0 {
			continue
		}
		c.Sites = append(c.Sites, Place{ID: s.Name, Name: s.Name, Kind: "site", CIDRs: s.CIDRs, Example: hostIn(s.CIDRs[0], 20)})
	}

	sort.SliceStable(c.Sites, func(i, j int) bool {
		return siteRank(e, c.Sites[i].ID) < siteRank(e, c.Sites[j].ID)
	})
	c.Targets = targets(e, c.Sites)

	// A source per provider: the first VPC or VNet named like production that
	// is not a hub, then any VPC or VNet that is not a hub.
	src := map[string]Place{}
	for _, match := range []func(Place) bool{
		func(p Place) bool { return isProd(short(p.Name)) },
		func(p Place) bool { return isProd(p.Name) },
		func(Place) bool { return true },
	} {
		for _, p := range c.Clouds {
			if _, ok := src[p.Provider]; !ok && !isHubPlace(e, p.ID) && match(p) {
				src[p.Provider] = p
			}
		}
	}
	provs := []string{}
	for p := range src {
		provs = append(provs, p)
	}
	sort.Strings(provs)
	if len(provs) == 2 {
		a, b := src[provs[0]], src[provs[1]]
		c.Presets = append(c.Presets,
			Preset{Label: short(b.Name) + " → " + short(a.Name) + " (cross-cloud)", From: b.Example, FromVPC: b.ID, To: a.Example, ToVPC: a.ID},
			Preset{Label: short(a.Name) + " → " + short(b.Name) + " (cross-cloud)", From: a.Example, FromVPC: a.ID, To: b.Example, ToVPC: b.ID})
	}
	for _, pv := range provs {
		s := src[pv]
		for i, site := range c.Sites {
			if i >= 2 {
				break
			}
			c.Presets = append(c.Presets, Preset{Label: short(s.Name) + " → " + site.Name, From: s.Example, FromVPC: s.ID, To: site.Example, ToSite: site.ID})
		}
		n := 0
		for _, p := range c.Clouds {
			if p.Provider == pv && p.ID != s.ID && !isHubPlace(e, p.ID) && n < 2 {
				n++
				c.Presets = append(c.Presets, Preset{Label: short(s.Name) + " → " + short(p.Name), From: s.Example, FromVPC: s.ID, To: p.Example, ToVPC: p.ID})
			}
		}
		c.Presets = append(c.Presets, Preset{Label: short(s.Name) + " → internet", From: s.Example, FromVPC: s.ID, To: "8.8.8.8"})
	}
	return c
}

// workloadsIn lists the instances or VMs of a VPC or VNet, running ones first.
func workloadsIn(e *model.Estate, vpcID string) []Workload {
	var out []Workload
	for _, in := range e.Instances {
		if !strings.EqualFold(in.VPCID, vpcID) || len(in.PrivateIPs) == 0 {
			continue
		}
		out = append(out, Workload{ID: in.ID, Name: name(in.Ref), IP: in.PrivateIPs[0], Subnet: subnetName(e, in.SubnetID), State: in.State})
	}
	stopped := func(w Workload) bool { return w.State != "" && w.State != "running" }
	sort.SliceStable(out, func(i, j int) bool {
		if stopped(out[i]) != stopped(out[j]) {
			return !stopped(out[i])
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// targets are the ready-made internet and on-prem ends: a public address
// for internet egress, and each on-prem site's DNS servers (or a host in its
// first range). The person adds their own in the UI.
func targets(e *model.Estate, sites []Place) []Target {
	out := []Target{{Name: "Public DNS over HTTPS", Kind: "internet", IP: "8.8.8.8", Proto: "tcp", Port: 443}}
	for _, p := range sites {
		var dns []string
		for _, s := range e.OnPrem {
			if s.Name == p.ID {
				dns = s.DNSServers
			}
		}
		if len(dns) > 0 {
			for i, ip := range dns {
				if i >= 2 {
					break
				}
				out = append(out, Target{Name: p.Name + " DNS server", Kind: "onprem", IP: ip, Site: p.ID, Proto: "udp", Port: 53})
			}
			continue
		}
		out = append(out, Target{Name: p.Name + " host", Kind: "onprem", IP: p.Example, Site: p.ID, Proto: "tcp", Port: 443})
	}
	return out
}

// example is an address in a workload subnet of a VPC or VNet (not a gateway,
// firewall or resolver subnet), or in the VPC itself.
func example(e *model.Estate, vpcID string) string {
	for _, s := range e.Subnets {
		if s.VPCID != vpcID || s.Public {
			continue
		}
		n := strings.ToLower(s.Name)
		if strings.Contains(n, "gateway") || strings.Contains(n, "firewall") || strings.Contains(n, "dns") || strings.Contains(n, "tgw") || strings.Contains(n, "-fw-") {
			continue
		}
		return hostIn(s.CIDR, 10)
	}
	return firstHost(vpcCIDR(e, vpcID))
}

func isHubPlace(e *model.Estate, id string) bool {
	v := findVPC(e, id)
	if v == nil {
		return false
	}
	for _, a := range e.Accounts {
		if a.ID == v.Account && a.Role == model.RoleHub {
			return true
		}
	}
	return isInspection(e, v)
}

func isProd(n string) bool {
	n = strings.ToLower(n)
	return strings.Contains(n, "prod") && !strings.Contains(n, "nonprod") && !strings.Contains(n, "non-prod")
}

// siteRank puts sites from the client file before sites learned from routes.
func siteRank(e *model.Estate, name string) int {
	for _, s := range e.OnPrem {
		if s.Name == name && s.Source == "client-file" {
			return 0
		}
	}
	return 1
}

func short(n string) string {
	if i := strings.LastIndex(n, " · "); i >= 0 {
		return n[i+len(" · "):]
	}
	return n
}
