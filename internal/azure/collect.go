package azure

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/magnuscloud/pathsight/internal/model"
)

// Collector reads one subscription's networking into the shared estate model.
// Every call is a GET. Failed calls are recorded as skips, never as passed.
type Collector struct {
	C *Client
	// Tenant is the subscription's tenant, used to get a token.
	Tenant string
	// Subscription is the subscription ID the resources belong to.
	Subscription string
}

const apiNet = "2023-09-01"

// list follows nextLink pages. A nextLink is only followed when it stays on
// the ARM host, so a token is never sent anywhere else.
func (k *Collector) list(ctx context.Context, path string, fn func(raw map[string]any) error) error {
	next := path
	for pages := 0; next != "" && pages < 500; pages++ {
		var page struct {
			Value    []map[string]any `json:"value"`
			NextLink string           `json:"nextLink"`
		}
		if err := k.C.Get(ctx, k.Tenant, next, &page); err != nil {
			return err
		}
		for _, v := range page.Value {
			if err := fn(v); err != nil {
				return err
			}
		}
		next = ""
		if page.NextLink != "" {
			next = pathOnly(k.C.EP.ARM, page.NextLink)
		}
	}
	return nil
}

// pathOnly turns a nextLink into a path on the ARM host, or "" when it points elsewhere.
func pathOnly(arm, link string) string {
	base, err1 := url.Parse(arm)
	u, err2 := url.Parse(link)
	if err1 != nil || err2 != nil || u.Host != base.Host {
		return ""
	}
	return u.RequestURI()
}

func str(m map[string]any, keys ...string) string {
	cur := m
	for i, k := range keys {
		if i == len(keys)-1 {
			s, _ := cur[k].(string)
			return s
		}
		next, ok := cur[k].(map[string]any)
		if !ok {
			return ""
		}
		cur = next
	}
	return ""
}

func strs(v any) []string {
	var out []string
	switch x := v.(type) {
	case []any:
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
	case string:
		if x != "" {
			out = append(out, x)
		}
	}
	return out
}

func props(m map[string]any) map[string]any {
	p, _ := m["properties"].(map[string]any)
	return p
}

func (k *Collector) ref(id, name, location string) model.Ref {
	if location == "" {
		location = "global"
	}
	return model.Ref{Provider: model.ProviderAzure, Account: k.Subscription, Region: location, ID: id, Name: name}
}

// Collect reads VNets (with subnets and peerings) and route tables for the
// subscription into e. A failed subscription-wide call is recorded as a skip
// and the rest still runs.
func (k *Collector) Collect(ctx context.Context, e *model.Estate) {
	sub := "/subscriptions/" + k.Subscription
	skip := func(call string, err error) {
		var ae *APIError
		denied := errors.As(err, &ae) && ae.Denied()
		e.Skipped = append(e.Skipped, model.Skip{Account: k.Subscription, Service: "network", Call: call, Error: err.Error(), Denied: denied})
	}

	if err := k.list(ctx, sub+"/providers/Microsoft.Network/virtualNetworks?api-version="+apiNet, func(v map[string]any) error {
		id, _ := v["id"].(string)
		loc, _ := v["location"].(string)
		name, _ := v["name"].(string)
		p := props(v)
		var cidrs []string
		if ap, ok := p["addressSpace"].(map[string]any); ok {
			cidrs = strs(ap["addressPrefixes"])
		}
		vpc := model.VPC{Ref: k.ref(id, name, loc), CIDRs: cidrs, DNSSupport: true}
		e.VPCs = append(e.VPCs, vpc)
		if subs, ok := p["subnets"].([]any); ok {
			for _, s := range subs {
				sm, _ := s.(map[string]any)
				sid, _ := sm["id"].(string)
				sp := props(sm)
				e.Subnets = append(e.Subnets, model.Subnet{Ref: k.ref(sid, str(sm, "name"), loc), VPCID: id, CIDR: str(sp, "addressPrefix")})
			}
		}
		return nil
	}); err != nil {
		skip("list virtual networks", err)
		return
	}

	// Peerings are listed per VNet, because each side of a peering is its own object.
	for _, v := range e.VPCs {
		if v.Account != k.Subscription {
			continue
		}
		vnetPath := v.ID
		if err := k.list(ctx, vnetPath+"/virtualNetworkPeerings?api-version="+apiNet, func(pm map[string]any) error {
			pid, _ := pm["id"].(string)
			name, _ := pm["name"].(string)
			p := props(pm)
			remote := str(p, "remoteVirtualNetwork", "id")
			e.Peerings = append(e.Peerings, model.Peering{
				Ref:          k.ref(pid, name, ""),
				RequesterVPC: v.ID, RequesterAccount: k.Subscription, RequesterRegion: v.Region, RequesterCIDRs: v.CIDRs,
				AccepterVPC: remote, AccepterAccount: subscriptionOf(remote), AccepterRegion: v.Region,
				State: strings.ToLower(str(p, "peeringState")),
			})
			return nil
		}); err != nil {
			skip("list peerings of "+v.Name, err)
		}
	}

	if err := k.list(ctx, sub+"/providers/Microsoft.Network/routeTables?api-version="+apiNet, func(v map[string]any) error {
		id, _ := v["id"].(string)
		loc, _ := v["location"].(string)
		name, _ := v["name"].(string)
		p := props(v)
		rt := model.RouteTable{Ref: k.ref(id, name, loc)}
		if rs, ok := p["routes"].([]any); ok {
			for _, r := range rs {
				rm, _ := r.(map[string]any)
				rp := props(rm)
				rt.Routes = append(rt.Routes, model.Route{
					Destination: str(rp, "addressPrefix"),
					TargetKind:  nextHopKind(str(rp, "nextHopType")),
					TargetID:    str(rp, "nextHopIpAddress"),
					State:       "active",
					Origin:      "static",
				})
			}
		}
		if subs, ok := p["subnets"].([]any); ok {
			for _, s := range subs {
				sm, _ := s.(map[string]any)
				rt.Subnets = append(rt.Subnets, fmt.Sprint(sm["id"]))
			}
		}
		e.RouteTables = append(e.RouteTables, rt)
		return nil
	}); err != nil {
		skip("list route tables", err)
	}
}

// nextHopKind maps Azure next-hop types onto the kinds the shared graph uses.
func nextHopKind(t string) string {
	switch t {
	case "VnetLocal":
		return "local"
	case "Internet":
		return "igw"
	case "VirtualAppliance":
		return "appliance"
	case "VirtualNetworkGateway":
		return "vgw"
	case "None":
		return "blackhole"
	}
	return strings.ToLower(t)
}

// subscriptionOf reads the subscription ID out of an ARM resource ID.
func subscriptionOf(id string) string {
	parts := strings.Split(id, "/")
	for i := 0; i+1 < len(parts); i++ {
		if strings.EqualFold(parts[i], "subscriptions") {
			return parts[i+1]
		}
	}
	return ""
}
