package collect

import (
	"testing"

	"github.com/magnuscloud/pathsight/internal/model"
)

func azPeering(reqSub, reqVNet, accSub, accVNet string) model.Peering {
	return model.Peering{Ref: model.Ref{Provider: model.ProviderAzure, Account: reqSub, ID: reqVNet + "/virtualNetworkPeerings/x"},
		RequesterVPC: reqVNet, RequesterAccount: reqSub, AccepterVPC: accVNet, AccepterAccount: accSub}
}

func vnetID(sub, name string) string {
	return "/subscriptions/" + sub + "/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/" + name
}

func rolesOf(e *model.Estate) map[string]string {
	m := map[string]string{}
	for _, a := range e.Accounts {
		m[a.ID] = a.Role
	}
	return m
}

// A VNet peered with two or more VNets makes its subscription the hub, and the
// peered subscriptions spokes, even when both sides of each peering are listed
// and the IDs differ in case, as Azure returns them.
func TestDetectRolesAzureHubFromPeering(t *testing.T) {
	hub, prod, dev := "sub-hub", "sub-prod", "sub-dev"
	e := model.NewEstate("az")
	e.Provider = model.ProviderAzure
	e.Accounts = []model.Account{{ID: hub}, {ID: prod}, {ID: dev}}
	e.Firewalls = []model.Firewall{{Ref: model.Ref{Provider: model.ProviderAzure, Account: hub, ID: "fw", Name: "fw"}}}
	e.Peerings = []model.Peering{
		azPeering(hub, vnetID(hub, "vnet-hub"), prod, vnetID(prod, "vnet-prod")),
		azPeering(prod, vnetID(prod, "vnet-prod"), hub, vnetID(hub, "VNET-HUB")),
		azPeering(hub, vnetID(hub, "vnet-hub"), dev, vnetID(dev, "vnet-dev")),
	}
	DetectRoles(e, nil)
	r := rolesOf(e)
	if r[hub] != model.RoleHub || r[prod] != model.RoleSpoke || r[dev] != model.RoleSpoke {
		t.Fatalf("roles: %v", r)
	}
	if s := model.Summarize(e); len(s.Hubs) != 1 || s.Hubs[0] != hub {
		t.Errorf("summary hubs: %v", s.Hubs)
	}
}

// One peering between two VNets is not a hub-and-spoke design, and AWS VPC
// peerings keep their old meaning: they never make a hub.
func TestDetectRolesNoHubFromSinglePeeringOrAWS(t *testing.T) {
	e := model.NewEstate("mixed")
	e.Accounts = []model.Account{{ID: "a"}, {ID: "b"}, {ID: "c"}, {ID: "d"}}
	e.Peerings = []model.Peering{azPeering("a", vnetID("a", "v1"), "b", vnetID("b", "v2"))}
	for _, other := range []string{"b", "c", "d"} {
		e.Peerings = append(e.Peerings, model.Peering{Ref: model.Ref{Provider: model.ProviderAWS, Account: "a"},
			RequesterVPC: "vpc-a", RequesterAccount: "a", AccepterVPC: "vpc-" + other, AccepterAccount: other})
	}
	DetectRoles(e, nil)
	for id, role := range rolesOf(e) {
		if role != "" {
			t.Errorf("account %s got role %q, want none", id, role)
		}
	}
}
