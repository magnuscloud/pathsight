package azure

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/magnuscloud/pathsight/internal/model"
)

const sub = "sub-1"

func armFake(t *testing.T) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			t.Errorf("read-only: %s %s", r.Method, r.URL)
		}
		p := r.URL.Path
		switch {
		case p == "/subscriptions/"+sub+"/providers/Microsoft.Network/virtualNetworks":
			// first page points at the second through nextLink (on this host)
			if r.URL.Query().Get("page") == "2" {
				w.Write([]byte(`{"value":[{"id":"/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet-b","name":"vnet-b","location":"westeurope","properties":{"addressSpace":{"addressPrefixes":["10.2.0.0/16"]},"subnets":[]}}]}`))
				return
			}
			next := "http://" + r.Host + p + "?api-version=" + apiNet + "&page=2"
			w.Write([]byte(`{"value":[{"id":"/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet-a","name":"vnet-a","location":"westeurope","properties":{"addressSpace":{"addressPrefixes":["10.1.0.0/16"]},"subnets":[{"id":"/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet-a/subnets/snet-1","name":"snet-1","properties":{"addressPrefix":"10.1.1.0/24"}}]}}],"nextLink":"` + next + `"}`))
		case strings.HasSuffix(p, "/vnet-a/virtualNetworkPeerings"):
			w.Write([]byte(`{"value":[{"id":"/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet-a/virtualNetworkPeerings/to-b","name":"to-b","properties":{"peeringState":"Connected","allowForwardedTraffic":true,"allowGatewayTransit":true,"remoteAddressSpace":{"addressPrefixes":["10.9.0.0/16"]},"remoteVirtualNetwork":{"id":"/subscriptions/sub-2/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet-b"}}}]}`))
		case p == "/subscriptions/"+sub+"/providers/Microsoft.Network/azureFirewalls":
			w.Write([]byte(`{"value":[
			  {"id":"/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Network/azureFirewalls/fw-hub","name":"fw-hub","location":"westeurope","zones":["1","2"],
			   "properties":{"provisioningState":"Succeeded","sku":{"tier":"Basic"},
			     "ipConfigurations":[{"id":"/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Network/azureFirewalls/fw-hub/azureFirewallIpConfigurations/ipc","properties":{"privateIPAddress":"10.1.0.4","provisioningState":"Succeeded","subnet":{"id":"/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet-a/subnets/AzureFirewallSubnet"}}}],
			     "firewallPolicy":{"id":"/subscriptions/sub-2/resourceGroups/rg-pol/providers/Microsoft.Network/firewallPolicies/pol-hub"}}},
			  {"id":"/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Network/azureFirewalls/fw-old","name":"fw-old","location":"westeurope",
			   "properties":{"provisioningState":"Succeeded","sku":{"tier":"Standard"},"ipConfigurations":[],
			     "networkRuleCollections":[{"name":"net-allow","properties":{"priority":100,"action":{"type":"Allow"},"rules":[{"name":"sql","protocols":["TCP"],"sourceAddresses":["10.1.0.0/16"],"destinationAddresses":["10.2.0.0/16"],"destinationPorts":["1433"]}]}}],"applicationRuleCollections":[{"name":"web-allow"}]}},
			  {"id":"/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Network/azureFirewalls/fw-denied","name":"fw-denied","location":"westeurope",
			   "properties":{"provisioningState":"Succeeded","firewallPolicy":{"id":"/subscriptions/sub-3/resourceGroups/rg/providers/Microsoft.Network/firewallPolicies/pol-locked"}}}
			]}`))
		case p == "/subscriptions/sub-2/resourceGroups/rg-pol/providers/Microsoft.Network/firewallPolicies/pol-hub":
			w.Write([]byte(`{"name":"pol-hub","properties":{"ruleCollectionGroups":[]}}`))
		case p == "/subscriptions/sub-2/resourceGroups/rg-pol/providers/Microsoft.Network/firewallPolicies/pol-hub/ruleCollectionGroups":
			w.Write([]byte(`{"value":[{"name":"rcg-platform","properties":{"priority":200,"ruleCollections":[{"ruleCollectionType":"FirewallPolicyFilterRuleCollection","name":"web","priority":300,"action":{"type":"Allow"},"rules":[{"ruleType":"ApplicationRule","name":"updates","protocols":[{"protocolType":"Https","port":443}],"sourceAddresses":["10.1.0.0/16"],"targetFqdns":["*.example.org"]},{"ruleType":"NetworkRule","name":"dns","ipProtocols":["TCP","UDP"],"sourceAddresses":["*"],"destinationAddresses":["10.0.0.10"],"destinationPorts":["53"]}]},{"ruleCollectionType":"FirewallPolicyNatRuleCollection","name":"dnat","priority":100,"rules":[{"name":"inbound"}]}]}},{"name":"rcg-baseline","properties":{"priority":100}}]}`))
		case strings.Contains(p, "/pol-locked"):
			w.WriteHeader(403)
			w.Write([]byte(`{"error":{"code":"AuthorizationFailed","message":"no read on policy"}}`))
		case strings.HasSuffix(p, "/vnet-b/virtualNetworkPeerings"):
			w.WriteHeader(403)
			w.Write([]byte(`{"error":{"code":"AuthorizationFailed","message":"no read"}}`))
		case p == "/subscriptions/"+sub+"/providers/Microsoft.Network/routeTables":
			w.Write([]byte(`{"value":[{"id":"/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Network/routeTables/rt-a","name":"rt-a","location":"westeurope","properties":{"routes":[{"properties":{"addressPrefix":"0.0.0.0/0","nextHopType":"VirtualAppliance","nextHopIpAddress":"10.1.0.4"}},{"properties":{"addressPrefix":"10.1.0.0/16","nextHopType":"VnetLocal"}}],"subnets":[{"id":"/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet-a/subnets/snet-1"}]}}]}`))
		default:
			// Everything else (gateways, hubs, circuits) is empty in this subscription.
			w.Write([]byte(`{"value":[]}`))
		}
	}))
}

func TestCollectVNetsPeeringsAndRoutes(t *testing.T) {
	srv := armFake(t)
	defer srv.Close()
	c := NewClient(t.TempDir())
	c.EP = Endpoints{Login: srv.URL, ARM: srv.URL}
	// a token is needed for the GET calls: sign in with a stored refresh token
	if err := c.save(stored{Tenant: "t", Mode: "cli"}); err != nil {
		t.Fatal(err)
	}
	c.AZ = func(_ context.Context, args ...string) ([]byte, error) {
		return []byte(`{"accessToken":"x","expiresOn":"2999-01-01 00:00:00.000000"}`), nil
	}
	e := model.NewEstate("t")
	e.Provider = model.ProviderAzure
	k := &Collector{C: c, Tenant: "t", Subscription: sub}
	if !k.Collect(context.Background(), e) {
		t.Fatal("subscription should read")
	}

	if len(e.VPCs) != 2 || e.VPCs[0].CIDRs[0] != "10.1.0.0/16" {
		t.Errorf("vnets: %+v", e.VPCs)
	}
	if len(e.Subnets) != 1 || e.Subnets[0].CIDR != "10.1.1.0/24" {
		t.Errorf("subnets: %+v", e.Subnets)
	}
	if len(e.Peerings) != 1 || e.Peerings[0].AccepterAccount != "sub-2" || e.Peerings[0].State != "connected" {
		t.Errorf("peerings: %+v", e.Peerings)
	} else if pe := e.Peerings[0]; !pe.AllowForwardedTraffic || !pe.AllowGatewayTransit || pe.UseRemoteGateways || len(pe.AccepterCIDRs) != 1 || pe.Region != "westeurope" {
		t.Errorf("peering settings: %+v", pe)
	}
	if len(e.RouteTables) != 1 || len(e.RouteTables[0].Routes) != 2 || e.RouteTables[0].Routes[0].TargetKind != "appliance" || e.RouteTables[0].Routes[1].TargetKind != "local" {
		t.Errorf("routes: %+v", e.RouteTables)
	}
	if len(e.RouteTables[0].Subnets) != 1 || e.RouteTables[0].VPCID != e.VPCs[0].ID {
		t.Errorf("route table subnets: %+v", e.RouteTables[0])
	}

	if len(e.Firewalls) != 3 {
		t.Fatalf("firewalls: %+v", e.Firewalls)
	}
	hub := e.Firewalls[0]
	if hub.VPCID != e.VPCs[0].ID || hub.SKU != "Basic" || len(hub.Endpoints) != 1 || hub.Endpoints[0].IP != "10.1.0.4" || hub.Endpoints[0].AZ != "1,2" {
		t.Errorf("hub firewall: %+v", hub)
	}
	// rule collection group names in priority order
	if hub.Policy.Name != "pol-hub" || strings.Join(hub.Policy.StatefulRuleGroups, ",") != "rcg-baseline,rcg-platform" || hub.Policy.Empty {
		t.Errorf("hub policy: %+v", hub.Policy)
	}
	if old := e.Firewalls[1]; strings.Join(old.Policy.StatefulRuleGroups, ",") != "net-allow,web-allow" {
		t.Errorf("classic rule collection names: %+v", old.Policy)
	}
	if den := e.Firewalls[2]; den.Policy.Name != "pol-locked" || len(den.Policy.StatefulRuleGroups) != 0 {
		t.Errorf("denied policy keeps its name: %+v", den.Policy)
	}
	// rules are read: one group per rule collection group (and per classic
	// kind), NAT collections left out, one rule per network protocol
	groups := map[string]model.FirewallRuleGroup{}
	for _, g := range e.FirewallRuleGroups {
		groups[g.Name] = g
	}
	if g := groups["rcg-platform"]; len(g.Rules) != 3 || g.Rules[0].Layer != "application" || g.Rules[0].Protocol != "tls" ||
		g.Rules[0].Domains[0] != "*.example.org" || g.Rules[1].Protocol != "tcp" || g.Rules[2].Protocol != "udp" || g.Rules[1].Action != "allow" {
		t.Errorf("policy rules: %+v", g)
	}
	if g := groups[old0name(e)+" network rules"]; len(g.Rules) != 1 || g.Rules[0].Ports[0].From != 1433 || g.Rules[0].Collection != "net-allow" {
		t.Errorf("classic rules: %+v", groups)
	}
	if b, _ := json.Marshal(e); strings.Contains(string(b), "inbound") {
		t.Error("NAT rules are not evaluated")
	}

	// the 403s on vnet-b's peerings and on the locked policy are denied skips, not passed
	if len(e.Skipped) != 2 || !e.Skipped[0].Denied || !e.Skipped[1].Denied || !strings.Contains(e.Skipped[1].Call, "pol-locked") {
		t.Errorf("skips: %+v", e.Skipped)
	}
}

func TestNextLinkOffHostIsIgnored(t *testing.T) {
	if got := pathOnly("https://management.azure.com", "https://evil.example/steal?x=1"); got != "" {
		t.Errorf("nextLink to another host must not be followed: %q", got)
	}
	if got := pathOnly("https://management.azure.com", "https://management.azure.com/a?b=c"); got != "/a?b=c" {
		t.Errorf("got %q", got)
	}
}

// A subscription whose VNet list is denied could not be read: Collect says so,
// and the denial is a skip.
func TestCollectFailsWhenVNetsDenied(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
		w.Write([]byte(`{"error":{"code":"AuthorizationFailed","message":"no Reader"}}`))
	}))
	defer srv.Close()
	c := NewClient(t.TempDir())
	c.EP = Endpoints{Login: srv.URL, ARM: srv.URL}
	_ = c.save(stored{Tenant: "t", Mode: "cli"})
	c.AZ = func(_ context.Context, args ...string) ([]byte, error) {
		return []byte(`{"accessToken":"x","expiresOn":"2999-01-01 00:00:00.000000"}`), nil
	}
	e := model.NewEstate("t")
	if (&Collector{C: c, Tenant: "t", Subscription: sub}).Collect(context.Background(), e) {
		t.Error("a denied VNet list must fail the subscription")
	}
	if len(e.Skipped) != 1 || !e.Skipped[0].Denied {
		t.Errorf("skips: %+v", e.Skipped)
	}
}

// Without a sign-in nothing is called and the subscription fails.
func TestCollectWithoutSignIn(t *testing.T) {
	c := NewClient(t.TempDir())
	c.EP = Endpoints{Login: "http://127.0.0.1:1", ARM: "http://127.0.0.1:1"}
	e := model.NewEstate("t")
	if (&Collector{C: c, Tenant: "t", Subscription: sub}).Collect(context.Background(), e) {
		t.Error("no sign-in must fail the subscription")
	}
	if len(e.Skipped) != 1 || e.Skipped[0].Service != "sign-in" {
		t.Errorf("skips: %+v", e.Skipped)
	}
}

func old0name(e *model.Estate) string { return e.Firewalls[1].Name }
