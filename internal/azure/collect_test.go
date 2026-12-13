package azure

import (
	"context"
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
			w.Write([]byte(`{"value":[{"id":"/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet-a/virtualNetworkPeerings/to-b","name":"to-b","properties":{"peeringState":"Connected","remoteVirtualNetwork":{"id":"/subscriptions/sub-2/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet-b"}}}]}`))
		case strings.HasSuffix(p, "/vnet-b/virtualNetworkPeerings"):
			w.WriteHeader(403)
			w.Write([]byte(`{"error":{"code":"AuthorizationFailed","message":"no read"}}`))
		case p == "/subscriptions/"+sub+"/providers/Microsoft.Network/routeTables":
			w.Write([]byte(`{"value":[{"id":"/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Network/routeTables/rt-a","name":"rt-a","location":"westeurope","properties":{"routes":[{"properties":{"addressPrefix":"0.0.0.0/0","nextHopType":"VirtualAppliance","nextHopIpAddress":"10.1.0.4"}},{"properties":{"addressPrefix":"10.1.0.0/16","nextHopType":"VnetLocal"}}],"subnets":[{"id":"/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet-a/subnets/snet-1"}]}}]}`))
		default:
			w.WriteHeader(404)
			w.Write([]byte(`{"error":{"code":"NotFound","message":"x"}}`))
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
	k.Collect(context.Background(), e)

	if len(e.VPCs) != 2 || e.VPCs[0].CIDRs[0] != "10.1.0.0/16" {
		t.Errorf("vnets: %+v", e.VPCs)
	}
	if len(e.Subnets) != 1 || e.Subnets[0].CIDR != "10.1.1.0/24" {
		t.Errorf("subnets: %+v", e.Subnets)
	}
	if len(e.Peerings) != 1 || e.Peerings[0].AccepterAccount != "sub-2" || e.Peerings[0].State != "connected" {
		t.Errorf("peerings: %+v", e.Peerings)
	}
	if len(e.RouteTables) != 1 || len(e.RouteTables[0].Routes) != 2 || e.RouteTables[0].Routes[0].TargetKind != "appliance" || e.RouteTables[0].Routes[1].TargetKind != "local" {
		t.Errorf("routes: %+v", e.RouteTables)
	}
	if len(e.RouteTables[0].Subnets) != 1 {
		t.Errorf("route table subnets: %+v", e.RouteTables[0].Subnets)
	}
	// the 403 on vnet-b's peerings is recorded as a denied skip, not as passed
	if len(e.Skipped) != 1 || !e.Skipped[0].Denied {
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
