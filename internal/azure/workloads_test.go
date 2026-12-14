package azure

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/magnuscloud/pathsight/internal/model"
)

func workloadCollector(t *testing.T, h http.HandlerFunc) (*Collector, func()) {
	t.Helper()
	srv := httptest.NewServer(h)
	c := NewClient(t.TempDir())
	c.EP = Endpoints{Login: srv.URL, ARM: srv.URL}
	if err := c.save(stored{Tenant: "t", Mode: "cli"}); err != nil {
		t.Fatal(err)
	}
	c.AZ = func(_ context.Context, args ...string) ([]byte, error) {
		return []byte(`{"accessToken":"x","expiresOn":"2999-01-01 00:00:00.000000"}`), nil
	}
	return &Collector{C: c, Tenant: "t", Subscription: sub}, srv.Close
}

const vnetA = "/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet-a"

func TestCollectNICsAndNSGs(t *testing.T) {
	k, done := workloadCollector(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			t.Errorf("read-only: %s %s", r.Method, r.URL)
		}
		switch r.URL.Path {
		case "/subscriptions/" + sub + "/providers/Microsoft.Network/virtualNetworks":
			w.Write([]byte(`{"value":[{"id":"` + vnetA + `","name":"vnet-a","location":"westeurope","properties":{"addressSpace":{"addressPrefixes":["10.1.0.0/16"]},"subnets":[{"id":"` + vnetA + `/subnets/snet-1","name":"snet-1","properties":{"addressPrefix":"10.1.1.0/24"}}]}}]}`))
		case "/subscriptions/" + sub + "/providers/Microsoft.Network/networkInterfaces":
			w.Write([]byte(`{"value":[
			  {"id":"/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Network/networkInterfaces/vm-1-nic","name":"vm-1-nic","location":"westeurope",
			   "properties":{"virtualMachine":{"id":"/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm-1"},
			     "networkSecurityGroup":{"id":"/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Network/networkSecurityGroups/nsg-nic"},
			     "ipConfigurations":[{"properties":{"privateIPAddress":"10.1.1.4","subnet":{"id":"` + vnetA + `/subnets/snet-1"},
			       "applicationSecurityGroups":[{"id":"/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Network/applicationSecurityGroups/asg-web"}]}},
			       {"properties":{"privateIPAddress":"fd00::4","privateIPAddressVersion":"IPv6","subnet":{"id":"` + vnetA + `/subnets/snet-1"}}}]}},
			  {"id":"/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Network/networkInterfaces/loose-nic","name":"loose-nic","location":"westeurope","properties":{"ipConfigurations":[]}}
			]}`))
		case "/subscriptions/" + sub + "/providers/Microsoft.Network/networkSecurityGroups":
			w.Write([]byte(`{"value":[{"id":"/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Network/networkSecurityGroups/nsg-snet","name":"nsg-snet","location":"westeurope",
			  "properties":{"subnets":[{"id":"` + vnetA + `/subnets/snet-1"}],"securityRules":[
			    {"name":"deny-rdp","properties":{"priority":300,"direction":"Inbound","access":"Deny","protocol":"Tcp","sourceAddressPrefix":"*","destinationPortRange":"3389"}},
			    {"name":"allow-web","properties":{"priority":100,"direction":"Inbound","access":"Allow","protocol":"Tcp","sourceAddressPrefixes":["10.0.0.0/8"],"destinationPortRanges":["443","8000-8100"]}}]}}]}`))
		default:
			w.Write([]byte(`{"value":[]}`))
		}
	})
	defer done()
	e := model.NewEstate("t")
	e.Provider = model.ProviderAzure
	if !k.Collect(context.Background(), e) {
		t.Fatal("subscription should read")
	}
	if len(e.Instances) != 1 {
		t.Fatalf("instances (a NIC with no address is left out): %+v", e.Instances)
	}
	in := e.Instances[0]
	if in.Name != "vm-1" || in.VPCID != vnetA || len(in.PrivateIPs) != 1 || in.PrivateIPs[0] != "10.1.1.4" || len(in.SecurityGroups) != 1 || len(in.AppGroups) != 1 {
		t.Errorf("VM: %+v", in)
	}
	if len(e.SecurityGroups) != 1 {
		t.Fatalf("NSGs: %+v", e.SecurityGroups)
	}
	g := e.SecurityGroups[0]
	if g.Kind != model.GroupNSG || g.VPCID != vnetA || len(g.Subnets) != 1 {
		t.Errorf("NSG: %+v", g)
	}
	// Own rules sorted by priority, then the default rules (filled in when
	// the API leaves them out).
	if len(g.Rules) != 2+len(DefaultNSGRules()) || g.Rules[0].Name != "allow-web" || g.Rules[0].Priority != 100 || len(g.Rules[0].Ports) != 2 ||
		g.Rules[0].Ports[1].From != 8000 || g.Rules[0].Ports[1].To != 8100 || g.Rules[1].Allow || !g.Rules[len(g.Rules)-1].Default {
		t.Errorf("rules: %+v", g.Rules)
	}
	if len(e.Skipped) != 0 {
		t.Errorf("skips: %+v", e.Skipped)
	}
}

func TestDeniedNICsAndNSGsAreSkipped(t *testing.T) {
	k, done := workloadCollector(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/subscriptions/" + sub + "/providers/Microsoft.Network/virtualNetworks":
			w.Write([]byte(`{"value":[]}`))
		case "/subscriptions/" + sub + "/providers/Microsoft.Network/networkInterfaces",
			"/subscriptions/" + sub + "/providers/Microsoft.Network/networkSecurityGroups":
			w.WriteHeader(403)
			w.Write([]byte(`{"error":{"code":"AuthorizationFailed","message":"no read"}}`))
		default:
			w.Write([]byte(`{"value":[]}`))
		}
	})
	defer done()
	e := model.NewEstate("t")
	k.Collect(context.Background(), e)
	calls := map[string]bool{}
	for _, s := range e.Skipped {
		if s.Denied {
			calls[s.Call] = true
		}
	}
	if !calls["list network interfaces"] || !calls["list network security groups"] {
		t.Errorf("denied reads should be denied skips: %+v", e.Skipped)
	}
}
