package azure

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/magnuscloud/pathsight/internal/model"
)

const rg = "/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Network/"

// collectWith runs the collector against a fake ARM that answers with routes[path]
// (path without query); anything else is an empty list.
func collectWith(t *testing.T, routes map[string]string, status map[string]int) *model.Estate {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			t.Errorf("read-only: %s %s", r.Method, r.URL)
		}
		key := r.URL.Path
		if f := r.URL.Query().Get("$filter"); f != "" {
			key += "|" + f
		}
		if c, ok := status[key]; ok {
			w.WriteHeader(c)
		}
		if b, ok := routes[key]; ok {
			w.Write([]byte(b))
			return
		}
		w.Write([]byte(`{"value":[]}`))
	}))
	t.Cleanup(srv.Close)
	c := NewClient(t.TempDir())
	c.EP = Endpoints{Login: srv.URL, ARM: srv.URL}
	if err := c.save(stored{Tenant: "t", Mode: "cli"}); err != nil {
		t.Fatal(err)
	}
	c.AZ = func(_ context.Context, args ...string) ([]byte, error) {
		return []byte(`{"accessToken":"x","expiresOn":"2999-01-01 00:00:00.000000"}`), nil
	}
	e := model.NewEstate("t")
	e.Provider = model.ProviderAzure
	if !(&Collector{C: c, Tenant: "t", Subscription: sub}).Collect(context.Background(), e) {
		t.Fatal("subscription should read")
	}
	return e
}

func TestCollectVirtualWAN(t *testing.T) {
	hub := rg + "virtualHubs/hub-we"
	e := collectWith(t, map[string]string{
		"/subscriptions/sub-1/providers/Microsoft.Network/virtualHubs": `{"value":[{"id":"` + hub + `","name":"hub-we","location":"westeurope",
			"properties":{"addressPrefix":"10.200.0.0/23","virtualRouterAsn":65515,"provisioningState":"Succeeded",
			"virtualWan":{"id":"` + rg + `virtualWans/wan"},"azureFirewall":{"id":"` + rg + `azureFirewalls/fw-hub"}}}]}`,
		hub + "/routingIntent": `{"value":[{"properties":{"routingPolicies":[{"name":"p","destinations":["PrivateTraffic"],"nextHop":"` + rg + `azureFirewalls/fw-hub"}]}}]}`,
		hub + "/hubVirtualNetworkConnections": `{"value":[{"id":"` + hub + `/hubVirtualNetworkConnections/to-spoke","name":"to-spoke","properties":{"provisioningState":"Succeeded",
			"remoteVirtualNetwork":{"id":"/subscriptions/sub-2/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/spoke"},
			"routingConfiguration":{"associatedRouteTable":{"id":"` + hub + `/hubRouteTables/defaultRouteTable"},"propagatedRouteTables":{"ids":[{"id":"` + hub + `/hubRouteTables/defaultRouteTable"}]}}}}]}`,
		hub + "/hubRouteTables": `{"value":[{"id":"` + hub + `/hubRouteTables/defaultRouteTable","name":"defaultRouteTable","properties":{"routes":[
			{"name":"all","destinationType":"CIDR","destinations":["0.0.0.0/0","10.0.0.0/8"],"nextHopType":"ResourceId","nextHop":"` + rg + `azureFirewalls/fw-hub"}]}}]}`,
		"/subscriptions/sub-1/providers/Microsoft.Network/vpnSites": `{"value":[{"id":"` + rg + `vpnSites/hq","name":"hq","location":"westeurope","properties":{
			"addressSpace":{"addressPrefixes":["192.168.0.0/16"]},"vpnSiteLinks":[{"name":"l1","properties":{"ipAddress":"203.0.113.1","bgpProperties":{"asn":65010}}}]}}]}`,
		"/subscriptions/sub-1/providers/Microsoft.Network/vpnGateways": `{"value":[{"id":"` + rg + `vpnGateways/vpngw","name":"vpngw","location":"westeurope","properties":{
			"virtualHub":{"id":"` + hub + `"},"bgpSettings":{"asn":65515},"provisioningState":"Succeeded","ipConfigurations":[{"publicIpAddress":"20.1.1.1"}]}}]}`,
		rg + "vpnGateways/vpngw/vpnConnections": `{"value":[{"id":"` + rg + `vpnGateways/vpngw/vpnConnections/to-hq","name":"to-hq","properties":{
			"remoteVpnSite":{"id":"` + rg + `vpnSites/hq"},"enableBgp":true,"connectionStatus":"Connected","provisioningState":"Succeeded",
			"vpnLinkConnections":[{"name":"link-1","properties":{"connectionStatus":"Connected"}},{"name":"link-2","properties":{"connectionStatus":"NotConnected"}}]}}]}`,
		"/subscriptions/sub-1/providers/Microsoft.Network/expressRouteGateways": `{"value":[{"id":"` + rg + `expressRouteGateways/ergw","name":"ergw","location":"westeurope","properties":{
			"virtualHub":{"id":"` + hub + `"},"provisioningState":"Succeeded"}}]}`,
		rg + "expressRouteGateways/ergw/expressRouteConnections": `{"value":[{"id":"` + rg + `expressRouteGateways/ergw/expressRouteConnections/er-1","name":"er-1","properties":{
			"expressRouteCircuitPeering":{"id":"/subscriptions/sub-9/resourceGroups/rg/providers/Microsoft.Network/expressRouteCircuits/er-ams/peerings/AzurePrivatePeering"},"provisioningState":"Succeeded"}}]}`,
	}, nil)

	if len(e.TGWs) != 1 {
		t.Fatalf("hubs: %+v", e.TGWs)
	}
	h := e.TGWs[0]
	if h.Kind != model.TGWKindVirtualHub || h.ASN != 65515 || h.CIDRBlocks[0] != "10.200.0.0/23" || !strings.HasSuffix(h.Firewall, "fw-hub") ||
		len(h.RoutingIntent) != 1 || h.RoutingIntent[0].Traffic != "private" {
		t.Errorf("hub: %+v", h)
	}
	var vnetAtt, vpnAtt, erAtt *model.TGWAttachment
	for i := range e.TGWAttachments {
		switch e.TGWAttachments[i].Type {
		case model.AttVPC:
			vnetAtt = &e.TGWAttachments[i]
		case model.AttVPN:
			vpnAtt = &e.TGWAttachments[i]
		case model.AttDXGW:
			erAtt = &e.TGWAttachments[i]
		}
	}
	if vnetAtt == nil || vnetAtt.ResourceOwner != "sub-2" || !strings.HasSuffix(vnetAtt.Association, "defaultRouteTable") || len(vnetAtt.Propagations) != 1 {
		t.Errorf("vnet connection: %+v", vnetAtt)
	}
	if vpnAtt == nil || erAtt == nil || !strings.HasSuffix(erAtt.ResourceID, "/er-ams") || erAtt.ResourceOwner != "sub-9" {
		t.Errorf("vpn %+v er %+v", vpnAtt, erAtt)
	}
	if len(e.TGWRouteTables) != 1 || len(e.TGWRouteTables[0].Routes) != 2 || e.TGWRouteTables[0].Routes[0].TargetKind != "appliance" || !e.TGWRouteTables[0].IsDefaultAssoc {
		t.Errorf("hub route tables: %+v", e.TGWRouteTables)
	}
	if len(e.CGWs) != 1 || e.CGWs[0].IP != "203.0.113.1" || e.CGWs[0].ASN != 65010 || e.CGWs[0].CIDRs[0] != "192.168.0.0/16" {
		t.Errorf("vpn site: %+v", e.CGWs)
	}
	if len(e.VPNs) != 1 || len(e.VPNs[0].Tunnels) != 2 || e.VPNs[0].Tunnels[0].Status != "UP" || e.VPNs[0].Tunnels[1].Status != "DOWN" || e.VPNs[0].TGWID != hub || e.VPNs[0].StaticRoutesOnly {
		t.Errorf("vpn connection: %+v", e.VPNs)
	}
	if len(e.VGWs) != 2 || len(e.VGWs[1].Circuits) != 1 || e.VGWs[0].PublicIPs[0] != "20.1.1.1" {
		t.Errorf("hub gateways: %+v", e.VGWs)
	}
	if len(e.Skipped) != 0 {
		t.Errorf("skips: %+v", e.Skipped)
	}
}

func TestCollectVNetGatewaysAndCircuits(t *testing.T) {
	gw := rg + "virtualNetworkGateways/gw-vpn"
	ergw := rg + "virtualNetworkGateways/gw-er"
	lng := rg + "localNetworkGateways/lng-hq"
	circuit := "/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Network/expressRouteCircuits/er-ams"
	list := func(ids ...string) string {
		var parts []string
		for _, id := range ids {
			parts = append(parts, `{"id":"`+id+`"}`)
		}
		return `{"value":[` + strings.Join(parts, ",") + `]}`
	}
	res := "/subscriptions/sub-1/resources|resourceType eq 'Microsoft.Network/"
	e := collectWith(t, map[string]string{
		"/subscriptions/sub-1/providers/Microsoft.Network/publicIPAddresses": `{"value":[{"id":"` + rg + `publicIPAddresses/pip-gw","properties":{"ipAddress":"20.9.9.9"}}]}`,
		res + "virtualNetworkGateways'":                                      list(gw, ergw),
		res + "localNetworkGateways'":                                        list(lng),
		res + "connections'":                                                 list(rg+"connections/to-hq", rg+"connections/to-er"),
		gw: `{"name":"gw-vpn","location":"westeurope","properties":{"gatewayType":"Vpn","sku":{"name":"VpnGw1"},"activeActive":false,"enableBgp":true,
			"bgpSettings":{"asn":65515},"provisioningState":"Succeeded","ipConfigurations":[{"properties":{
			"subnet":{"id":"` + rg + `virtualNetworks/vnet-hub/subnets/GatewaySubnet"},"publicIPAddress":{"id":"` + rg + `publicIPAddresses/pip-gw"}}}]}}`,
		ergw: `{"name":"gw-er","location":"westeurope","properties":{"gatewayType":"ExpressRoute","sku":{"name":"ErGw1AZ"},"provisioningState":"Succeeded",
			"ipConfigurations":[{"properties":{"subnet":{"id":"` + rg + `virtualNetworks/vnet-hub/subnets/GatewaySubnet"}}}]}}`,
		lng: `{"name":"lng-hq","location":"westeurope","properties":{"gatewayIpAddress":"203.0.113.10","localNetworkAddressSpace":{"addressPrefixes":["192.168.0.0/16"]},"bgpSettings":{"asn":65010}}}`,
		rg + "connections/to-hq": `{"name":"to-hq","location":"westeurope","properties":{"connectionType":"IPsec","virtualNetworkGateway1":{"id":"` + gw + `"},
			"localNetworkGateway2":{"id":"` + lng + `"},"enableBgp":false,"connectionStatus":"Connected"}}`,
		rg + "connections/to-er": `{"name":"to-er","location":"westeurope","properties":{"connectionType":"ExpressRoute","virtualNetworkGateway1":{"id":"` + ergw + `"},"peer":{"id":"` + circuit + `"}}}`,
		"/subscriptions/sub-1/providers/Microsoft.Network/expressRouteCircuits": `{"value":[{"id":"` + circuit + `","name":"er-ams","location":"westeurope","sku":{"tier":"Standard","family":"MeteredData"},
			"properties":{"serviceProviderProperties":{"serviceProviderName":"Equinix","peeringLocation":"Amsterdam","bandwidthInMbps":1000},"serviceProviderProvisioningState":"Provisioned",
			"peerings":[{"id":"` + circuit + `/peerings/AzurePrivatePeering","name":"AzurePrivatePeering","properties":{"peeringType":"AzurePrivatePeering","state":"Enabled","peerASN":65020,
			"primaryPeerAddressPrefix":"169.254.0.0/30","secondaryPeerAddressPrefix":"169.254.0.4/30","vlanId":200}}]}}]}`,
		"/subscriptions/sub-1/providers/Microsoft.Network/routeTables": `{"value":[{"id":"` + rg + `routeTables/rt-x","name":"rt-x","location":"westeurope","properties":{"disableBgpRoutePropagation":true,"routes":[]}}]}`,
	}, map[string]int{gw + "x": 0})

	byName := map[string]model.VGW{}
	for _, g := range e.VGWs {
		byName[g.Name] = g
	}
	v := byName["gw-vpn"]
	if v.Kind != model.GatewayVPN || v.SKU != "VpnGw1" || !v.BGP || !strings.HasSuffix(v.VPCID, "/vnet-hub") || len(v.PublicIPs) != 1 || v.PublicIPs[0] != "20.9.9.9" {
		t.Errorf("vpn gateway: %+v", v)
	}
	if er := byName["gw-er"]; er.Kind != model.GatewayExpressRoute || len(er.Circuits) != 1 || er.Circuits[0] != circuit {
		t.Errorf("er gateway: %+v", er)
	}
	if len(e.CGWs) != 1 || e.CGWs[0].IP != "203.0.113.10" || e.CGWs[0].CIDRs[0] != "192.168.0.0/16" {
		t.Errorf("local network gateway: %+v", e.CGWs)
	}
	if len(e.VPNs) != 1 || e.VPNs[0].VGWID != gw || e.VPNs[0].CustomerGatewayID != lng || !e.VPNs[0].StaticRoutesOnly || e.VPNs[0].Tunnels[0].Status != "UP" {
		t.Errorf("connection: %+v", e.VPNs)
	}
	if len(e.DXConnections) != 1 || e.DXConnections[0].Location != "Amsterdam" || e.DXConnections[0].Bandwidth != "1000Mbps" || e.DXConnections[0].ServiceProvider != "Equinix" {
		t.Errorf("circuit: %+v", e.DXConnections)
	}
	if len(e.VIFs) != 1 || e.VIFs[0].VLAN != 200 || len(e.VIFs[0].Peers) != 2 || e.VIFs[0].Peers[0].BGPStatus != "unknown" || e.VIFs[0].Type != "private" {
		t.Errorf("peering: %+v", e.VIFs)
	}
	if !e.RouteTables[0].NoGatewayRoutes {
		t.Error("disableBgpRoutePropagation should be read")
	}
	if len(e.Skipped) != 0 {
		t.Errorf("skips: %+v", e.Skipped)
	}
}

// A denied gateway list is a skip; the rest of the subscription still reads.
func TestGatewayListDeniedIsSkipped(t *testing.T) {
	e := collectWith(t, map[string]string{
		"/subscriptions/sub-1/providers/Microsoft.Network/expressRouteCircuits": `{"error":{"code":"AuthorizationFailed","message":"no"}}`,
	}, map[string]int{"/subscriptions/sub-1/providers/Microsoft.Network/expressRouteCircuits": 403})
	if len(e.Skipped) != 1 || !e.Skipped[0].Denied || !strings.Contains(e.Skipped[0].Call, "ExpressRoute circuits") {
		t.Errorf("skips: %+v", e.Skipped)
	}
}
