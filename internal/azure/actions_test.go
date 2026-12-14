package azure

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const roleFile = "../../deploy/azure/pathsight-reader-role.json"

// Run with PATHSIGHT_WRITE_ROLE=1 to rewrite the role file after changing Actions.
func TestRoleFileMatchesActions(t *testing.T) {
	if os.Getenv("PATHSIGHT_WRITE_ROLE") == "1" {
		if err := os.WriteFile(roleFile, RoleDefinition(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(roleFile)
	if err != nil || string(b) != string(RoleDefinition()) {
		t.Fatalf("%s is out of date: run PATHSIGHT_WRITE_ROLE=1 go test ./internal/azure -run RoleFile", roleFile)
	}
	for _, a := range Actions {
		if !strings.HasSuffix(a, "/read") {
			t.Errorf("not a read permission: %s", a)
		}
	}
}

// Every resource type the code calls must have its read permission listed.
func TestEveryCallHasAPermission(t *testing.T) {
	// A child type can sit under more than one parent; any one listed counts.
	children := map[string][]string{"virtualNetworkPeerings": {"virtualNetworks"}, "ruleCollectionGroups": {"firewallPolicies"},
		"hubVirtualNetworkConnections": {"virtualHubs"}, "hubRouteTables": {"virtualHubs"}, "routingIntent": {"virtualHubs"},
		"vpnConnections": {"vpnGateways"}, "expressRouteConnections": {"expressRouteGateways"},
		"virtualNetworkLinks": {"privateDnsZones", "dnsForwardingRulesets"}, "ALL": {"privateDnsZones"},
		"inboundEndpoints": {"dnsResolvers"}, "outboundEndpoints": {"dnsResolvers"}, "forwardingRules": {"dnsForwardingRulesets"}}
	// Lists built as sub+"type?api-version" where sub ends in providers/Microsoft.Network/.
	netListRE := regexp.MustCompile(`sub\+"(\w+)\?api-version`)
	ofTypeRE := regexp.MustCompile(`"(Microsoft\.\w+)/(\w+)", "`)
	typeRE := regexp.MustCompile(`providers/(Microsoft\.\w+)/(\w+)`)
	childRE := regexp.MustCompile(`"/(\w+)\?api-version`)
	have := strings.ToLower(strings.Join(Actions, " "))
	files, _ := filepath.Glob("*.go")
	found := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, _ := os.ReadFile(f)
		for _, m := range typeRE.FindAllStringSubmatch(string(src), -1) {
			found++
			if want := strings.ToLower(m[1] + "/" + m[2] + "/read"); !strings.Contains(have, want) {
				t.Errorf("%s calls %s/%s but Actions has no %s", f, m[1], m[2], want)
			}
		}
		// Resources found through the generic resource list are then read by ID.
		if strings.Contains(string(src), "/resources?$filter=") && !strings.Contains(have, "microsoft.resources/subscriptions/resources/read") {
			t.Error("the resource list needs Microsoft.Resources/subscriptions/resources/read")
		}
		for _, m := range ofTypeRE.FindAllStringSubmatch(string(src), -1) {
			found++
			if want := strings.ToLower(m[1] + "/" + m[2] + "/read"); !strings.Contains(have, want) {
				t.Errorf("%s reads %s/%s but Actions has no %s", f, m[1], m[2], want)
			}
		}
		for _, m := range childRE.FindAllStringSubmatch(string(src), -1) {
			found++
			if m[1] == "subscriptions" {
				if !strings.Contains(have, "microsoft.resources/subscriptions/read") {
					t.Error("listing subscriptions needs Microsoft.Resources/subscriptions/read")
				}
				continue
			}
			parent, ok := children[m[1]]
			if !ok {
				t.Errorf("%s calls child type %s: add it to Actions and to this test", f, m[1])
				continue
			}
			ok = false
			for _, p := range parent {
				ok = ok || strings.Contains(have, strings.ToLower("/"+p+"/"+m[1]+"/read"))
			}
			if !ok {
				t.Errorf("%s calls %s but Actions has no read permission for it under %v", f, m[1], parent)
			}
		}
		for _, m := range netListRE.FindAllStringSubmatch(string(src), -1) {
			found++
			if want := strings.ToLower("microsoft.network/" + m[1] + "/read"); !strings.Contains(have, want) {
				t.Errorf("%s lists %s but Actions has no %s", f, m[1], want)
			}
		}
	}
	if found < 5 {
		t.Errorf("found only %d calls; the patterns no longer match the code", found)
	}
}
