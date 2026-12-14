package trace

import (
	"strings"
	"testing"

	"github.com/magnuscloud/pathsight/internal/demo"
	"github.com/magnuscloud/pathsight/internal/model"
)

func portRun(t *testing.T, e *model.Estate, fromInst, fromIP, fromSite, toInst, toIP, toSite, port string) Result {
	t.Helper()
	end := func(inst, ip, site string) Endpoint {
		vpc := ""
		if inst != "" {
			var err error
			if ip, vpc, err = InstanceEnd(e, inst); err != nil {
				t.Fatalf("instance %s: %v", inst, err)
			}
		}
		ep, err := ParseEndpoint(e, ip, vpc, site)
		if err != nil {
			t.Fatalf("%s %s: %v", inst, ip, err)
		}
		return ep
	}
	p, err := ParsePort("", port)
	if err != nil {
		t.Fatal(err)
	}
	return TracePort(e, end(fromInst, fromIP, fromSite), end(toInst, toIP, toSite), p)
}

func checks(r Result) string {
	if r.Ports == nil {
		return "(no port check)"
	}
	var out []string
	for _, c := range r.Ports.Checks {
		out = append(out, c.Side+" "+c.What+" "+c.Name+" "+c.Direction+": "+c.Result+" ("+c.Detail+")")
	}
	return r.Ports.Summary + "\n" + strings.Join(out, "\n")
}

func TestParsePort(t *testing.T) {
	for _, c := range []struct {
		proto, port, want string
		nilP, bad         bool
	}{
		{"tcp", "443", "tcp/443", false, false},
		{"", "udp/53", "udp/53", false, false},
		{"", "5432", "tcp/5432", false, false},
		{"icmp", "", "icmp", false, false},
		{"", "", "", true, false},
		{"tcp", "0", "", false, true},
		{"tcp", "70000", "", false, true},
		{"gre", "1", "", false, true},
		{"tcp", "http", "", false, true},
	} {
		p, err := ParsePort(c.proto, c.port)
		switch {
		case c.bad:
			if err == nil {
				t.Errorf("%s %s: want an error", c.proto, c.port)
			}
		case c.nilP:
			if p != nil || err != nil {
				t.Errorf("%s %s: want nil, got %v %v", c.proto, c.port, p, err)
			}
		case err != nil || p == nil || p.String() != c.want:
			t.Errorf("%s %s: got %v %v, want %s", c.proto, c.port, p, err, c.want)
		}
	}
}

func TestAWSPortChecks(t *testing.T) {
	e := demo.Estate()

	// Internet to the web server on 443: allowed by its security group.
	r := portRun(t, e, "", "8.8.8.8", "", "i-0web000000000001", "", "", "443")
	if r.Ports == nil || r.Ports.Result != Allowed {
		t.Errorf("internet → web 443: %s\n%s", r.Verdict, checks(r))
	}
	// Same on 22: blocked by the web security group.
	r = portRun(t, e, "", "8.8.8.8", "", "i-0web000000000001", "", "", "22")
	if r.Ports == nil || r.Ports.Result != Denied || !strings.Contains(checks(r), "prod-web") {
		t.Errorf("internet → web 22: %s\n%s", r.Verdict, checks(r))
	}

	// Prod app to the database on 5432: routes connect, filters allow.
	r = portRun(t, e, "i-0app000000000001", "", "", "i-0db0000000000001", "", "", "5432")
	if r.Ports == nil || r.Ports.Result != Allowed {
		t.Errorf("app → db 5432: %s %s\n%s", r.Verdict, r.Summary, checks(r))
	}
	t.Logf("app → db 5432: %s — %s", r.Verdict, r.Summary)
	// On a port the database doesn't open, the flow is not reachable even
	// where the routes connect.
	r = portRun(t, e, "i-0app000000000001", "", "", "i-0db0000000000001", "", "", "22")
	if r.Ports == nil || r.Ports.Result != Denied {
		t.Errorf("app → db 22: %s\n%s", r.Verdict, checks(r))
	}
	if r.Verdict == Reachable {
		t.Errorf("app → db 22 should not be reachable: %s", r.Summary)
	}

	// Picking an instance traces from its own subnet and IP.
	from, _ := ParseEndpoint(e, demo.AppIP, "vpc-prod01", "")
	if from.Instance != "i-0app000000000001" || !strings.Contains(from.Label, "prod-app-1") {
		t.Errorf("instance not found by IP: %+v", from)
	}

	// On-prem to the database: the data subnets' ACL lets only prod in.
	r = portRun(t, e, "", "10.1.4.20", "Data centre", "i-0db0000000000001", "", "", "5432")
	if r.Ports == nil || r.Ports.Result != Denied {
		t.Errorf("DC → db 5432: %s\n%s", r.Verdict, checks(r))
	}
	if !strings.Contains(strings.Join(r.Ports.NotChecked, " "), "On-prem") {
		t.Errorf("on-prem filters should be listed as not checked: %v", r.Ports.NotChecked)
	}
}

func TestPortCheckSkippedNeverPassed(t *testing.T) {
	// Security groups that could not be read: the check is skipped, and the
	// verdict is unknown, never reachable.
	e := demo.Estate()
	e.SecurityGroups = nil
	e.Skipped = append(e.Skipped, model.Skip{Account: demo.Prod, Region: demo.Region, Service: "ec2", Call: "DescribeSecurityGroups",
		Error: "AccessDenied", Denied: true})
	r := portRun(t, e, "", "8.8.8.8", "", "i-0web000000000001", "", "", "443")
	if r.Ports == nil || r.Ports.Result == Allowed {
		t.Fatalf("missing security groups must not pass: %s\n%s", r.Verdict, checks(r))
	}
	if r.Verdict == Reachable {
		t.Errorf("verdict should not be reachable: %s", r.Summary)
	}

	// No instance list at all: an address in the VPC can't be matched to its
	// security groups, so that check is skipped too.
	e = demo.Estate()
	e.Instances = nil
	e.Skipped = append(e.Skipped, model.Skip{Account: demo.Prod, Region: demo.Region, Service: "ec2", Call: "DescribeInstances",
		Error: "AccessDenied", Denied: true})
	r = portRun(t, e, "", "8.8.8.8", "", "", demo.WebIP, "", "443")
	if r.Ports == nil || r.Ports.Result == Allowed {
		t.Fatalf("unread instances must not pass: %s\n%s", r.Verdict, checks(r))
	}
	found := false
	for _, c := range r.Ports.Checks {
		found = found || c.Result == Skipped
	}
	if !found {
		t.Errorf("want a skipped check:\n%s", checks(r))
	}

	// An account that was not scanned at all.
	e = demo.Estate()
	for i := range e.Accounts {
		if e.Accounts[i].ID == demo.Prod {
			e.Accounts[i].Scanned = false
		}
	}
	r = portRun(t, e, "", "8.8.8.8", "", "", demo.WebIP, "", "443")
	if r.Ports == nil || r.Ports.Result == Allowed {
		t.Errorf("unscanned account must not pass: %s\n%s", r.Verdict, checks(r))
	}
}

func TestAzurePortChecks(t *testing.T) {
	e := demo.AzureEstate()
	web := azNIC(t, e, "vm-prod-web")
	api := azNIC(t, e, "vm-prod-api")

	// Web to API on 8443: subnet NSG allows from the VNet, the API NIC's NSG
	// allows from the web subnet.
	r := portRun(t, e, web, "", "", api, "", "", "8443")
	if r.Ports == nil || r.Ports.Result != Allowed {
		t.Errorf("web → api 8443: %s %s\n%s", r.Verdict, r.Summary, checks(r))
	}
	// Web to API on 3389: the subnet NSG denies RDP.
	r = portRun(t, e, web, "", "", api, "", "", "3389")
	if r.Ports == nil || r.Ports.Result != Denied {
		t.Errorf("web → api 3389: %s\n%s", r.Verdict, checks(r))
	}
	// HQ to the API on 8443: the NIC NSG only lets the web subnet in.
	r = portRun(t, e, "", "10.0.4.20", "HQ", api, "", "", "8443")
	if r.Ports == nil || r.Ports.Result != Denied || !strings.Contains(checks(r), "nsg-vm-prod-api") {
		t.Errorf("HQ → api 8443: %s\n%s", r.Verdict, checks(r))
	}
}

func azNIC(t *testing.T, e *model.Estate, vm string) string {
	t.Helper()
	for _, in := range e.Instances {
		if in.Name == vm {
			return in.ID
		}
	}
	t.Fatalf("no VM %s", vm)
	return ""
}

func TestOptionsListInstancesAndTargets(t *testing.T) {
	for name, e := range map[string]*model.Estate{"aws": demo.Estate(), "azure": demo.AzureEstate(), "both": demo.Combined()} {
		c := Options(e)
		withInst := 0
		for _, p := range c.Clouds {
			if len(p.Instances) > 0 {
				withInst++
			}
		}
		if withInst < 2 {
			t.Errorf("%s: %d places with instances", name, withInst)
		}
		kinds := map[string]bool{}
		for _, tg := range c.Targets {
			kinds[tg.Kind] = true
			from, err := ParseEndpoint(e, tg.IP, "", tg.Site)
			if err != nil {
				t.Errorf("%s target %s: %v", name, tg.Name, err)
				continue
			}
			if tg.Kind == "internet" && from.Kind != KindInternet {
				t.Errorf("%s target %s parses as %s", name, tg.Name, from.Kind)
			}
		}
		if !kinds["internet"] || !kinds["onprem"] {
			t.Errorf("%s: targets %v want internet and onprem", name, c.Targets)
		}
	}
}
