// Package redact replaces what identifies a client in an estate (account IDs,
// ARNs, IP addresses and CIDRs, names and domains) with stable placeholders, so
// a screenshot or log can be shared without leaking the estate. The same value
// always gets the same placeholder within one estate, and placeholders are
// numbered in sorted order, so the same estate always redacts the same way.
// Resource IDs such as vpc-0abc are kept: they say nothing about the client
// and are what you need to talk about a problem.
package redact

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"github.com/magnuscloud/pathsight/internal/model"
)

var (
	arnRE  = regexp.MustCompile(`arn:aws[a-z-]*:[A-Za-z0-9_:/.\-*]+`)
	acctRE = regexp.MustCompile(`\b\d{12}\b`)
	ipv4RE = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?\b`)
	ipv6RE = regexp.MustCompile(`\b[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}(?:/\d{1,3})?`)
	orgRE  = regexp.MustCompile(`\b(?:o|r|ou)-[a-z0-9]{4,32}\b`)
	// Azure: resource IDs carry the subscription, the resource group and the
	// names the client chose; subscription and tenant IDs are GUIDs; Azure
	// error messages name the signed-in user.
	azIDRE  = regexp.MustCompile(`(?i)/subscriptions/[^/\s"'?,;()]+(?:/[^/\s"'?,;()]+)*`)
	guidRE  = regexp.MustCompile(`\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b`)
	emailRE = regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`)
	// Keys whose string values are names or domains chosen by the client.
	nameKeys = map[string]bool{"name": true, "domain": true, "dnsName": true, "client": true, "site": true,
		"aliases": true, "origins": true, "dnsDomains": true, "domainName": true}
	// Keys whose values are sentences that may mention a name found elsewhere,
	// such as "VNet vnet-dev is peered with hub VNet vnet-hub".
	textKeys = map[string]bool{"reasons": true, "error": true, "lastError": true, "call": true}
	// Keys whose values may be DNS names (record names, CNAME targets, aliases);
	// a value that holds letters is treated as a name, an address is left to
	// the address rules.
	hostKeys = map[string]bool{"names": true, "values": true, "alias": true}
)

type redactor struct {
	maps  map[string]map[string]string // kind -> value -> placeholder
	pre   map[string][]string          // kind -> sorted values, to number deterministically
	names *regexp.Regexp               // every known name, to find them in sentences
}

// Estate returns a redacted deep copy; e is not changed.
func Estate(e *model.Estate) *model.Estate {
	var tree any
	b, _ := json.Marshal(e)
	_ = json.Unmarshal(b, &tree)

	r := &redactor{maps: map[string]map[string]string{}, pre: map[string][]string{}}
	r.collect(tree, "")
	for k := range r.pre {
		sort.Strings(r.pre[k])
		r.maps[k] = map[string]string{}
		prev := ""
		n := 0
		for _, v := range r.pre[k] {
			if v == prev {
				continue
			}
			prev = v
			n++
			r.maps[k][v] = placeholder(k, n)
		}
	}
	r.names = namesRE(r.maps["NAME"])
	tree = r.apply(tree, "")
	out, _ := json.Marshal(tree)
	var red model.Estate
	if err := json.Unmarshal(out, &red); err != nil {
		// Never fall back to the original: show an empty, clearly marked estate.
		return &model.Estate{Schema: model.SchemaVersion, Provider: model.ProviderAWS, Name: "redaction failed: " + err.Error(), Redacted: true}
	}
	red.Redacted = true
	return &red
}

// namesRE matches any known name of three or more characters as a whole word,
// longest first, ignoring case.
func namesRE(names map[string]string) *regexp.Regexp {
	var alts []string
	for n := range names {
		if len(n) >= 3 {
			alts = append(alts, regexp.QuoteMeta(n))
		}
	}
	if len(alts) == 0 {
		return nil
	}
	sort.Slice(alts, func(i, j int) bool {
		if len(alts[i]) != len(alts[j]) {
			return len(alts[i]) > len(alts[j])
		}
		return alts[i] < alts[j]
	})
	return regexp.MustCompile(`(?i)(^|[^A-Za-z0-9_.\-])(` + strings.Join(alts, "|") + `)($|[^A-Za-z0-9_\-])`)
}

func placeholder(kind string, n int) string { return fmt.Sprintf("%s-%02d", kind, n) }

func (r *redactor) add(kind, v string) { r.pre[kind] = append(r.pre[kind], v) }

// scan finds every sensitive token in a string.
func (r *redactor) scan(s string) {
	for _, m := range emailRE.FindAllString(s, -1) {
		r.add("USER", strings.ToLower(m))
	}
	s = emailRE.ReplaceAllString(s, " ")
	for _, m := range azIDRE.FindAllString(s, -1) {
		r.azureID(m, func(kind, v string) string { r.add(kind, v); return v })
	}
	for _, m := range guidRE.FindAllString(s, -1) {
		r.add("SUB", strings.ToLower(m))
	}
	s = guidRE.ReplaceAllString(s, " ")
	for _, m := range arnRE.FindAllString(s, -1) {
		r.add("ARN", m)
	}
	s = arnRE.ReplaceAllString(s, " ")
	for _, m := range acctRE.FindAllString(s, -1) {
		r.add("ACCT", m)
	}
	for _, m := range ipv4RE.FindAllString(s, -1) {
		if validAddr(m) {
			r.add(addrKind(m), host(m))
		}
	}
	for _, m := range ipv6RE.FindAllString(s, -1) {
		if validAddr(m) {
			r.add(addrKind(m), host(m))
		}
	}
	for _, m := range orgRE.FindAllString(s, -1) {
		r.add("ORG", m)
	}
}

func addrKind(s string) string {
	if strings.Contains(s, "/") {
		return "NET"
	}
	return "IP"
}

// host drops the prefix length: the placeholder keeps it, the number does not depend on it.
func host(s string) string {
	if i := strings.Index(s, "/"); i >= 0 {
		return s[:i]
	}
	return s
}

func (r *redactor) collect(v any, key string) {
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			r.collect(x, k)
		}
	case []any:
		for _, x := range t {
			r.collect(x, key)
		}
	case string:
		r.scan(t)
		if (nameKeys[key] || isHost(key, t)) && t != "" && !isPlaceholderSafe(t) {
			r.add("NAME", strings.ToLower(t))
		}
	}
}

// isHost reports whether a value under a host key is a DNS name.
func isHost(key, v string) bool {
	return hostKeys[key] && strings.ContainsAny(strings.ToLower(v), "abcdefghijklmnopqrstuvwxyz") && strings.Contains(v, ".") && !strings.Contains(v, " ")
}

// isPlaceholderSafe keeps generic words that identify nothing, including the
// subnet names Azure itself requires.
func isPlaceholderSafe(s string) bool {
	switch strings.ToLower(s) {
	case "default", "local", "main", "inbound", "outbound",
		"azurefirewallsubnet", "azurefirewallmanagementsubnet", "gatewaysubnet", "azurebastionsubnet", "routeserversubnet":
		return true
	}
	return false
}

// azureID walks an Azure resource ID and passes each identifying segment (the
// subscription, the resource group and every resource name) to f, which
// returns what to put in its place. Provider namespaces and resource types,
// such as Microsoft.Network/virtualNetworks, are kept.
func (r *redactor) azureID(id string, f func(kind, v string) string) string {
	parts := strings.Split(id, "/")
	// parts[0] is "" (the ID starts with /); then key/value pairs.
	inProvider := false
	for i := 1; i+1 < len(parts); i += 2 {
		key, val := strings.ToLower(parts[i]), parts[i+1]
		switch {
		case key == "subscriptions" && !inProvider:
			parts[i+1] = f("SUB", strings.ToLower(val))
		case key == "resourcegroups" && !inProvider:
			parts[i+1] = f("RG", strings.ToLower(val))
		case key == "providers":
			inProvider = true // val is the namespace; the pairs after it are type/name
		default:
			if !isPlaceholderSafe(val) {
				parts[i+1] = f("NAME", strings.ToLower(val))
			}
		}
	}
	return strings.Join(parts, "/")
}

func (r *redactor) apply(v any, key string) any {
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			t[k] = r.apply(x, k)
		}
		return t
	case []any:
		for i, x := range t {
			t[i] = r.apply(x, key)
		}
		return t
	case string:
		if (nameKeys[key] || isHost(key, t)) && t != "" {
			if p, ok := r.maps["NAME"][strings.ToLower(t)]; ok {
				return p
			}
		}
		out := r.sub(t)
		if textKeys[key] && r.names != nil {
			// Names in a sentence; run twice because neighbouring matches share a separator.
			for i := 0; i < 2; i++ {
				out = r.names.ReplaceAllStringFunc(out, func(m string) string {
					sm := r.names.FindStringSubmatch(m)
					return sm[1] + r.maps["NAME"][strings.ToLower(sm[2])] + sm[3]
				})
			}
		}
		return out
	}
	return v
}

// sub replaces every sensitive token in free text.
func (r *redactor) sub(s string) string {
	s = emailRE.ReplaceAllStringFunc(s, func(m string) string { return r.maps["USER"][strings.ToLower(m)] })
	s = azIDRE.ReplaceAllStringFunc(s, func(m string) string {
		return r.azureID(m, func(kind, v string) string { return r.maps[kind][v] })
	})
	s = guidRE.ReplaceAllStringFunc(s, func(m string) string { return r.maps["SUB"][strings.ToLower(m)] })
	s = arnRE.ReplaceAllStringFunc(s, func(m string) string { return r.maps["ARN"][m] })
	s = orgRE.ReplaceAllStringFunc(s, func(m string) string { return r.maps["ORG"][m] })
	s = acctRE.ReplaceAllStringFunc(s, func(m string) string { return r.maps["ACCT"][m] })
	s = ipv4RE.ReplaceAllStringFunc(s, r.addr)
	s = ipv6RE.ReplaceAllStringFunc(s, r.addr)
	return s
}

// validAddr is true for a real IP address or CIDR. Times such as 17:22:13 and
// version strings look like addresses to a regexp but are not.
func validAddr(m string) bool {
	_, err := netip.ParseAddr(host(m))
	return err == nil
}

func (r *redactor) addr(m string) string {
	if !validAddr(m) {
		return m
	}
	kind := addrKind(m)
	p, ok := r.maps[kind][host(m)]
	if !ok {
		return m
	}
	if i := strings.Index(m, "/"); i >= 0 {
		if _, err := netip.ParsePrefix(m); err == nil {
			return p + m[i:] // keep the prefix length: it is what you need to debug a route
		}
	}
	return p
}
