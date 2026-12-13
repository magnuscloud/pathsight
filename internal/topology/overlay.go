package topology

import (
	"net/netip"
	"strings"

	"github.com/magnuscloud/pathsight/internal/trace"
)

// Route is one direction of a traced flow placed on the map.
type Route struct {
	Nodes   []string `json:"nodes"`
	Edges   []string `json:"edges"`
	Verdict string   `json:"verdict"`
}

// Overlay is a traced flow drawn over the map.
type Overlay struct {
	Label      string   `json:"label"`
	Flow       string   `json:"flow"`
	Verdict    string   `json:"verdict"`
	Summary    string   `json:"summary"`
	Asymmetric bool     `json:"asymmetric"`
	Bypass     string   `json:"bypass,omitempty"`
	Forward    Route    `json:"forward"`
	Return     Route    `json:"return"`
	Notes      []string `json:"notes,omitempty"`
}

// Map is the topology with an optional flow on it.
type Map struct {
	Graph
	Overlay *Overlay `json:"overlay,omitempty"`
}

type index struct {
	g     *Graph
	ref   map[string]string
	pairs map[string]string // "a|b" → edge ID
	adj   map[string][]string
	kind  map[string]string
	nodes map[string]*Node
}

func newIndex(g *Graph) *index {
	ix := &index{g: g, ref: map[string]string{}, pairs: map[string]string{}, adj: map[string][]string{}, kind: map[string]string{}, nodes: map[string]*Node{}}
	for i := range g.Nodes {
		n := &g.Nodes[i]
		ix.nodes[n.ID] = n
		for _, r := range n.Refs {
			if _, ok := ix.ref[r]; !ok {
				ix.ref[r] = n.ID
			}
		}
	}
	// Firewall subnets were moved onto the firewall after the hub took them;
	// a later ref wins for those, as in the builder.
	for i := range g.Nodes {
		n := &g.Nodes[i]
		if n.Kind == KindFirewall {
			for _, r := range n.Refs {
				ix.ref[r] = n.ID
			}
		}
	}
	for _, e := range g.Edges {
		ix.pairs[e.From+"|"+e.To] = e.ID
		ix.pairs[e.To+"|"+e.From] = e.ID
		ix.adj[e.From] = append(ix.adj[e.From], e.To)
		ix.adj[e.To] = append(ix.adj[e.To], e.From)
		ix.kind[e.ID] = e.Kind
	}
	return ix
}

// Place draws a traced flow on the map.
func Place(g Graph, label string, r trace.Result) Map {
	ix := newIndex(&g)
	o := &Overlay{Label: label, Flow: r.Flow, Verdict: r.Verdict, Summary: r.Summary, Asymmetric: r.Asymmetric, Bypass: r.Bypass}
	o.Forward = ix.route(r.Forward, r.From, r.To)
	o.Return = ix.route(r.Return, r.To, r.From)
	if r.Forward.Verdict == trace.NotComputed {
		o.Forward = Route{Verdict: r.Forward.Verdict}
	}
	if r.Return.Verdict == trace.NotComputed {
		o.Return = Route{Verdict: r.Return.Verdict}
	}
	if len(o.Forward.Nodes) == 0 && len(o.Return.Nodes) == 0 {
		o.Notes = append(o.Notes, "This flow does not cross anything drawn on the map.")
	}
	return Map{Graph: g, Overlay: o}
}

func (ix *index) endpoint(ep trace.Endpoint) string {
	switch ep.Kind {
	case trace.KindInternet:
		return ix.ref["internet"]
	case trace.KindOnPrem:
		if n := ix.ref["site:"+strings.ToLower(ep.Site)]; n != "" {
			return n
		}
		if a, err := netip.ParseAddr(ep.IP); err == nil {
			for _, n := range ix.g.Nodes {
				if n.Kind != KindSite {
					continue
				}
				for _, p := range n.cidrs {
					if p.Contains(a) {
						return n.ID
					}
				}
			}
		}
		return ""
	}
	if n := ix.ref[ep.SubnetID]; n != "" {
		return n
	}
	return ix.ref[ep.VPCID]
}

// route turns hops into a chain of boxes. Hops with no box of their own (an
// on-prem hop) are placed at the site joined to the boxes either side, and
// gaps are bridged by the neighbour that joins two boxes, preferring links
// that are up. Moving between two on-prem sites is drawn without a line:
// the on-prem network between them is not scanned.
func (ix *index) route(p trace.Path, from, to trace.Endpoint) Route {
	rt := Route{Verdict: p.Verdict}
	// Each hop's box, "" for an on-prem hop still to be placed.
	type step struct {
		node   string
		onprem bool
	}
	var steps []step
	if n := ix.endpoint(from); n != "" {
		steps = append(steps, step{node: n})
	}
	for _, h := range p.Hops {
		switch {
		case h.Ref != "" && ix.ref[h.Ref] != "":
			steps = append(steps, step{node: ix.ref[h.Ref]})
		case h.Title == "Internet":
			steps = append(steps, step{node: ix.ref["internet"]})
		case h.Title == "On-prem":
			steps = append(steps, step{onprem: true})
		}
	}
	if p.Verdict == trace.Reached {
		if n := ix.endpoint(to); n != "" {
			steps = append(steps, step{node: n})
		}
	}
	// Place on-prem hops at a site next to the box before, preferring one
	// that also reaches the box after.
	for i := range steps {
		if !steps[i].onprem {
			continue
		}
		prev, next := "", ""
		for j := i - 1; j >= 0 && prev == ""; j-- {
			prev = steps[j].node
		}
		for j := i + 1; j < len(steps) && next == ""; j++ {
			next = steps[j].node
		}
		if prev == "" {
			steps[i].node = next
			continue
		}
		var sites []string
		for _, nb := range ix.adj[prev] {
			if ix.nodes[nb].Kind == KindSite {
				sites = append(sites, nb)
			}
		}
		for _, s := range sites {
			if s == next || ix.pairs[s+"|"+next] != "" || ix.bridge(s, next) != "" {
				steps[i].node = s
				break
			}
		}
		if steps[i].node == "" && len(sites) > 0 {
			steps[i].node = sites[0]
		}
	}

	seen := map[string]bool{}
	add := func(n string) {
		if n != "" && !seen[n] {
			seen[n] = true
			rt.Nodes = append(rt.Nodes, n)
		}
	}
	edge := func(e string) {
		if e != "" {
			rt.Edges = append(rt.Edges, e)
		}
	}
	prev := ""
	for _, st := range steps {
		n := st.node
		if n == "" || n == prev {
			continue
		}
		if prev != "" {
			if e := ix.pairs[prev+"|"+n]; e != "" {
				edge(e)
			} else if mid := ix.bridge(prev, n); mid != "" {
				add(mid)
				edge(ix.pairs[prev+"|"+mid])
				edge(ix.pairs[mid+"|"+n])
			} else if ix.nodes[prev].Kind == KindSite && ix.nodes[n].Kind != KindSite {
				// Across the on-prem network to the site the next link
				// lands at.
				for _, s := range ix.g.Nodes {
					if s.Kind != KindSite || s.ID == prev {
						continue
					}
					if e := ix.pairs[s.ID+"|"+n]; e != "" {
						add(s.ID)
						edge(e)
						break
					}
					if mid := ix.bridge(s.ID, n); mid != "" {
						add(s.ID)
						add(mid)
						edge(ix.pairs[s.ID+"|"+mid])
						edge(ix.pairs[mid+"|"+n])
						break
					}
				}
			}
		}
		add(n)
		prev = n
	}
	return rt
}

func (ix *index) bridge(a, b string) string {
	best, score := "", -1
	if a == b {
		return ""
	}
	for _, m := range ix.adj[a] {
		e2 := ix.pairs[m+"|"+b]
		if e2 == "" {
			continue
		}
		s := 2
		if ix.kind[ix.pairs[a+"|"+m]] == EdgeDown || ix.kind[e2] == EdgeDown {
			s = 0
		} else if ix.kind[ix.pairs[a+"|"+m]] == EdgeUnknown || ix.kind[e2] == EdgeUnknown {
			s = 1
		}
		if s > score {
			best, score = m, s
		}
	}
	return best
}
