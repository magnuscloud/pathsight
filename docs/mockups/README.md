# Planned screens (mockups)

These are **mockups of screens that are not built yet**, drawn with the app's real styles on made-up demo data. Nothing in them is computed. They are the reference for the roadmap; the built screens are Connect AWS, Connect Azure, Topology (cards and tables), Path Analyzer, DNS Explorer, Hybrid Connectivity, Findings and Diagnostics.

| Screen | Image | Status |
|---|---|---|
| Path Analyzer: forward and return path, asymmetry, unknown hop | [01](01-path-analyzer.png) | Built (AWS and Azure, across clouds) |
| Topology map: hub-and-spoke graph, flow overlays | [02](02-topology.png) | Planned |
| DNS Explorer: which rule or zone decides, and the network path | [03](03-dns-explorer.png) | Built |
| Hybrid: DX, VIFs, BGP, VPN, on-prem, DX resilience tiers with ghost links | [04](04-hybrid.png) | Built, with DX and ExpressRoute tiers; ghost links planned |
| Findings: versioned rules, evidence, impact, fix | [05](05-findings.png) | Built |
| Reports: Markdown/PDF export, saved scans, compare | [06](06-reports.png) | Planned |
| Connect AWS (with stage and region filters, per-account status) | [07](07-connect-aws.png) | Built (this is close to the real page) |
| Connect Azure | [08](08-connect-azure.png) | Sign-in and picker built; scan columns planned |

Design rules every screen follows: read-only; every path and finding is "calculated", never "verified"; a hop or check behind an unscanned, failed or denied account is shown as **unknown**, never as passed or reachable; region and stage filters apply everywhere and never hide shared network accounts or failed accounts; Redact works on every screen.

To change a mockup, edit `build.py` and run `python3 build.py && node render.cjs`.
