# Screen mockups

These are **mockups** of the screens, drawn with the app's real styles on made-up demo data. Nothing in them is computed. They were the reference for the roadmap, and every screen is now built. In `pathsight demo` (AWS), `demo --azure` and `demo --both`, each tab shows these features on demo data; on the Connect pages the demo shows its accounts or subscriptions read-only, since sign-in is off.

| Screen | Image | Status |
|---|---|---|
| Path Analyzer: forward and return path, asymmetry, unknown hop | [01](01-path-analyzer.png) | Built (AWS and Azure, across clouds) |
| Topology map: hub-and-spoke graph, flow overlays | [02](02-topology.png) | Built (map above the inventory, any traced flow drawn on it) |
| DNS Explorer: which rule or zone decides, and the network path | [03](03-dns-explorer.png) | Built |
| Hybrid: DX, VIFs, BGP, VPN, on-prem, DX resilience tiers with ghost links | [04](04-hybrid.png) | Built, with DX and ExpressRoute tiers and ghost links |
| Findings: versioned rules, evidence, impact, fix | [05](05-findings.png) | Built |
| Reports: Markdown/PDF export, saved scans, compare | [06](06-reports.png) | Built (the demo has an earlier scan to compare with) |
| Connect AWS (with stage and region filters, per-account status) | [07](07-connect-aws.png) | Built (this is close to the real page) |
| Connect Azure | [08](08-connect-azure.png) | Built, with access, stage and last-scan columns |

Design rules every screen follows: read-only; every path and finding is "calculated", never "verified"; a hop or check behind an unscanned, failed or denied account is shown as **unknown**, never as passed or reachable; region and stage filters apply everywhere and never hide shared network accounts or failed accounts; Redact works on every screen.

To change a mockup, edit `build.py` and run `python3 build.py && node render.cjs`.
