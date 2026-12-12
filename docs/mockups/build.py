#!/usr/bin/env python3
"""Builds the planned-screen mockups (HTML sources). Render with render.cjs.
Every page is a MOCKUP on made-up demo data: nothing here is computed."""
import re, pathlib
here = pathlib.Path(__file__).parent
NAV = ["Connect AWS", "Connect Azure", "Topology", "Path Analyzer", "DNS Explorer", "Hybrid Connectivity", "Findings", "Reports", "Diagnostics"]

def page(active, title, body, fname):
    nav = "".join(f'<a class="{"active" if n == active else ""}">{n}</a>' for n in NAV)
    html = f'''<!doctype html><meta charset=utf-8><title>{title} (mockup)</title><link rel=stylesheet href=app.css>
<style>.mock{{background:var(--warn);border:1px dashed #b8860b;padding:4px 10px;border-radius:6px;font-size:12px;margin:0 0 10px}}
svg text{{font:12px system-ui,sans-serif;fill:var(--fg)}} .legend span{{margin-right:16px}} .dash{{stroke-dasharray:6 5}}
.card.sev{{text-align:left}} .sev-hi{{border-left:4px solid #b42318}} .sev-md{{border-left:4px solid #b8860b}} .sev-lo{{border-left:4px solid #1a7f37}}
.cols{{display:grid;grid-template-columns:1fr 1fr;gap:16px}} .doc{{background:#fff;color:#14232e;border:1px solid var(--line);padding:18px 26px;border-radius:6px}}
.doc h3{{margin:.2em 0}}</style>
<div class="shell"><nav class="side"><div class="brand"><strong>PathSight</strong><span>Network &amp; DNS Intelligence</span></div>{nav}
<div class="foot"><span class="pill">read-only</span> <span class="pill demo">mockup</span></div></nav><main><section>
<p class="mock"><b>MOCKUP</b> of a planned screen, drawn on made-up demo data. Not built yet; nothing on this page is computed.</p>{body}</section></main></div>'''
    (here / fname).write_text(html)

FB = '''<div class="filterbar"><span class="chips"><b>Stage</b><button class="chip on">prod <small>2</small></button><button class="chip">nonprod <small>1</small></button><button class="chip">sandbox <small>1</small></button></span>
<span class="chips"><b>Region</b><button class="chip on">eu-west-1 <small>91</small></button><button class="chip">eu-central-1 <small>2</small></button></span></div>'''

# 01 Topology map -------------------------------------------------------------
def box(x, y, w, h, label, sub="", cls="", stroke="#0b6aa2"):
    return f'<g><rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" fill="var(--card)" stroke="{stroke}" stroke-width="2"/><text x="{x+w/2}" y="{y+h/2-(2 if sub else -4)}" text-anchor="middle" font-weight="600">{label}</text>' + (f'<text x="{x+w/2}" y="{y+h/2+14}" text-anchor="middle" style="fill:var(--muted)">{sub}</text>' if sub else '') + '</g>'
def line(x1, y1, x2, y2, color="#0b6aa2", dash=False, w=2):
    return f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" stroke-width="{w}"' + (' class="dash"' if dash else '') + '/>'
topo = f'''<h1>Topology</h1>{FB}
<p class="legend"><span>━ routed</span><span style="color:#b8860b">━ via firewall</span><span style="color:#b42318">┅ down / broken</span><span style="color:#888">┅ unknown (account not scanned)</span> <span class="muted">Click a node or link for details and routes. Flow overlays: Cloud→on-prem · On-prem→cloud · Internet ingress · Internet egress · Cross-account.</span></p>
<svg viewBox="0 0 1100 470" width="100%" style="background:var(--card);border:1px solid var(--line);border-radius:8px">
{line(170,110,330,200)}{line(170,230,330,215)}{line(170,350,330,230,"#888",True)}
{line(500,215,640,215,"#b8860b",w=3)}{line(800,215,900,110)}{line(800,225,900,330,"#b42318",True)}
{line(415,250,415,380,"#0b6aa2")}
{box(30,70,150,60,"prod-app","10.20.0.0/16 · prod")}{box(30,200,150,60,"prod-data","10.30.0.0/16 · prod")}{box(30,320,150,60,"audit","not scanned","", "#888")}
{box(330,180,170,70,"tgw-hub","Transit Gateway · net-hub")}{box(340,380,200,56,"egress VPC","NAT · internet egress")}
{box(640,180,160,70,"Inspection","Network Firewall · 2 AZ")}
{box(900,70,150,70,"Direct Connect","LAG-1 · 1 location","","#b8860b")}{box(900,300,150,70,"VPN backup","tunnel 1 up / 2 down","","#b42318")}
<text x="1000" y="50" text-anchor="middle" style="fill:var(--muted)">On-prem DC1 · 10.50.0.0/16</text>
<text x="40" y="450" style="fill:var(--muted)">Layout: Cytoscape, hub-and-spoke by role. Dashed grey = hop through an unscanned account.</text>
</svg>
<div class="cards"><div class="card"><b>6</b><span>accounts</span></div><div class="card"><b>2</b><span>TGW</span></div><div class="card"><b>1</b><span>DX link</span></div><div class="card"><b>1</b><span>firewall</span></div></div>'''
page("Topology", "Topology map", topo, "02-topology.html")

# 02 Path analyzer: reuse earlier mockup body
pa = (here / "path-analyzer-body.html").read_text()
m = re.search(r"<section>(.*)</section>", pa, re.S)
page("Path Analyzer", "Path Analyzer", m.group(1).replace('<span class="pill demo">MOCKUP · demo estate</span>', ''), "01-path-analyzer.html")

# 03 DNS tracer ---------------------------------------------------------------
dns = f'''<h1>DNS Explorer</h1>{FB}
<div class="form"><label>From VPC<select><option>prod-app · vpc-prod</option></select></label><label>Name<input value="db01.corp.contoso.com"/></label><label>Type<select><option>A</option></select></label><button class="primary">Resolve</button></div>
<p class="notice"><b>Result: forwarded to on-prem DNS (calculated)</b> · rule <span class="mono">corp.contoso.com → 10.50.0.2, 10.50.0.3</span> decides. The query leaves through the outbound endpoint and then uses the path below.</p>
<h2>How the name is decided</h2><table><thead><tr><th>#</th><th>Step</th><th>Detail</th><th>Result</th></tr></thead><tbody>
<tr><td>1</td><td>VPC DNS settings</td><td>enableDnsSupport on · DHCP options: AmazonProvidedDNS</td><td>uses Route 53 Resolver</td></tr>
<tr><td>2</td><td>Private hosted zones</td><td>no zone matches corp.contoso.com for this VPC</td><td>no match</td></tr>
<tr><td>3</td><td>Resolver rules</td><td>corp.contoso.com (forward) shared from net-hub, associated to vpc-prod</td><td><span class="status ok">match</span></td></tr>
<tr><td>4</td><td>Outbound endpoint</td><td>rslvr-out-1 · 2 IPs, eu-west-1a and 1b</td><td>OK</td></tr>
<tr><td>5</td><td>Network path to target</td><td>10.50.0.2 via tgw-hub → Direct Connect (see Path Analyzer)</td><td><span class="status partial">single DX link</span></td></tr>
<tr><td>6</td><td>Target DNS server</td><td>10.50.0.2, 10.50.0.3</td><td class="muted">not checked: PathSight only reads</td></tr></tbody></table>
<p class="notice warn"><b>Gap found:</b> vpc-nonprod has no Resolver rule for corp.contoso.com, so on-prem names do not resolve there. <a>Open finding F-014</a></p>'''
page("DNS Explorer", "DNS tracer", dns, "03-dns-explorer.html")

# 04 Hybrid + DX tiering with ghost links -------------------------------------
hyb = f'''<h1>Hybrid Connectivity</h1>{FB}
<h2>Direct Connect resilience <span class="pill">backlog</span></h2>
<div class="cols"><div>
<table><thead><tr><th>DX gateway</th><th>Locations</th><th>Connections</th><th>Tier</th></tr></thead><tbody>
<tr><td>dxgw-01</td><td>1 (Dublin)</td><td>2 (LAG)</td><td><span class="status failed">Single location · 95%</span></td></tr>
<tr><td>dxgw-dr</td><td>2</td><td>1 + 1</td><td><span class="status partial">High · 99.9%</span></td></tr></tbody></table>
<p class="notice warn"><b>dxgw-01 → next tier (High, 99.9%):</b> add a connection at a second DX location.<br><b>dxgw-dr → Maximum (99.99%):</b> add a second connection at each of the two locations.</p>
<p class="muted">Tiers follow the AWS Direct Connect resiliency models. Calculated from the scanned links, not a measured SLA.</p></div>
<svg viewBox="0 0 520 260" width="100%" style="background:var(--card);border:1px solid var(--line);border-radius:8px">
{box(20,100,110,56,"AWS","dxgw-01")}{box(390,30,110,50,"Dublin DX","existing","", "#0b6aa2")}{box(390,175,110,50,"2nd location","missing","", "#888")}
{line(130,115,390,55,"#0b6aa2",w=3)}{line(130,140,390,60,"#0b6aa2",w=3)}{line(130,145,390,200,"#888",True,2)}
<text x="260" y="25" text-anchor="middle" style="fill:var(--muted)">2 links, 1 location</text><text x="20" y="245" style="fill:#888">dashed ghost link = what the next tier needs</text></svg></div>
<h2>Virtual interfaces and BGP</h2><table><thead><tr><th>VIF</th><th>Type</th><th>BGP</th><th>Allowed prefixes</th></tr></thead><tbody>
<tr><td>vif-aa11</td><td>transit</td><td><span class="status ok">up</span></td><td class="mono">10.20.0.0/16, 10.30.0.0/16</td></tr>
<tr><td>vif-bb22</td><td>transit</td><td><span class="status failed">down</span></td><td class="mono">10.20.0.0/16</td></tr></tbody></table>
<h2>VPN backup</h2><table><thead><tr><th>Connection</th><th>Tunnel 1</th><th>Tunnel 2</th><th>Routing</th></tr></thead><tbody><tr><td>vpn-02</td><td><span class="status ok">up</span></td><td><span class="status failed">down</span></td><td>BGP</td></tr></tbody></table>
<h2>On-prem sites</h2><table><thead><tr><th>Site</th><th>CIDRs</th><th>Learned from</th></tr></thead><tbody><tr><td>DC1</td><td class="mono">10.50.0.0/16</td><td>BGP over DX and VPN</td></tr></tbody></table>'''
page("Hybrid Connectivity", "Hybrid Connectivity", hyb, "04-hybrid.html")

# 05 Findings ------------------------------------------------------------------
fnd = f'''<h1>Findings</h1>{FB}
<p class="row"><button class="chip on">High <small>3</small></button><button class="chip">Medium <small>4</small></button><button class="chip">Low <small>2</small></button><button class="chip">Unknown <small>1</small></button> <small class="muted">Rules are versioned (ruleset 2026.12.1). Skipped checks are never shown as passed.</small></p>
<div class="notice sev-hi"><b>F-001 · High · Asymmetric path with firewall bypass</b><br>prod-app → DC1 inspects forward traffic but the return path over VPN skips the Network Firewall.<br><span class="muted">Evidence: tgw-hub route table rtb-spoke, 10.20.0.0/16 → vpc-prod · Impact: stateful inspection drops return traffic · Fix: associate the VPN attachment with the inspection route table, enable appliance mode.</span></div><br>
<div class="notice sev-hi"><b>F-002 · High · Direct Connect single location (95% tier)</b><br>dxgw-01 has 2 connections at one location. <a>See ghost-link view on Hybrid</a><br><span class="muted">Impact: a facility outage cuts the hybrid path · Fix: add a connection at a second location.</span></div><br>
<div class="notice sev-md"><b>F-007 · Medium · Overlapping CIDRs 10.20.0.0/16 in prod-app and nonprod-app</b><br><span class="muted">Evidence: two VPCs attached to tgw-hub · Impact: routing ambiguity, cannot be joined later.</span></div><br>
<div class="notice sev-md"><b>F-014 · Medium · No Resolver rule for corp.contoso.com in vpc-nonprod</b><br><span class="muted">Impact: on-prem names do not resolve · Fix: share and associate the forward rule from net-hub.</span></div><br>
<div class="notice sev-lo"><b>F-021 · Unknown · audit account not scanned</b><br><span class="muted">3 paths cross this account and cannot be judged. Connect AWS → fix the sign-in → Rescan.</span></div>'''
page("Findings", "Findings", fnd, "05-findings.html")

# 06 Reports --------------------------------------------------------------------
rep = f'''<h1>Reports</h1>
<p class="row"><button class="primary">Export Markdown</button><button class="primary">Export PDF</button><span class="muted">Redacted copy available. Report is built from the saved scan, no AWS calls.</span></p>
<div class="cols"><div class="doc"><h3>Contoso network resilience report</h3><p class="muted">Scan 2026-12-12 · 5 of 6 accounts · ruleset 2026.12.1 · CALCULATED, not verified</p>
<h3>1. Summary</h3><p>3 high, 4 medium findings. One account could not be scanned, so 3 paths are unknown.</p>
<h3>2. Topology</h3><svg viewBox="0 0 300 80" width="100%"><rect x="5" y="20" width="70" height="40" rx="6" fill="none" stroke="#0b6aa2"/><rect x="115" y="20" width="70" height="40" rx="6" fill="none" stroke="#0b6aa2"/><rect x="225" y="20" width="70" height="40" rx="6" fill="none" stroke="#0b6aa2"/><line x1="75" y1="40" x2="115" y2="40" stroke="#0b6aa2"/><line x1="185" y1="40" x2="225" y2="40" stroke="#b8860b"/></svg>
<h3>3. Findings</h3><p>F-001 Asymmetric path … F-002 Single DX location …</p></div>
<div><h2>Saved scans</h2><table><thead><tr><th>Scan</th><th>When</th><th>Accounts</th><th></th></tr></thead><tbody>
<tr><td>2026-12-12 09:14</td><td>today</td><td>5 of 6</td><td><button>Open</button></td></tr><tr><td>2026-12-05 16:40</td><td>7 days ago</td><td>4 of 6</td><td><button>Compare</button></td></tr></tbody></table>
<h2>Compare with 7 days ago</h2><p class="notice"><b>+1</b> new finding (F-014) · <b>2</b> resolved · <b>1</b> account now scanned</p></div></div>'''
page("Reports", "Reports", rep, "06-reports.html")

# 07 Connect AWS ----------------------------------------------------------------
caw = f'''<h1>Connect AWS</h1><p class="muted">Sign in with AWS IAM Identity Center (SSO), choose the accounts to scan and a read-only role for each. PathSight only reads.</p>
<h2>1. Sign in</h2><p class="row"><span class="pill ok">signed in</span> <span class="muted">expires in 7 h</span></p>{FB}
<h2>2. Choose accounts and roles</h2><table><thead><tr><th></th><th>Account</th><th>Stage</th><th>Role</th><th>Last scan</th><th></th></tr></thead><tbody>
<tr><td>☑</td><td>net-hub<div class="mono muted">111111111111</div></td><td><select><option>auto (shared)</option></select></td><td><select><option>ReadOnly · read-only</option></select></td><td><span class="status ok">OK</span> just now</td><td><button>Rescan</button></td></tr>
<tr><td>☑</td><td>prod-app<div class="mono muted">222222222222</div></td><td><select><option>prod (auto)</option></select></td><td><select><option>ReadOnly · read-only</option></select></td><td><span class="status ok">OK</span> 3 days ago</td><td><button>Rescan</button></td></tr>
<tr><td>☑</td><td>nonprod-app<div class="mono muted">444444444444</div></td><td><select><option>nonprod (auto)</option></select></td><td><select><option>ReadOnly</option></select></td><td><span class="status partial">PARTIAL</span> 1 call not read</td><td><button>Rescan</button></td></tr>
<tr><td>☑</td><td>audit<div class="mono muted">777777777777</div></td><td><select><option>auto</option></select></td><td><select><option>SecurityAudit</option></select></td><td><span class="status failed">FAILED</span><div class="errline">no read-only permission set</div></td><td><button>Rescan</button></td></tr></tbody></table>
<h2>3. Scan</h2><p><button>Selection saved</button> <button class="primary">Scan 1 account (3 already done)</button> <button>Rescan all 4 selected</button></p>'''
page("Connect AWS", "Connect AWS", caw, "07-connect-aws.html")

# 08 Connect Azure --------------------------------------------------------------
caz = f'''<h1>Connect Azure</h1><p class="muted">Sign in to Microsoft Entra ID, choose the subscriptions to scan. A Reader role is enough and safest. PathSight only reads.</p>
<h2>1. Sign in</h2><p class="row"><span class="pill ok">signed in</span> <span>you@contoso.com</span><button>Refresh subscriptions</button><button>Sign out</button></p>
<h2>2. Choose subscriptions</h2><table><thead><tr><th></th><th>Subscription</th><th>Your access</th><th>Stage</th><th>Last scan</th></tr></thead><tbody>
<tr><td>☑</td><td>net-hub-sub<div class="mono muted">a1b2c3d4-…-0001</div></td><td><span class="status ok">Reader-level</span></td><td><select><option>auto</option></select></td><td><span class="status ok">OK</span> just now</td></tr>
<tr><td>☑</td><td>prod-spoke<div class="mono muted">a1b2c3d4-…-0002</div></td><td><span class="status ok">Reader-level</span></td><td><select><option>prod</option></select></td><td><span class="status ok">OK</span> just now</td></tr>
<tr><td>☐</td><td>finance-sub<div class="mono muted">a1b2c3d4-…-0004</div></td><td><span class="bad">may allow changes</span></td><td><select><option>auto</option></select></td><td class="muted">not scanned yet</td></tr></tbody></table>
<h2>3. Scan</h2><p><button class="primary">Scan 2 subscriptions</button> <span class="muted">VNets, peering, route tables, Azure Firewall, Virtual WAN, VPN/ExpressRoute, Private DNS.</span></p>'''
page("Connect Azure", "Connect Azure", caz, "08-connect-azure.html")
