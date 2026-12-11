"""Writes pathsight-readonly.json from the API interfaces in internal/collect/api.go.

Run from the repo root: python3 -I deploy/iam/gen.py
Every call the scan can make is listed there, so the policy never drifts from the code.
Use --check to fail when the file is out of date (CI-friendly).
"""
import json
import re
import sys

SERVICES = {
    "EC2API": "ec2",
    "DXAPI": "directconnect",
    "NFWAPI": "network-firewall",
    "R53API": "route53",
    "ResolverAPI": "route53resolver",
    "RAMAPI": "ram",
    "ELBAPI": "elasticloadbalancing",
    "CFAPI": "cloudfront",
}

actions = []
current = None
for line in open("internal/collect/api.go").read().split("\n"):
    m = re.match(r"type (\w+) interface", line)
    if m:
        current = SERVICES.get(m.group(1))
    m = re.match(r"\t(\w+)\(context", line)
    if m and current:
        name = m.group(1)
        if not re.match(r"(Describe|List|Get|Search)", name):
            sys.exit("non-read call in the API interfaces: " + name)
        actions.append(current + ":" + name)

policy = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "PathSightReadOnlyNetworkAndDns", "Effect": "Allow", "Action": sorted(actions), "Resource": "*"}],
}
text = json.dumps(policy, indent=2) + "\n"
path = "deploy/iam/pathsight-readonly.json"
if "--check" in sys.argv:
    if open(path).read() != text:
        sys.exit(path + " is out of date: run python3 -I deploy/iam/gen.py")
else:
    open(path, "w").write(text)
    print("wrote", path, len(actions), "actions")
