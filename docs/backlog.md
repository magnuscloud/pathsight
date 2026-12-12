# Backlog (not scheduled)

## DX resilience tiering
Inspired by aws-samples/sample-network-resilience-agent. Grade each Direct Connect gateway against the AWS SLA tiers:

- Single connection: 95%.
- High resilience (99.9%): connections at 2 or more locations.
- Maximum resilience (99.99%): 2 or more connections at each of 2 or more locations.

Show what is missing for the next tier, and draw the missing links as dashed "ghost" lines on the Topology and Hybrid screens. Read-only, calculated from the scanned estate. Becomes a Findings rule.
