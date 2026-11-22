---
title: "BUSBAR-5053: Not ready: no usable lanes"
description: "What Busbar error BUSBAR-5053 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-5053
---

**Area:** Proxy & routing (5xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

Every member of every seat this generation published is suppressed by its breaker (an upstream outage the probes or traffic recorded). /healthz answers 503 "no usable lanes", /readyz answers 503 and GET /info readiness names this reason with the time the last usable lane went down (since_ms).

## How to fix it

Check the upstreams' availability; readiness returns once a half-open probe succeeds on any lane.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
