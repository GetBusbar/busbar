---
title: "BUSBAR-9028: Not ready: the root has not bound this process's readiness inputs"
description: "What Busbar error BUSBAR-9028 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-9028
---

**Area:** Boot & lifecycle (9xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

/readyz answers 503 and GET /info readiness names this reason while the root has not yet bound the durability service the probes read (boot has not finished).

## How to fix it

Wait for boot to finish. If it persists, read the boot log for the step that did not complete.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
