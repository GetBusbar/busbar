---
title: "BUSBAR-1015: Not ready: governed admission has no durability journal"
description: "What Busbar error BUSBAR-1015 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-1015
---

**Area:** Durability & write-through (1xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

Governance is configured but this process bound its probes without a durability journal, so no governed request could be settled. /readyz answers 503 and GET /info readiness names this reason from the time the probes were bound (since_ms).

## How to fix it

Configure the store so the durability journal opens, then restart.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
