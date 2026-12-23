---
title: "BUSBAR-9027: Not ready: the process is shutting down"
description: "What Busbar error BUSBAR-9027 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-9027
---

**Area:** Boot & lifecycle (9xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

/readyz answers 503 and GET /info readiness names this reason from the moment the shutdown began (since_ms). Listeners keep serving running requests until the drain ends; liveness is unaffected.

## How to fix it

Route new traffic to another instance until this one restarts.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
