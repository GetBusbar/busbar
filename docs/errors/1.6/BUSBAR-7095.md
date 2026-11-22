---
title: "BUSBAR-7095: Durable plane demotion record could not be cleared — RETIRED"
description: "What Busbar error BUSBAR-7095 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-7095
---

**Area:** Plane protocols (7xxx) · **Severity:** actionable · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code: clearing a plane's quarantine of a counterparty is written to the Store before it applies, and a write that fails refuses the decision to the plane, so a cleared quarantine never reappears after a restart.

## How to fix it

Nothing emits this code. A refused decision names the Store failure to the plane; restore the Store's write path.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
