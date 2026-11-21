---
title: "BUSBAR-7094: Durable plane demotion record could not be written — RETIRED"
description: "What Busbar error BUSBAR-7094 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-7094
---

**Area:** Plane protocols (7xxx) · **Severity:** actionable · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code: a plane's quarantine of a counterparty is written to the Store before it applies, and a write that fails refuses the decision to the plane, so nothing is ever demoted only in the current process.

## How to fix it

Nothing emits this code. A refused decision names the Store failure to the plane; restore the Store's write path.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
