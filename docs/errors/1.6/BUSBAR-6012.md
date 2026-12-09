---
title: "BUSBAR-6012: First-party anti-downgrade floor could not be persisted (it will not survive a restart) — RETIRED"
description: "What Busbar error BUSBAR-6012 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-6012
---

**Area:** Plugins (6xxx) · **Severity:** actionable · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code: busbar raises the automatic first-party anti-downgrade floor atomically in the configured Store, never in the data directory, so there is no file write that can fail.

## How to fix it

Nothing emits this code. A durable Store keeps the first-party floor across restarts; an ephemeral memory Store loses it on restart.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
