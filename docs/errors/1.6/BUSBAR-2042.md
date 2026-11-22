---
title: "BUSBAR-2042: Plane per-call records failed hash-chain verification on restore (tamper evidence) — RETIRED"
description: "What Busbar error BUSBAR-2042 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-2042
---

**Area:** Audit chain (2xxx) · **Severity:** actionable · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code. It reported a principal's persisted plane per-call records that did not verify against their own hash chain at boot (tamper evidence); they were restored and the chain resumed from the broken tail.

## How to fix it

Nothing emits this code. The per-call log is a plane's declared chained record kind, appended and resumed by the host's generic journal; a chain that does not verify from its stored tail is BUSBAR-2048.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
