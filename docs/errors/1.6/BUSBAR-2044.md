---
title: "BUSBAR-2044: Admin audit record could not be written through the durable journal seam (evidence lost) — RETIRED"
description: "What Busbar error BUSBAR-2044 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-2044
---

**Area:** Audit chain (2xxx) · **Severity:** actionable · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code: the admin audit queue has no dropping path. A row its bound refuses is held by its owner, in order, or the operator mutation is refused 503 audit_unavailable before it acts; each refusal counts in busbar_audit_queue_refusals_total and raises the coalesced audit.backpressure event.

## How to fix it

Nothing emits this code. Watch busbar_audit_queue_refusals_total and the audit.backpressure event; a sustained rate means the store is not keeping up with audit appends.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
