---
title: "BUSBAR-8009: delete_key: tombstone committed and key evicted, but cache reconcile failed — RETIRED"
description: "What Busbar error BUSBAR-8009 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-8009
---

**Area:** Governance & cost (8xxx) · **Severity:** actionable · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code: an admin key deletion publishes the identity commit it made and evicts the key from the in-memory caches directly; there is no follow-up full cache reconcile round-trip that can fail.

## How to fix it

Nothing emits this code.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
