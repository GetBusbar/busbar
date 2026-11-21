---
title: "BUSBAR-8005: Self-serve refresh left an inconsistent binding (tombstone AND rollback both failed) — RETIRED"
description: "What Busbar error BUSBAR-8005 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-8005
---

**Area:** Governance & cost (8xxx) · **Severity:** actionable · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code: a self-serve key refresh no longer tombstones the prior binding and rolls back on failure as two steps. It writes the new binding over the prior one under the subject's claim in one Store commit, so a failure leaves the prior binding as it was and the subject never holds two live bindings.

## How to fix it

Nothing emits this code. A failed refresh is answered to the caller as an error.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
