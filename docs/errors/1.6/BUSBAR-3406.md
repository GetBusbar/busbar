---
title: "BUSBAR-3406: Migration widened a retired delegated admin scope to full — RETIRED"
description: "What Busbar error BUSBAR-3406 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3406
---

**Area:** Config (3xxx) · **Severity:** actionable · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code: the 1.6 migration does not widen a retired delegated admin scope to `full`. A `max_admin_scope` other than `read-only` or `full` is refused by the config parse, naming the identity source, so nothing is silently broadened.

## How to fix it

Nothing emits this code. Write `read-only` or `full` (or omit the key for the default) where the refusal names it.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
