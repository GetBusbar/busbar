---
title: "BUSBAR-6006: Plugin catalog blocking task failed to join (fail-soft to the compiled-in row) — RETIRED"
description: "What Busbar error BUSBAR-6006 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-6006
---

**Area:** Plugins (6xxx) · **Severity:** actionable · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code: the admin plugin catalog no longer fails soft to a compiled-in row. Its scan runs on a blocking worker under the scan gate, and a worker that fails to join answers the read with a 500 and reports as BUSBAR-1007 (operation `plugins.list`).

## How to fix it

Nothing emits this code. See BUSBAR-1007.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
