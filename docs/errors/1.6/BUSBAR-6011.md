---
title: "BUSBAR-6011: First-party anti-downgrade floor unreadable (booting with NO first-party floor) — RETIRED"
description: "What Busbar error BUSBAR-6011 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-6011
---

**Area:** Plugins (6xxx) · **Severity:** actionable · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code: the automatic first-party anti-downgrade floor belongs to the configured Store, keyed by host and canonical plugin name, and busbar never reads or writes a `plugin-highwater.json` file, even with `BUSBAR_DATA_DIR` set, so there is no file that can be unreadable.

## How to fix it

Nothing emits this code. A durable Store keeps the first-party floor across restarts; an ephemeral memory Store loses it on restart.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
