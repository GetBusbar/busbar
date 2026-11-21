---
title: "BUSBAR-3019: Config-settings overlay read task failed to join (500 rather than a fabricated 200) — RETIRED"
description: "What Busbar error BUSBAR-3019 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3019
---

**Area:** Config (3xxx) · **Severity:** actionable · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code: `GET /config/settings` reads the Store overlay on the async path with no `spawn_blocking` task, so there is no task join that can fail. An overlay that is unreadable or from a newer busbar when the settings are read reports as BUSBAR-3017 or BUSBAR-3018.

## How to fix it

Nothing emits this code. See BUSBAR-3017.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
