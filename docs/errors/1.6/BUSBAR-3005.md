---
title: "BUSBAR-3005: Config overlay corrupt at boot (starting on base config.yaml alone) — RETIRED"
description: "What Busbar error BUSBAR-3005 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3005
---

**Area:** Config (3xxx) · **Severity:** actionable · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code: busbar no longer fails soft onto base config.yaml when the config overlay is unreadable. An unreadable Store overlay refuses the boot or reload (`config overlay in Store is unreadable`), so no API-applied gate is ever disarmed silently.

## How to fix it

Nothing emits this code. Fix, remove or restore the Store overlay, or boot once with `--config-only` to start on config.yaml without it.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
