---
title: "BUSBAR-6015: A plugin requested the retired UPGRADE_VERIFY_OFF flag (refused) — RETIRED"
description: "What Busbar error BUSBAR-6015 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-6015
---

**Area:** Plugins (6xxx) · **Severity:** actionable · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code: the 1.6.0 plugin ABI has no `UPGRADE_VERIFY_OFF` flag, so a plugin cannot ask to turn off certificate verification on a connection upgrade at all. Transport security is core-held: verified TLS by default, with any deliberate exception in the instance's `insecure_transport` policy. A plugin that declares a retired ABI value is refused at load (BUSBAR-6017), and a call the ABI does not allow is refused (BUSBAR-6014).

## How to fix it

Nothing emits this code. See BUSBAR-6017 and BUSBAR-6014.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
