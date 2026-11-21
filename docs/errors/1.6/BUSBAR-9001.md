---
title: "BUSBAR-9001: Durable audit log could not be read at boot (starting with an empty ring) — RETIRED"
description: "What Busbar error BUSBAR-9001 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-9001
---

**Area:** Boot & lifecycle (9xxx) · **Severity:** actionable · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code: busbar never starts on an empty audit ring. The admin audit is restored from its native Store records at boot, and a Store read that fails there fails the boot with the error, rather than serve without its history. An unreadable record and a broken chain still report as BUSBAR-2047 and BUSBAR-2043.

## How to fix it

Nothing emits this code. See BUSBAR-2047 and BUSBAR-2043.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
