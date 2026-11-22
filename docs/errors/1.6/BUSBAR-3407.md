---
title: "BUSBAR-3407: An empty grant list on a role binding changed meaning — RETIRED"
description: "What Busbar error BUSBAR-3407 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3407
---

**Area:** Config (3xxx) · **Severity:** actionable · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code. Key access is deny by default: a key or role binding reaches only the kinds it is granted, and an empty or absent grant list grants nothing. The migration keeps each 1.5.5 grant list as written and writes `["*"]` where 1.5.5 had no list, so no binding changes reach.

## How to fix it

Nothing emits this code. See docs/migration-1.6.md.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
