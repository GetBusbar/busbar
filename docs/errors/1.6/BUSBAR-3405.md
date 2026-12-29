---
title: "BUSBAR-3405: Migration carried refresh_ttl over to verify_ttl, whose meaning differs — RETIRED"
description: "What Busbar error BUSBAR-3405 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3405
---

**Area:** Config (3xxx) · **Severity:** actionable · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code: the 1.6 migration in core does not rewrite a plane registration's `refresh_ttl` into `verify_ttl`. Those settings belong to the plane that owns the registration, which reports its own settings under its own `BUSBAR-<plugin>-NNNN` codes.

## How to fix it

Nothing emits this code. Set the owning plane's settings as its own documentation describes.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
