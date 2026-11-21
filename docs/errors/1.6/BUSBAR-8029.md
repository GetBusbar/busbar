---
title: "BUSBAR-8029: A plugin instance's scheduled tick failed — RETIRED"
description: "What Busbar error BUSBAR-8029 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-8029
---

**Area:** Governance & cost (8xxx) · **Severity:** actionable · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code: busbar drives no scheduled tick for a secret or auth plugin instance, so there is no tick that can fail and be retried. A plugin that refreshes its own credential reports its failures in its own log lines, under its own `BUSBAR-<plugin>-NNNN` codes.

## How to fix it

Nothing emits this code. Check the plugin's own log lines for the instance named.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
