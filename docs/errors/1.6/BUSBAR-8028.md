---
title: "BUSBAR-8028: A plugin's rotated credential could not be applied — RETIRED"
description: "What Busbar error BUSBAR-8028 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-8028
---

**Area:** Governance & cost (8xxx) · **Severity:** actionable · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code: busbar does not poll the secret references a secret or auth plugin instance was opened with, so there is no in-place rotation that can fail. A changed reference takes effect when the configuration is reloaded or busbar restarts; a plugin that refreshes its own credential reports its failures under its own `BUSBAR-<plugin>-NNNN` codes.

## How to fix it

Nothing emits this code.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
