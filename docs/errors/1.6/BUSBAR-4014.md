---
title: "BUSBAR-4014: Minted egress credential contains invalid header bytes (auth header omitted) — RETIRED"
description: "What Busbar error BUSBAR-4014 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4014
---

**Area:** Auth & identity (4xxx) · **Severity:** actionable · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code: a minted egress credential comes from the credential-minting auth plugin, which reports a minted token with bytes invalid in a header value under its own `BUSBAR-<plugin>-NNNN` code.

## How to fix it

Nothing emits this code. Look up the plugin code in the log line on the plugin's own diagnostics page.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
