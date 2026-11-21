---
title: "BUSBAR-4042: Operator token is shorter than 32 bytes — RETIRED"
description: "What Busbar error BUSBAR-4042 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4042
---

**Area:** Auth & identity (4xxx) · **Severity:** actionable · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code: in 1.6 config.yaml holds the operator token's SHA-256 (`settings: {sha256: ...}`), never the token, so busbar cannot see the token's length at boot or reload. Its entropy is still the only thing between an online guesser and the admin API.

## How to fix it

Nothing emits this code. Use at least 32 random bytes for the operator token (for example `openssl rand -hex 32`) and configure its SHA-256.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
