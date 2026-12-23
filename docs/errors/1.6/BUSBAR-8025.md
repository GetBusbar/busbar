---
title: "BUSBAR-8025: A recoverable credential written before 1.6.0 is stored in the clear"
description: "What Busbar error BUSBAR-8025 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-8025
---

**Area:** Governance & cost (8xxx) · **Severity:** actionable · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code: the conversion of a 1.5.5 store seals the recoverable credentials it holds, so none stays in the v1:plain form.

## How to fix it

Nothing emits this code. Set auth.signing_key before the conversion.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
