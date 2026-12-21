---
title: "BUSBAR-3144: A plaintext destination entry is not an exact host or IP — RETIRED"
description: "What Busbar error BUSBAR-3144 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3144
---

**Area:** Config (3xxx) · **Severity:** fatal · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code: `plaintext: true` on an `outbound.tls.destinations` entry is refused on every entry, an exact host or IP included, naming its replacement: the instance's `insecure_transport: { accept: plaintext, reason: "..." }`.

## How to fix it

Nothing emits this code. Remove `plaintext` from the destination entry and set `insecure_transport` on the instance that needs cleartext. See BUSBAR-3163.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
