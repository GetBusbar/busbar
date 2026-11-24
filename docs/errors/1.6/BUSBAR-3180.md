---
title: "BUSBAR-3180: Hosted login refused: auth.signing_key is unset"
description: "What Busbar error BUSBAR-3180 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3180
---

**Area:** Config (3xxx) · **Severity:** fatal · **Since:** 1.6.0

## What it means

A provider has a `browser_login` block, but `auth.signing_key` is unset or declared keyless. Hosted login keys its login cookie, the sealed plugin state and the attempt limiter from the signing key: without it every node would key them on its own, so a callback that lands on another node fails, and no self-serve key could be issued. The configuration is refused when it is built. The message names `identity-providers.<name>.browser_login`.

## How to fix it

Set `auth.signing_key` to the same secret on every node, or remove the provider's `browser_login` block.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
