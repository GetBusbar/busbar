---
title: "BUSBAR-4071: Hosted sign-in callback throttled: the client's source spent its budget"
description: "What Busbar error BUSBAR-4071 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4071
---

**Area:** Auth & identity (4xxx) · **Severity:** benign_recurring · **Since:** 1.6.0

## What it means

One client source sent more sign-in callbacks in the minute than its per-source budget, replayed or mismatched ones included (for example one login cookie replayed for its whole life). The callback is answered 429 with Retry-After before the state claim, the store or the plugin is reached. The first refusal per source and minute is logged at warn and audited; later ones log at debug.

## How to fix it

None for a single client. If every user arrives from one address (an ingress or load balancer), configure `client_address.trusted_proxies` so busbar sees the real client address.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
