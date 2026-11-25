---
title: "BUSBAR-4070: Hosted sign-in begin throttled: the node's begin ceiling is spent"
description: "What Busbar error BUSBAR-4070 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4070
---

**Area:** Auth & identity (4xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

This node started as many redirect sign-ins in the current minute as its begin ceiling allows, whatever their sources, so the next begin is answered 429 with Retry-After before any plugin call. Each begin takes a login offload permit and a plugin call, so the ceiling keeps a flood from unknown or many sources from starving sign-ins. The first refusal per minute (each ceiling its own) is logged at warn and always audited, under source node and outside the node's budgets of login audit rows; later ones log at debug. Credential sign-in begins take a node ceiling of their own at the same cap (limiter=credential_begin_ceiling, also with the per-source limiter disabled), counted apart from the redirect begins and callbacks, before the begin step.

## How to fix it

If the traffic is real, spread sign-ins over more nodes; if it is a flood, block its sources upstream. Configure `client_address.trusted_proxies` so per-source limits see real client addresses.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
