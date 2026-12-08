---
title: "BUSBAR-4036: Client address unknown: one shared per-source login budget"
description: "What Busbar error BUSBAR-4036 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4036
---

**Area:** Auth & identity (4xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

busbar could not tell who sent a request: the server has no socket peer (an embedded server), a trusted proxy forwarded an unparseable hop, or a private or loopback peer sent `X-Forwarded-For` or `Forwarded` while `client_address.trusted_proxies` is empty, which means an ingress sits in front of busbar and every user would otherwise share one bucket. Every such sign-in request is judged in one shared per-source bucket (sign-in begins, callbacks and credential form submissions of every unknown client together), so behind an ingress all users share one budget; the per-account limiter still applies. An admin request from an unknown source is never counted or throttled by the admin door's per-source budget of refused admin credentials (`auth.login_limits.admin`), which judges known sources only. Warned once, then at debug.

## How to fix it

List the ingress or load balancer addresses in `client_address.trusted_proxies` (and set `client_address.header` if it sends `Forwarded`).

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
