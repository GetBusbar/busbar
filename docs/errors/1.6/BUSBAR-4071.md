---
title: "BUSBAR-4071: Hosted sign-in callback or credential form submission throttled: the source or the node spent its budget"
description: "What Busbar error BUSBAR-4071 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4071
---

**Area:** Auth & identity (4xxx) · **Severity:** benign_recurring · **Since:** 1.6.0

## What it means

One client source sent more sign-in callbacks in the minute than its per-source budget, replayed or mismatched ones included (for example one login cookie replayed for its whole life), or this node took as many callbacks in the minute as its callback ceiling allows (20 x per_source.max_submissions_per_minute, whatever their sources and also with the per-source limiter disabled; counted apart from sign-in begins, so a begin flood never refuses a callback). The callback is answered 429 with Retry-After before the state claim, the store or the plugin is reached. With the per-source limiter disabled the node ceiling is the only bound: one replayed login cookie can spend it, and honest sign-ins on this node are then refused with this code until the minute passes. The first refusal per source and minute is logged at warn; its audit row (`auth.login_throttled`) is written within the node's budget of 60 rejection rows a minute, and a row over that budget is counted in the `auth.login_throttled.suppressed` summary instead. The node ceiling's first refusal each minute is logged at warn and always audited, under source `node` and outside that budget. Later refusals in the minute log at debug. Credential form submissions take a node ceiling of their own at the same cap (limiter=credential_submit_ceiling, also with the per-source limiter disabled), counted apart from every begin and callback, and charged to its source's per-source budget before that ceiling is spent (so a source over its own budget never spends the node's): the next submission is answered 429 before its state claim, the store or the plugin is reached; its first refusal each minute is logged at warn and always audited, under source node and outside that budget.

## How to fix it

If one source is refused, it spent its own per-source budget: a replayed login cookie is charged to its source before the node ceiling is spent, so it cannot spend the node's; nothing to do for a single client. If every user arrives from one address (an ingress or load balancer), configure `client_address.trusted_proxies` so busbar sees the real client address. If honest sign-ins are refused by the node ceiling while `auth.login_limits.per_source` is disabled, enable it: the per-source limiter is the remedy, as it keeps one source (one replayed cookie) from spending the node's ceiling. If the node ceiling is reached with the per-source limiter on, the sign-ins come from many sources: spread them over more nodes, or block the sources upstream.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
