---
title: "BUSBAR-4033: Sign-in throttled (credential form or redirect start)"
description: "What Busbar error BUSBAR-4033 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4033
---

**Area:** Auth & identity (4xxx) · **Severity:** benign_recurring · **Since:** 1.6.0

## What it means

One client source (an IPv4 address, or an IPv6 /64 with /48 and /32 aggregates) spent its per-source budget inside the window: on the credential form, the failure ceiling or the submission rate (typically one client spraying many usernames); on a redirect sign-in start, the submissions a minute that starts share with credential form submissions. busbar answered 429 with Retry-After without calling the login plugin. The first refusal per source and window latches and is logged at warn; its audit row (`auth.login_throttled`) is written within the node's budget of 60 rejection rows a minute, and a row over that budget is counted in the `auth.login_throttled.suppressed` summary instead. Later refusals in the window log at debug.

## How to fix it

None for a single client. If every user arrives from one address (an ingress or load balancer), configure `client_address.trusted_proxies` so busbar sees the real client address.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
