---
title: "BUSBAR-4045: Credential sign-in throttled: the account's failure ceiling is reached"
description: "What Busbar error BUSBAR-4045 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4045
---

**Area:** Auth & identity (4xxx) · **Severity:** benign_recurring · **Since:** 1.6.0

## What it means

A hosted credential sign-in (`POST /auth/token` with a login cookie) named an account that already has `max_failures` failed attempts inside its failure window, counted fleet-wide in the core store and keyed on an HMAC of the normalised account name (never the name). busbar answered 429 "Too many sign-in attempts" with Retry-After and did NOT call the login plugin, so the directory saw no bind. The first refusal per account and window latches and is logged at warn; its audit row (`auth.login_throttled`) is always written, once per account and window, and spends none of the node's budget of 60 rejection rows a minute; when the node's audit latch table is full, each such refusal is logged at warn and its row is written without a latch (so either may repeat within the window), still spending none of that budget, so no number of other accounts' lockouts hides it (their number is bounded by the node's credential submission ceiling). Later refusals in the window log at debug.

## How to fix it

None for a single burst: it expires on its own. Repeated refusals for one account are a targeted attack or a user who forgot a password: see BUSBAR-4041. Keep `browser_login.max_failures` x ceil(directory reset window / failure window) below the directory's lockout threshold.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
