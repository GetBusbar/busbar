---
title: "BUSBAR-4016: Credential mint (refresh) failed; retrying"
description: "What Busbar error BUSBAR-4016 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4016
---

**Area:** Auth & identity (4xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

The background credential refresh failed to mint a new credential. busbar keeps serving the current credential and retries soon; if retries keep failing past expiry, egress requests carry a stale/empty credential and the upstream 401s. Fires on the refresh cadence, not per request.

## How to fix it

Investigate the credential source — a transient outage self-heals on the next retry; sustained failures mean a credential/endpoint/network problem that will 401 egress once the current credential expires.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
