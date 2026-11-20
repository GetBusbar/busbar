---
title: "BUSBAR-4015: Credential source returned a 200 with an empty credential"
description: "What Busbar error BUSBAR-4015 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4015
---

**Area:** Auth & identity (4xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

The upstream credential source answered 200 but with an EMPTY credential. busbar treats it as a (retryable) mint failure rather than storing it, because an empty credential collides with the pre-first-mint sentinel and would wedge the lane permanently. It retries on the refresh cadence.

## How to fix it

Investigate the credential source configuration — a 200 with no credential usually means a misconfigured client, scope, or audience. Egress to that upstream 401s until a non-empty credential is minted.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
