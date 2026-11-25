---
title: "BUSBAR-4069: Login plugin step dropped at core's deadline (sign-in refused, retryable)"
description: "What Busbar error BUSBAR-4069 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4069
---

**Area:** Auth & identity (4xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

A login plugin did not answer one login step (a begin, a callback or a credential check) within core's 30 s step deadline. Core drops the step, releases its offload permit so a wedged plugin cannot hold one for ever, and refuses the sign-in with a 503 the user may retry. The line names the method and the step.

## How to fix it

Investigate the login plugin: its directory bind or identity-provider round trip is hanging. Sign-ins through that method fail until it answers within the deadline.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
