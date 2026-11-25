---
title: "BUSBAR-7114: A plane instance is past its JUDGE lookup rate (lookups past it are refused)"
description: "What Busbar error BUSBAR-7114 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-7114
---

**Area:** Plane protocols (7xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

A plane instance asked core to judge destinations that need a name lookup (the JUDGE intent with `JUDGE_RESOLVE`) faster than its allowance: 64 lookups a second per plane instance, in bursts of 128. The lookup is not made: core answers `DEST_UNRESOLVABLE`, counts the refusal, audits it as `plane_judge_rate_limited` at most once a minute per plane instance (the row names the instance and states the refusals held since the last row, never the destination), and the plane's other work is unaffected. A judgement the name alone decides needs no lookup and costs none of the allowance. This bound sits on top of the limit on lookups in flight at once. busbar logs this once per process; later refusals log at debug.

## How to fix it

Fix the plane to judge fewer names, or to remember an answer instead of asking again for the same destination. A plane that stays inside 64 lookups a second never sees this.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
