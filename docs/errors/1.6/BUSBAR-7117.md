---
title: "BUSBAR-7117: A plane's final-usage statement for a run was refused (nothing is billed for it)"
description: "What Busbar error BUSBAR-7117 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-7117
---

**Area:** Plane protocols (7xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

A plane stated a run's final usage (RUN_USAGE) and core did not take it. Every miss is one outcome, whatever the cause: the request has no verified principal (anonymous, delegated or none), the run is unknown, belongs to another instance or another principal, is settled or has expired, or the build does not take run statements at all. Nothing is billed, settled or written for it, and the plane is told nothing of which. busbar counts each refused statement per plane instance and logs this code with the instance name at most once a minute per instance, with the count of statements it held; the log never carries the run text.

## How to fix it

None if it is rare. A plane states a run's final usage once, with the reference its own WORK_OPEN answered, on a request whose caller is the principal that opened the run, while the run is live. Repeated refusals mean the plane states runs it did not open, states them for the wrong caller or twice, or states them after they settled: check the plane's run bookkeeping. On a build that does not take run statements, every one is refused by design.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
