---
title: "BUSBAR-7117: A plane's final-usage statement for a run was refused (nothing is billed for it)"
description: "What Busbar error BUSBAR-7117 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-7117
---

**Area:** Plane protocols (7xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

A plane stated a run's final usage (RUN_USAGE) and core did not take it. Every refusal is one outcome, whatever the cause: the run was opened by another principal (or the request has none), its final usage was stated before, or it has expired. Nothing is billed for it, and the plane is told nothing of which. A run this node does not hold, because it restarted or another instance opened it, is not refused: its usage is billed once, to the caller whose request states it. busbar counts each refused statement per plane instance and logs this code with the instance name at most once a minute per instance, with the count of statements it held; the log never carries the run text.

## How to fix it

None if it is rare. A plane states a run's final usage once, with the reference its own WORK_OPEN answered, on a request whose caller is the principal that opened the run, while the run is live. Repeated refusals mean the plane states runs for the wrong caller, states them twice, or states them after they expired: check the plane's run bookkeeping.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
