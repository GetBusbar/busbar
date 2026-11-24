---
title: "BUSBAR-8028: A plugin's rotated credential could not be applied"
description: "What Busbar error BUSBAR-8028 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-8028
---

**Area:** Governance & cost (8xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

busbar re-reads every secret reference a running plugin instance has resolved through its secret handles every 30 seconds (a value with a lease renews at its lease end instead). When the source answers different bytes (a rotated token file, for example a workload-identity token), the instance's next request takes the new value with no reload, and the value it replaced stays masked in its logs. This failed: the reference could not be re-read (cause unresolvable): a transient read failure, or the first not-found or permission-denied answer, which is not yet confirmed (a second such answer, one second later, drops the value and is BUSBAR-8027). The running instance keeps the value it holds and the change is retried on the next poll. Reported at most once a minute per instance and audited as plugin.credential.rotate, degraded (a first unconfirmed not-found or permission-denied answer is logged only, with no audit row); an applied change, and the first good poll after a failure, are audited as applied.

## How to fix it

Check the reference and the error field: the source (the file, the variable or the backend) could not be read. Fix it at the source. If the old material expires first, the plugin's own calls fail until the new material is read.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
