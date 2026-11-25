---
title: "BUSBAR-8035: A run's stated usage was refused and nothing was billed by it"
description: "What Busbar error BUSBAR-8035 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-8035
---

**Area:** Governance & cost (8xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

A run's stated usage, binding or close was refused and nothing was billed by it. The cause is one of: no billing binding for the run id (Unbound: the run was not opened through this gateway, or its binding is gone); a second binding naming another payer (Rebound); a different final for a run that already has a receipt (Restated: the digest of run id, class and count differs); a final that arrived after the run was closed unread at its ceiling and the 10-minute margin (a late final); a final its binding cannot bill (Unstatable: another payer, a payer bucket with no window, or no pricing version); a stored run row that does not decode (Corrupt); or a run row the money candidate refused alone (Unwritable). Each refusal is counted, and the log line names the run instance and reference and the cause.

## How to fix it

The log line names the run (instance and reference) and the cause. A single Unbound, Rebound or Restated refusal needs no action; a repeated one means the plane reports a run it did not open, or states two different finals for one run: fix the plane. Unstatable or Corrupt means the payer or the stored row needs inspection. Unwritable and a late final are bills not written for a run already served: the line carries the cells, the deltas and the pricing version; enter them as a usage correction. Run receipts a terminal money writer still holds at shutdown are reported as BUSBAR-8036, not here.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
