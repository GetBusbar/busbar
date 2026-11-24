---
title: "BUSBAR-8035: A run's stated usage was refused and nothing was billed by it"
description: "What Busbar error BUSBAR-8035 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-8035
---

**Area:** Governance & cost (8xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

A plane stated the usage of a run and busbar refused the statement, so nothing is billed by it. Either no billing binding exists for the run id (the run was not opened through this gateway), or the run already has a receipt and this statement is a different final (the digest of run id, class and count differs). Each refusal is counted and the log line names the run id and the plane.

## How to fix it

The log line names the run id and the plane. A single refusal needs no action. A repeated refusal means the plane reports a run it did not open, or states two different finals for one run: fix the plane.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
