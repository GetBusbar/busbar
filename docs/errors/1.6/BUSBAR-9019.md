---
title: "BUSBAR-9019: Shutdown drain incomplete (the writer was not retired; exit 75 or 70)"
description: "What Busbar error BUSBAR-9019 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-9019
---

**Area:** Boot & lifecycle (9xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

The process stopped serving but its shutdown drain did not finish, and the line ends with the reason. The exit status is 75 when only the audit tail (audit rows, plane audit rows, the audit journal) was not all written, and 70 when completed spend may not be saved. Nothing in flight was cancelled. The writer stays open until its lease lapses and the next start closes it.

## How to fix it

Read the reason at the end of the line and check the store's health and latency. After a 70 exit, compare the last requests' spend with the providers' own usage and correct what is missing through the audited admin correction path once the store is back.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
