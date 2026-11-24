---
title: "BUSBAR-7115: A plane stated a word the plugin interface retired (its answer is refused)"
description: "What Busbar error BUSBAR-7115 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-7115
---

**Area:** Plane protocols (7xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

A plane answer stated a record number or a value the plugin interface retired in 1.6.0 (the host-signing intent and its answer, the usage-observation intents and their answers, or a usage source estimated or floor). A retired number is never read as what it once meant: the answer is refused as a plane fault, the plane sees only that generic fault, and nothing in the answer takes effect. busbar logs this code with the instance name and the retired word (never the answer's bytes) on the first refusal and on each power of two after it, with the running count.

## How to fix it

Rebuild the plane against this release's plugin interface. A plane that signed with the host key, kept usage-observation custody or stated estimated or floor usage now states usage it read (reported), marks usage it could not read with the usage-unread record, and states a long run's final usage once with the run-usage record.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
