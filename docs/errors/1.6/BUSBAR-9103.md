---
title: "BUSBAR-9103: A command-line flag is missing its value — RETIRED"
description: "What Busbar error BUSBAR-9103 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-9103
---

**Area:** Boot & lifecycle (9xxx) · **Severity:** fatal · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code: a flag that takes a value and was given none (such as a trailing `--config`) is refused as BUSBAR-9102, whose text names the flags (`configuration path flags require explicit values`, `--log requires a filter value`).

## How to fix it

Nothing emits this code. See BUSBAR-9102.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
