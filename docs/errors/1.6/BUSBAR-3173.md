---
title: "BUSBAR-3173: A gate hook fails open under the default 1 ms deadline"
description: "What Busbar error BUSBAR-3173 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3173
---

**Area:** Config (3xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

A gate hook names no `on_error`, its prompt grant is not `rw`, and its `timeout_ms` is the 1 ms default (left out, or written as 1). It therefore runs under the defaults: a failure or a missed deadline lets the request through (`on_error: nothing`), and the deadline is 1 ms. A hook that does real work, or a host under load, misses a 1 ms deadline, so a slow security gate silently drops out and requests pass unchecked. The configuration is admitted and the defaults are unchanged; this is a warning, once per hook at boot and under `--validate`.

## How to fix it

On every gate that must not be skipped, set `on_error: reject` and a `timeout_ms` the hook can meet under load. Set `on_error: nothing` explicitly where letting the request through is the intent; the warning then stops.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
