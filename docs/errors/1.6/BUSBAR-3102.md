---
title: "BUSBAR-3102: A model definition is invalid — RETIRED"
description: "What Busbar error BUSBAR-3102 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3102
---

**Area:** Config (3xxx) · **Severity:** fatal · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Core no longer emits this code: it does not judge a model's values. The plane that owns the block refuses it (an unknown provider, a `default_max_tokens`, `max_concurrent` or `max_requests` of 0, an `attempt_timeout_ms` of 0 or above the 30-year ceiling, an empty `upstream_model`, or a `context_max` two pools declare differently) and names the model and the field in its own message.

## How to fix it

Fix the model field the owning plane's message names, then run `busbar --validate`.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
