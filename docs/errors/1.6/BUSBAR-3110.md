---
title: "BUSBAR-3110: A member set's circuit-breaker settings are invalid"
description: "What Busbar error BUSBAR-3110 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3110
---

**Area:** Config (3xxx) · **Severity:** fatal · **Since:** 1.6.0

## Message

```text
BUSBAR-3110: <detail>. See https://getbusbar.com/docs/1.6/errors/BUSBAR-3110
```

## What it means

A `breaker:` value is out of range: a cooldown of 0 (which re-admits a tripped backend at once), `max_cooldown_secs` below `base_cooldown_secs`, a trip `min_requests`, `window_secs` or `consecutive_n` of 0, or an error-rate `threshold` outside (0.0, 1.0]. A plugin instance's `plugins.breakers.<instance>` block is judged by the same rules, merged over its kind's default, with `max_cooldown_secs` at most 3600; the block is also refused when it names no configured plugin instance, or a name configured under two kinds.

## How to fix it

Fix the field the message names under `<root term>.<set>.breaker:` or `plugins.breakers.<instance>:` (or name a configured instance); docs/circuit-breaker.md gives every default.

## Example

```text
<root term>:
  default:
    members: [first]
    breaker: { base_cooldown_secs: 0 }
```

Busbar reports:

```text
BUSBAR-3110: <set noun> 'default' breaker base_cooldown_secs must be >= 1 (got 0); a zero cooldown re-admits a tripped backend immediately, defeating the breaker's back-off. See https://getbusbar.com/docs/1.6/errors/BUSBAR-3110
```

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
