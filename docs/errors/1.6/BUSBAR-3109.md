---
title: "BUSBAR-3109: Member sets' on_exhausted fallbacks form a cycle"
description: "What Busbar error BUSBAR-3109 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3109
---

**Area:** Config (3xxx) · **Severity:** fatal · **Since:** 1.6.0

## Message

```text
BUSBAR-3109: <detail>. See https://getbusbar.com/docs/1.6/errors/BUSBAR-3109
```

## What it means

Following the `on_exhausted` fallback from member set to member set leads back to a set already visited. The runtime loop guard would cut the ring on re-entry, so every set in it 503s instead of degrading.

## How to fix it

Break the cycle the message prints: point one member set at a set outside the ring, or remove its `on_exhausted`.

## Example

```text
<root term>:
  a: { members: [m1], on_exhausted: { fallback_<set noun>: b } }
  b: { members: [m2], on_exhausted: { fallback_<set noun>: a } }
```

Busbar reports:

```text
BUSBAR-3109: fallback_<set noun> cycle detected: a -> b -> a; on_exhausted fallback chains must not loop — the runtime loop guard terminates a cycle on re-entry, so every <set noun> in the ring 503s instead of degrading. Break the cycle (point one <set noun> at a non-looping <set noun> or remove its on_exhausted). See https://getbusbar.com/docs/1.6/errors/BUSBAR-3109
```

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
