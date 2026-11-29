---
title: "BUSBAR-3118: A rate card or fee is invalid"
description: "What Busbar error BUSBAR-3118 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3118
---

**Area:** Config (3xxx) · **Severity:** fatal · **Since:** 1.6.0

## Message

```text
BUSBAR-3118: <detail>. See https://getbusbar.com/docs/1.6/errors/BUSBAR-3118
```

## What it means

A rate card or fee cannot be priced as written: a rate that is negative, not finite or implausibly large, a unit or class the plane does not declare or count, a reserved class priced by name, a rate card entry for a lane that is not defined, a configured lane that a present rate card has no entry for, or a negative per-request fee.

## How to fix it

Fix the named entry: price only the units and classes the plane declares, give every configured lane an entry when a rate card is present (a declared class an entry leaves out is recorded and billed nothing; 0 states it free on purpose), keep rates finite and non-negative, and name only defined lanes.

## Example

```text
rate_card:
  undefined-lane: { units: { <unit>: "1.25" } }   # no such member
```

Busbar reports:

```text
BUSBAR-3118: rate_card names <member noun> 'undefined-lane', which is not defined under <members key>:. See https://getbusbar.com/docs/1.6/errors/BUSBAR-3118
```

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
