---
title: "BUSBAR-2061: Captured audit facts kept as a bounded record (over the size limit or unserializable)"
description: "What Busbar error BUSBAR-2061 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-2061
---

**Area:** Audit chain (2xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

A running request's audit facts (its identity, operation class, origin, destination, rate card, policy epoch and hooks) are captured with its unit checkpoint when it opens and at each checkpoint, and are kept whole up to 1 MiB (1048576 bytes). Facts over that size, or facts busbar failed to serialize, are never dropped: the unit keeps a bounded record in their place, a JSON object with oversize (or unserializable) set to true, bytes (the full size of the facts; for unserializable facts, the bytes written before the failure) and sha256 (the lowercase hex SHA-256 of those same bytes). The request is never cut for it. Logged once per unit, with the fields unit, kind and bytes.

## How to fix it

Nothing is needed for the request, which runs as normal. If it recurs, find what makes the unit's facts large (very many or very long labels or hook facts) and reduce it. Report an unserializable case as a defect.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
