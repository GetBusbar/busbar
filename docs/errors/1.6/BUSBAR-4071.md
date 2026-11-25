---
title: "BUSBAR-4071: A caller brought no upstream key on its passthrough carrier"
description: "What Busbar error BUSBAR-4071 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4071
---

**Area:** Auth & identity (4xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

A request was routed to a member set whose members are `upstream_credentials: passthrough` (the caller brings its own upstream key), but the head held no key on the carrier assembly fixed for it (absent or empty). An empty key is never sent: the request is answered 401 (`authentication required`), naming the carrier, with no Retry-After, and nothing is charged to the member. Each refusal is counted (`busbar_caller_credential_refused_total`, cause `absent`) and audited (`egress.caller_credential_refused`, under the caller's verified principal) at most once per member set per minute, with that set's repeats counted.

## How to fix it

Have the caller present its own provider key on the named carrier (`busbar --validate` prints the carrier each passthrough member reads), or use `upstream_credentials: own`.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
