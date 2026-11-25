---
title: "BUSBAR-4073: The key a caller brought on its passthrough carrier was refused"
description: "What Busbar error BUSBAR-4073 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4073
---

**Area:** Auth & identity (4xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

A request was routed to a member set whose members are `upstream_credentials: passthrough` (the caller brings its own upstream key), and the key the caller presented on the carrier assembly fixed for it was refused, by the upstream (401 or 403) or by the member's outbound auth. The upstream's own answer is not relayed: the request is answered 401 (`the credential was not accepted`), naming the carrier and never the key, with no Retry-After, and nothing is charged to the member. The walk ends at that member: no other member of the set is tried with the same key. Each refusal is counted (`busbar_caller_credential_refused_total`, cause `refused`) and audited (`egress.caller_credential_refused`, under the caller's verified principal) at most once per member set per minute, with that set's repeats counted.

## How to fix it

Have the caller present a valid key for the member's provider on the named carrier. The key is the caller's own: no Busbar setting makes a refused key valid.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
