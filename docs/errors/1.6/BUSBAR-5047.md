---
title: "BUSBAR-5047: An outbound TLS connection failed verification"
description: "What Busbar error BUSBAR-5047 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-5047
---

**Area:** Proxy & routing (5xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

The far end's certificate or key did not verify: unknown issuer, wrong host name, expired, or a key that is not the pinned one. Each refused handshake writes this line and exactly one durable `egress.tls_verification_failed` audit record, whose resource is `dest:<host:port>:trigger=<word>:matched=<entries>:anchors=<fingerprints>:suppressed=<n>`: the dialled host, the trigger (`pin_mismatch`, `name_mismatch`, `unknown_issuer` or `other`), the `outbound.tls.destinations` entries that matched (`-` for none), the fingerprints of the operator anchors in force (`roots` for none), and the repeats held since the previous record. The line carries the same fields and the reason (at most 256 characters, control and bidi characters escaped). Both are limited to one a minute per host and trigger, and every BUSBAR-5047 and BUSBAR-5051 record together to one budget of 1024 a minute; every repeat held is counted and stated on its host's next record as `suppressed=<n>`, and what no host's own record states (the count a host holds once its minute is over, or at shutdown, and the records the budget refused) is written in one `dest:*` summary record with `suppressed=<n>` and `over_budget=<n>`. Neither carries the certificate body, the peer's key or any part of the caller's request. A protocol fault, a dropped connection or an alert from the far end writes neither. Certificate verification is required by default. An instance may explicitly accept `unverified_tls` through a valid `insecure_transport` block (BUSBAR-3162 and BUSBAR-3163); that acceptance applies only to its own connections.

## How to fix it

List the CA that issued the server's certificate under `outbound.tls.destinations` for that host (or `trust_anchors` for a corporate root), fix the server's certificate, or update the pin.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
