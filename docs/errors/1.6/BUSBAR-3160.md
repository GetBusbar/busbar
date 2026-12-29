---
title: "BUSBAR-3160: A plugin instance would connect without TLS"
description: "What Busbar error BUSBAR-3160 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3160
---

**Area:** Config (3xxx) · **Severity:** fatal · **Since:** 1.6.0

## What it means

At `check`, a plugin instance declared an endpoint busbar would dial without TLS (a TCP, `http://` or unix-socket destination with no TLS) and the instance has no `insecure_transport` acceptance for it. Verified TLS is the default. Plaintext requires the instance's explicit acceptance even for loopback and unix sockets; `accept: unverified_tls` alone does not admit plaintext. The configuration is refused before any connection is opened.

## How to fix it

Turn on TLS for the connection and make the server's certificate verifiable (a CA under `outbound.tls.trust_anchors`, or a pin under `outbound.tls.destinations`); or, if verified TLS is not possible, add `insecure_transport: { accept: plaintext, reason: "<why this is acceptable>" }` to the instance's block.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
