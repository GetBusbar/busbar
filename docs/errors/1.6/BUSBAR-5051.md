---
title: "BUSBAR-5051: An outbound dial was refused"
description: "What Busbar error BUSBAR-5051 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-5051
---

**Area:** Proxy & routing (5xxx) · **Severity:** benign_recurring · **Since:** 1.6.0

## What it means

busbar refused an outbound connection: the destination guard refused the host or an address it answered, plaintext was not admitted to it (verdict `plaintext`: not covered by the instance's `insecure_transport: { accept: plaintext }`, even on loopback), or no trust anchor applies (BUSBAR-3140). The line carries the verdict, the class, the host, the owning plugin and need; the line and its `egress.dial_refused` audit record (`dest:<host>:<reason>:suppressed=<n>`) are written at most once a minute per host and reason, within one budget of 1024 BUSBAR-5047 and BUSBAR-5051 records a minute; every repeat held in between is counted and stated on the next as `suppressed=<n>`, and what no host's own record states (the count a host holds once its minute is over, or at shutdown, and the records the budget refused) is written in one `dest:*` summary record with `suppressed=<n>` and `over_budget=<n>`.

## How to fix it

For a private registration target, set allow_private on that declared registration. For a provider on a private or loopback address, set the provider's allow_private: true in config.yaml (writing its base_url is not consent). For a plugin instance (an identity provider, secrets service, store, exporter or hook), list the origin it dials in that instance's private_reach: https://host[:port], http:// on loopback only, or tcp://host:port for a database or directory. Use TLS and configure its CA under outbound.tls when needed; metadata and strict OPEN_WEB checks remain enforced.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
