---
title: "BUSBAR-3165: A plugin instance runs with private_reach"
description: "What Busbar error BUSBAR-3165 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3165
---

**Area:** Config (3xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

An instance's `private_reach` lets its dials to the origins the line names reach a private or loopback address. Cloud-metadata addresses, obfuscated address encodings and every other origin stay refused, and each dial's resolved addresses are judged again, so a name that later resolves to a metadata address is still refused. The grant is recorded as a `config.private_reach_granted` audit row at every boot and kept reload, and each lifted dial is counted in `busbar_egress_private_reach_total`.

## How to fix it

Remove the instance's `private_reach` once it no longer needs to reach a private host.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
