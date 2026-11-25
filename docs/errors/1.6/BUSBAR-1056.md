---
title: "BUSBAR-1056: Another live process already runs as this node (boot refuses to start)"
description: "What Busbar error BUSBAR-1056 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-1056
---

**Area:** Durability & write-through (1xxx) · **Severity:** fatal · **Since:** 1.6.0

## What it means

At boot each process claims its stable node identity in the Store, in the same commit that allocates its incarnation. The claim is held by another incarnation of the same identity that has not stopped and whose lease is unexpired: two processes are running as one node, which would fork its audit chain, so this boot REFUSES to start. The usual cause is a copied data directory (`BUSBAR_DATA_DIR`), such as a cloned volume or image that carries the `node-identity` file. A process of this node that crashed holds its claim until its lease runs out (9 seconds). The claim is also held by every lease renewal: a running process that stalled past its lease while another incarnation claimed its identity finds this at its next renewal and stops as fenced with this code.

## How to fix it

Give every node its own data directory: on a cloned volume, delete the copied `node-identity` file so this node mints its own identity. If the previous process of this node has just crashed, restart after its lease runs out. This is a deliberate boot refusal, not a crash.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
