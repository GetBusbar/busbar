---
title: "BUSBAR-1058: node.id is not a node id (configuration refused)"
description: "What Busbar error BUSBAR-1058 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-1058
---

**Area:** Durability & write-through (1xxx) · **Severity:** fatal · **Since:** 1.6.0

## What it means

`node.id` names this node's stable identity, the one it keeps across restarts; the audit chain is named by the stable identity, so a restart continues it. It takes 1 to 63 characters of lowercase letters, digits and `-`, and starts and ends with a letter or a digit. The prefixes `node_` and `nid_` are reserved for the identities the engine generates (a boot's incarnation, a minted stable identity), so an operator id never reads as one, and `admin`, the closed audit chain a 1.5.5 store carried, is refused too. The configuration is refused at `--validate`, at startup and by the admin document edit; the message quotes the value and says which rule it breaks.

## How to fix it

Write node.id within the grammar, for example `node: { id: edge-1 }`, or remove it to keep the identity the node's data directory holds.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
