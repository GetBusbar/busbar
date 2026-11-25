---
title: "BUSBAR-1059: node.id differs from the identity the data directory keeps (boot refuses to start)"
description: "What Busbar error BUSBAR-1059 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-1059
---

**Area:** Durability & write-through (1xxx) · **Severity:** fatal · **Since:** 1.6.0

## What it means

The node keeps its stable identity in the file `node-identity` in its data directory (`BUSBAR_DATA_DIR`): minted at its first boot, or the configured `node.id` when one was set then. This boot's `node.id` names a different identity than the kept one, either because the data directory belongs to another node or because `node.id` was changed between boots. Running under the configured id would start a second audit chain for this node, and rewriting the kept identity would hide where the first one ended, so the boot REFUSES to start. The configuration never wins over the kept identity and the file is left as found. The message names both identities.

## How to fix it

Remove node.id, or set it to the kept identity the message names, to boot as this node. If this data directory belongs to another node, point BUSBAR_DATA_DIR at the data directory of the node node.id names. To give the node a new identity on purpose, start it on a new data directory: its earlier audit chain then ends where it ended. This is a deliberate boot refusal, not a crash.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
