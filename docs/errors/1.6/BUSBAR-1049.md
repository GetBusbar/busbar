---
title: "BUSBAR-1049: The node's persisted identity does not read (boot refuses to start)"
description: "What Busbar error BUSBAR-1049 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-1049
---

**Area:** Durability & write-through (1xxx) · **Severity:** fatal · **Since:** 1.6.0

## What it means

The node keeps its stable identity in the file `node-identity` in its data directory (`BUSBAR_DATA_DIR`), written at its first boot and read at every later one; the audit chain is named by the stable identity, so a restart continues it. The file exists but is not one this build wrote (wrong size, wrong header or a failed check), cannot be read, or could not be written at the first boot. Minting a new identity in its place would start a second chain for the same node and hide where the first one ended, so the boot REFUSES to start. The file is left as found.

## How to fix it

Restore the file from the node's backup and restart. If the node's identity is truly lost, delete the file to start this node as a new node: its earlier audit chain then ends where it ended and is not continued. A file that could not be written points at the data directory's permissions or disk. This is a deliberate boot refusal, not a crash.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
