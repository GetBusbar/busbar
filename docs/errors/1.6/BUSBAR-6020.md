---
title: "BUSBAR-6020: A plugin's settled configuration names a host, port or origin the operator did not write"
description: "What Busbar error BUSBAR-6020 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-6020
---

**Area:** Plugins (6xxx) · **Severity:** fatal · **Since:** 1.6.0

## What it means

A plugin instance's open answered a settled configuration (the bag busbar writes back to config.yaml) that names a host, at the JSON pointer shown, which the instance's own settings do not write. The settled bag becomes the operator's bag on the next start, where a host it names grants the instance private reach, so a plugin could grant itself reach to an address the operator never chose. Nothing is written back and the instance does not open. A conversion may rewrite the operator's own host, for example join a host and a port setting into one URL; it may not introduce a host.

## How to fix it

Write the host the instance must reach in its own settings, or report the plugin to its author with the instance name and the pointer shown: its settled configuration introduced a host.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
