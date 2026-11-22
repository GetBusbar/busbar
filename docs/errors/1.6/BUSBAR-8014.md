---
title: "BUSBAR-8014: auth.chain is empty — OPEN RELAY (every request admitted unauthenticated)"
description: "What Busbar error BUSBAR-8014 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-8014
---

**Area:** Governance & cost (8xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

The auth chain admits callers that present no credential (`auth: { chain: [anonymous] }`, the operator's explicit open-relay acknowledgement), so every data-plane request is admitted unauthenticated — an OPEN RELAY forwarding anyone's traffic on your upstream credentials. Emitted at ERROR (not warn, which an error-only log filter would suppress) and unconditionally on stderr so the state cannot be masked by log configuration. A configuration with no `auth:` block is refused with this code instead of booting: busbar never runs an open relay by omission, and the 1.5.5 upgrade writes no `auth:` block for you (it reports the missing block as an action item with the same remedy). Acceptable only for local development.

## How to fix it

Add `auth: { chain: [anonymous] }` explicitly to run an open relay, naming under `auth.role_bindings.anonymous` what such a caller may reach (bannered at every boot and audited as `open_relay` in `node.boot`), or configure a chain (`auth: { chain: [keys] }` with virtual keys minted through the admin API, and/or an auth plugin) before exposing busbar to any untrusted network. This is the same open-relay condition as BUSBAR-4004, surfaced at boot.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
