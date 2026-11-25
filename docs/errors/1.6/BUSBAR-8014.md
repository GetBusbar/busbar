---
title: "BUSBAR-8014: auth.chain is empty — OPEN RELAY (every request admitted unauthenticated)"
description: "What Busbar error BUSBAR-8014 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-8014
---

**Area:** Governance & cost (8xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

The auth chain admits callers that present no credential (`auth: { chain: [anonymous] }`, the operator's explicit open-relay acknowledgement), so every data-plane request is admitted unauthenticated — an OPEN RELAY forwarding anyone's traffic on your upstream credentials. That line is emitted at ERROR (not warn, which an error-only log filter would suppress) and unconditionally on stderr so the state cannot be masked by log configuration. When `auth.role_bindings.anonymous` also holds `allow_caller_credential` (the 1.5.5 passthrough recipe the upgrade carries over), a second line under this code, at WARN and on stderr, says that any caller that can reach the listener may send its own upstream key through a passthrough member set, unidentified; it is said at every boot and on every configuration apply whose configuration holds that grant. A configuration with no `auth:` block is refused with this code instead of booting: busbar never runs an open relay by omission, and the 1.5.5 upgrade writes no `auth:` block for you (it reports the missing block as an action item with the same remedy). Acceptable only for local development.

## How to fix it

Add `auth: { chain: [anonymous] }` explicitly to run an open relay, naming under `auth.role_bindings.anonymous` what such a caller may reach (bannered at every boot and audited as `open_relay` in `node.boot`), or configure a chain (`auth: { chain: [keys] }` with virtual keys minted through the admin API, and/or an auth plugin) before exposing busbar to any untrusted network. This is the same open-relay condition as BUSBAR-4004, surfaced at boot. To let only identified callers bring their own provider key, remove `allow_caller_credential` from `anonymous` and grant it on their role binding or on their key (`allow_caller_credential` on `POST /keys` or `PATCH /keys/{id}`).

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
