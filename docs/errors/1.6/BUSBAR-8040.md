---
title: "BUSBAR-8040: auth.signing_key cannot be removed or replaced while state is sealed under it (refused)"
description: "What Busbar error BUSBAR-8040 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-8040
---

**Area:** Governance & cost (8xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

A configuration (a reload, an admin apply, or a boot) removes auth.signing_key, or replaces it without naming the old key as previous, while the store records that the key in use was installed for sealing (from then on recoverable credentials and the other rows core seals may rest under the at-rest key derived from it). Applying it could leave that state unopenable, so it is refused: on a reload or an admin apply the running configuration and its keys are unchanged, and at boot the node refuses to start rather than serving requests that would each fail. A reload or an apply is judged by whether the recoverable credentials in the key table still open. A boot is judged by one marker row the store keeps, and only when no signing key is configured. The deployment keyset row and the issuer's kept signing key are judged at boot only. Audit cursors alone never cause it.

## How to fix it

Rotate instead of removing or replacing: set the new key as auth.signing_key and list the old key first in auth.signing_keys_verify_only, apply it, restart each node on it (that boot seals the deployment keyset row again), mint or change one key (that seals the recoverable credentials again), then remove the old key from auth.signing_keys_verify_only. A store whose state was sealed under a key keeps needing a signing key: it cannot go back to running with none. A lost key has no bypass: state sealed under a lost key cannot be recovered. The node boots again only with that key restored (as auth.signing_key, or first in auth.signing_keys_verify_only to rotate away from it), or over a store that holds no sealed state, which in 1.6.0 means a new, empty store: everything the old store kept starts over. There is no supported way to remove only the sealed rows from a store.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
