---
title: "BUSBAR-8039: A recoverable credential stored in the clear was refused (the node's boot re-sealed every legacy row)"
description: "What Busbar error BUSBAR-8039 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-8039
---

**Area:** Governance & cost (8xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

A node with auth.signing_key configured re-seals, at boot, every recoverable credential (a signed-request secret) stored in the clear as v1:plain. Once that boot pass has completed, every legacy row it could re-seal is sealed, so a v1:plain row the node reads afterwards was not there when the pass ran: it is refused and never used, so requests signed with it are refused, and a later re-wrap pass does not re-seal it. Accepting it would let anyone who can write to the store plant a credential the node then honours. Every refusal is counted (busbar_credential_at_rest_plain_refused_total); the line names the credential id and kind, once per credential. The decision is made once, at boot: a node whose boot pass did not complete (BUSBAR-8024) reads such a row as before until its next boot, and a node with no auth.signing_key keeps plain as its form.

## How to fix it

Treat the row as written by someone with write access to the store: find who wrote it, then revoke the credential and mint a new one. Nothing needs configuring: the refusal is intended.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
