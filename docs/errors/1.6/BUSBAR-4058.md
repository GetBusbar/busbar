---
title: "BUSBAR-4058: Delegated credential refused: no delegate signer"
description: "What Busbar error BUSBAR-4058 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4058
---

**Area:** Auth & identity (4xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

No `auth.signing_key` is configured, or the delegate keyset could not sign: the node holds no delegate keys, the keyset refused its claims, or the random source failed. The mint (`POST /auth/delegate`) or the revoke (`DELETE /auth/delegate/<id>`) is answered 503 and nothing is minted or revoked. Verifying a delegated token never reports this code: a token the verifier refuses is answered 401.

## How to fix it

Configure `auth.signing_key`. When it is configured and the refusal persists, the node cannot sign: retry, and check the host's entropy source if it recurs.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
