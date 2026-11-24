---
title: "BUSBAR-4072: A provider-less self-serve key was adopted by the first provider to sign its subject in"
description: "What Busbar error BUSBAR-4072 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-4072
---

**Area:** Auth & identity (4xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

A self-serve key carried from 1.5.5 names no identity provider when the 1.5.5 configuration named more than one provider able to mint self keys, because the upgrade cannot tell whose the key was. The first token exchange for the key's subject adopted the key for the identity provider that verified the caller; from then on every other provider is refused for that subject (BUSBAR-4043). The adoption is recorded in the admin audit log as `self_serve.adopt` / `applied` on `subject:<subject>#provider:<provider>`, and this line names the subject and the provider, never the key. It is logged once per adoption.

## How to fix it

Nothing, if the provider is the one that subject signed in through on 1.5.5. Otherwise the subject text was claimed by another provider's identity: DELETE /api/v1/admin/keys/{id} for that key, and the subject's next sign-in issues a new key through the right provider. A configuration that names one self-minting provider before the upgrade has that provider stamped on every carried key, so no key is adopted.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
