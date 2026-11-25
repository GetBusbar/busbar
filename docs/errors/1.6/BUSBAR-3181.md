---
title: "BUSBAR-3181: A credential carrier is named as the proof-of-possession field"
description: "What Busbar error BUSBAR-3181 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3181
---

**Area:** Config (3xxx) · **Severity:** fatal · **Since:** 1.6.0

## Message

```text
BUSBAR-3181: <at> names `<carrier>`, the field a proof of possession is carried in; a proof is not a credential, so remove it from the carriers. See https://getbusbar.com/docs/1.6/errors/BUSBAR-3181
```

## What it means

A data chain would read a credential from the head field that carries a proof of possession (`DPoP`, RFC 9449): the `keys` entry's `settings.carriers` names it, or a chain member declares it as a credential header (declared as the member's proof carrier it is legal). A proof is not a credential, and a proof field read as a credential could never be judged, so every request carrying one would be refused. The configuration is refused where it is applied rather than refusing those requests one by one.

## How to fix it

Remove the proof field from the `keys` entry's `settings.carriers`, or use a chain member that reads its credential from another header.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
