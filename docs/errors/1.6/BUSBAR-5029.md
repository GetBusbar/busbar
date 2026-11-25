---
title: "BUSBAR-5029: Usage tap: read_response failed to decode a same-protocol 2xx body — RETIRED"
description: "What Busbar error BUSBAR-5029 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-5029
---

**Area:** Proxy & routing (5xxx) · **Severity:** benign_recurring · **Since:** 1.6.0

> **Retired.** Busbar no longer reports this code. The page stays so an old log line still resolves; the code is never reused.

## What it means

RETIRED. Nothing emits this code: busbar reads no response body itself. The plane serving the request reads its own usage; usage it could not read it states as unread, and busbar audits the unit `plane-usage-unread` (BUSBAR-5046) and bills only the usage the plane stated.

## How to fix it

Nothing emits this code. See BUSBAR-5046 and the plane's own log lines.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
