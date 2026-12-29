---
title: "BUSBAR-2049: The audit notary could not stamp a page (lines stay durable and linked)"
description: "What Busbar error BUSBAR-2049 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-2049
---

**Area:** Audit chain (2xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

The background audit notary signs the newest audit line fingerprint every audit.seal_every milliseconds, and that one stamp vouches for every line before it. It could not, and the field reason says why: its signer failed or timed out three times in a row or gave an invalid signature (reason=signer), or its signer thread exited (reason=signer_panic); the store refused or did not confirm the staged stamp, or the final page at shutdown was not staged (reason names the journal error); journal staging closed before the notary stopped (reason=closed); the journal failed for this process (reason names it), or the notary task itself stopped (reason=panic). At boot, the Bootstrap signer that signs restart pages, break notices and checkpoints exited or was not handed over (reason=bootstrap_signer_panic, live pages stay blocked), a restart page or break notice could not be signed (reason=signer), boot signing or its confirmation keeps failing (live pages stay blocked meanwhile), or this boot's original audit receipts could not be certified. The notary's cut of an Ephemeral journal (which drops rows its stamps already cover) was refused, keeps going undecided, or its task ended (reason=truncate): an undecided cut is re-driven, otherwise cuts stop for this process and the journal keeps its rows. Requests are not affected and every line is still durable and linked; only the stamp is missing. Stamping resumes on its own after a transient failure, with a capped backoff of up to one second, and an Info line follows the first success. If the notary stopped for good, the next busbar process on this host seals the unstamped tail after restart or records a chain break.

## How to fix it

Check the field reason. For signer: check the audit signing key or KMS secret plugin. For a journal error, closed or truncate: check the store health (truncate costs only space: the journal keeps rows it could have dropped). For panic, signer_panic or bootstrap_signer_panic: restart the process when convenient and report the log; until then lines are unstamped but durable.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
