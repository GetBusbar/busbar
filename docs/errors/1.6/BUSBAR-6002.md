---
title: "BUSBAR-6002: Plugin present but NOT loaded (skipped by trust policy)"
description: "What Busbar error BUSBAR-6002 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-6002
---

**Area:** Plugins (6xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

A plugin artifact is present in the plugins directory but was NOT loaded because the configured trust policy skipped it (unsigned, an untrusted publisher, or a failed signature/floor check), or because `plugins.trust.fips_strict: true` refused a non-FIPS or unattested artifact under a FIPS backend (reason codes `external_crypto` and `crypto_unattested`). By default a FIPS build runs with `fips_strict: true`, and unverified or known non-FIPS plugins are skipped here; when `fips_strict: false` is set, it admits the plugins `plugins.trust` permits and logs BUSBAR-6022 for any not verified as FIPS-compliant. Emitted once per skipped plugin at boot.

## How to fix it

If the plugin should load under standard trust rules, sign it with a trusted publisher key or add that publisher to `plugins.trust` (the log names the plugin, file, and reason). Under `fips_strict: true` (`external_crypto` or `crypto_unattested`), install busbar's FIPS-attested release of the plugin or set `plugins.trust.fips_strict: false` to load with BUSBAR-6022 compliance callouts. If the skip is intended, remove the artifact from the directory to silence the notice.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
