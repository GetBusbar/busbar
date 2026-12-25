---
title: "BUSBAR-6022: Plugin loaded under FIPS without verified FIPS compliance"
description: "What Busbar error BUSBAR-6022 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-6022
---

**Area:** Plugins (6xxx) · **Severity:** actionable · **Since:** 1.6.0

## What it means

The busbar engine is running with a FIPS-validated crypto backend and loaded a plugin classified as `known_non_fips` (a store or native plugin built with non-FIPS client authentication or cryptography) or `unverified` (a third-party plugin, unsigned artifact, or first-party release without a matching FIPS gate attestation). Under `plugins.trust.fips_strict: false` (a FIPS build defaults to `true` and refuses it), the engine loads the plugin with this compliance callout in boot logs, `--validate`, `/api/v1/admin/info`, `/api/v1/admin/plugins`, and a `plugin.fips.non_compliant` audit record so operators can review the boundary.

## How to fix it

If strict FIPS-only enforcement is required, set `plugins.trust.fips_strict: true` to refuse non-FIPS and unverified plugins, or replace the artifact with a FIPS-attested busbar release.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
