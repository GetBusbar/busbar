// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE REPLACEMENT HOOK: a second hook image of the SDK test kit, distinct from every product hook, so a test
//! on the real binary can replace a live hook's module with another dropped-in hook (P095-25: the admin
//! `PUT /hooks/{name}` module swap). Two archives of one image are one plugin claimed twice (the loader
//! refuses the second), so the swap needs an image of its own. It takes the same path as any dropped-in hook
//! and is absent from every release build (never a row of `dist/default/Cargo.toml`; `busbar-ci-checks test-libs`
//! builds it for the distribution's tests, which stage it signed under the fixture publisher).
//!
//! - Module word `replacement-hook` (its alias, the image's one former name).
//! - It declares the three decision points and answers ABSTAIN at every one: it dials nothing, reads no
//!   prompt and changes no decision.
//! - Its settings are an object of strings; `check` refuses anything else.

#![forbid(unsafe_code)]

use busbar_plugin_sdk::fail::refused::R_CONFIG;
use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::hook::{self, Verdict};
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::need::ChainBytes;
use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
use busbar_plugin_sdk::records::{Out, Writer as _};
use busbar_plugin_sdk::types::Bytes;
use busbar_plugin_sdk::Hook;

/// The replacement hook.
pub struct ReplacementHook;

fn check_config(config: &[u8]) -> Result<(), Fail> {
    busbar_plugin_sdk::json::parse::<std::collections::HashMap<String, String>>(config)
        .map(|_| ())
        .map_err(|_| Fail::refused_because(R_CONFIG, "config must be an object of strings"))
}

impl Open for ReplacementHook {
    async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        config.with(check_config)?;
        Ok(ReplacementHook)
    }

    fn check(_h: &Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        check_config(config)
    }

    fn describe(d: &mut Describe<'_>) {
        // Points { mask, _r }: the three decision points, little-endian, eight bytes.
        let mask: u32 =
            (1 << hook::POINT_ROUTE) | (1 << hook::POINT_REWRITE) | (1 << hook::POINT_NOTIFY);
        let mut points = [0u8; 8];
        points[..4].copy_from_slice(&mask.to_le_bytes());
        d.schema(r#"{"type":"object"}"#);
        d.methods(hook::M_ON);
        d.item(hook::tag::D_POINTS, &points);
    }
}

impl Hook for ReplacementHook {
    fn on(&self, _h: &Host, _point: u32, _view: Bytes<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
        out.put_pod(
            hook::tag::VERDICT,
            &Verdict {
                verb: hook::VERB_ABSTAIN,
                reject_status: 0,
            },
        )
        .map_err(Fail::from)
    }
}

busbar_plugin_sdk::plugin!(Hook, ReplacementHook, former_names: "replacement-hook", name: "replacement-hook-fixture");
busbar_plugin_sdk::export!(PLUGIN);
