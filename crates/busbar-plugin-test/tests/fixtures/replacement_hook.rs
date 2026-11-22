// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE REPLACEMENT HOOK: a second, distinct hook image for the admin hook-replacement test. The loader refuses
//! two images that state one manifest name (registry `conflicts()`), and a native manifest's name is the image's
//! stamp, so a replacement hook has to be an image stamped with a different name than the webrequest product.
//! It declares the notify point only and abstains from every call; its config is a string map, like the
//! webrequest hook's `url` setting.

use busbar_plugin_abi::fail::refused::R_CONFIG;
use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::hook::{self, Verdict};
use busbar_plugin_abi::host::Host;
use busbar_plugin_abi::need::ChainBytes;
use busbar_plugin_abi::plugin::{Describe, Endpoints, Open};
use busbar_plugin_abi::records::Out;
use busbar_plugin_abi::types::Bytes;
use busbar_plugin_abi::Hook;

/// The replacement hook.
pub struct ReplacementHook;

fn check_config(config: &[u8]) -> Result<(), Fail> {
    busbar_contract::json::parse::<std::collections::HashMap<String, String>>(config)
        .map(|_| ())
        .map_err(|_| Fail::refused_because(R_CONFIG, "config must be an object"))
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
        let mut points = [0u8; 8];
        points[..4].copy_from_slice(&(1u32 << hook::POINT_NOTIFY).to_le_bytes());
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

busbar_plugin_abi::plugin!(Hook, ReplacementHook, name: "replacement-hook");
