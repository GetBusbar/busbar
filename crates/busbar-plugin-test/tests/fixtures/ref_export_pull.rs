// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE REFERENCE PULL EXPORT: the smallest metrics sink the engine's pull path needs. It declares the metrics stream,
//! the host recorder (`D_RECORDER`; its two numbers come from the instance's marked public settings, as a sink's
//! schema states them), two pull scopes (`/metrics`, `/metrics/hooks`), and that it runs as ONE instance. `render`
//! answers a fixed text body for either scope, so the engine's route mounting, recorder grant, one-instance rule and
//! route-table lifecycle are proved without naming any product sink. It has no push stream and no state.

use busbar_contract::json::JsonValueTrait as _;
use busbar_plugin_sdk::export::{tag, M_RENDER, SCOPE_HOOKS, SCOPE_METRICS, STREAM_METRICS};
use busbar_plugin_sdk::fail::refused::R_CONFIG;
use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::need::ChainBytes;
use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
use busbar_plugin_sdk::records::{Out, Writer};
use busbar_plugin_sdk::types::Bytes;
use busbar_plugin_sdk::Export;

/// The settings schema: the two recorder settings, marked as a recorder sink's schema marks them.
const SETTINGS_SCHEMA: &str = r#"{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["buffer_seconds"],
  "properties": {
    "buffer_seconds": {
      "type": "integer",
      "minimum": 1,
      "maximum": 18446744073709551615,
      "x-busbar-public": true,
      "x-busbar-recorder": "retention_seconds",
      "x-busbar-integer-token": "unsigned"
    },
    "key_gauge_limit": {
      "type": "integer",
      "minimum": 0,
      "maximum": 18446744073709551615,
      "default": 2000,
      "x-busbar-public": true,
      "x-busbar-recorder": "key_gauge_limit",
      "x-busbar-integer-token": "unsigned"
    }
  },
  "x-busbar-settings-profile": "integer-token-v1"
}"#;

const METRICS_PATH: &str = "/metrics";
const HOOKS_PATH: &str = "/metrics/hooks";

/// The D_RECORDER declaration: retention 0 (the marked `buffer_seconds` states it) and the schema's default key limit.
const RECORDER_RETENTION_S: u64 = 0;
const RECORDER_KEY_GAUGE_LIMIT: u64 = 2000;

/// The reference pull sink.
pub struct RefPull;

fn check_config(config: &[u8]) -> Result<(), Fail> {
    busbar_contract::json::parse_value(config)
        .ok()
        .filter(|value| value.is_object())
        .map(|_| ())
        .ok_or_else(|| Fail::refused_because(R_CONFIG, "config must be an object"))
}

impl Open for RefPull {
    async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        config.with(check_config)?;
        Ok(RefPull)
    }

    fn check(_h: &Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        check_config(config)
    }

    fn describe(d: &mut Describe<'_>) {
        use busbar_plugin_sdk::export::DescribeExt as _;
        d.methods(M_RENDER)
            .schema(SETTINGS_SCHEMA)
            .one_instance(
                "The reference pull export serves the ONE well-known scrape route, so a second instance could only be silently ignored — keep a single instance.",
            )
            .item(tag::D_STREAMS, &[STREAM_METRICS as u8])
            .item_parts(
                tag::D_RECORDER,
                &[
                    &RECORDER_RETENTION_S.to_le_bytes(),
                    &RECORDER_KEY_GAUGE_LIMIT.to_le_bytes(),
                ],
            );
        for (scope, path) in [(SCOPE_METRICS, METRICS_PATH), (SCOPE_HOOKS, HOOKS_PATH)] {
            d.item_parts(
                tag::D_SCOPE,
                &[&scope.to_le_bytes(), &[0; 4], path.as_bytes()],
            );
        }
    }
}

impl Export for RefPull {
    fn render(
        &self,
        _h: &Host,
        _scope: u32,
        _snapshot: Bytes<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        out.put_text(tag::CONTENT_TYPE, "text/plain; version=0.0.4")?;
        out.put(tag::BODY, b"# reference pull export\n")?;
        Ok(())
    }
}

busbar_plugin_sdk::plugin!(Export, RefPull, former_names: "ref-export-pull", name: "reference-export-pull");
