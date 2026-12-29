// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE REFERENCE DESTINATION EXPORT: the smallest logs sink whose whole settings bag is one core-bound destination
//! (`dest_path("")`). Core binds the operator's `path` (and rotation words) to its destination definition and hands the
//! plugin `{"$dest": n}`; for a nonempty batch `deliver` answers APPEND to that destination with an empty tail (core
//! writes the batch itself, on its own file lane), then ACK for the line count the call stated. The plugin never
//! opens a path. It exists so the engine proves core's file lane without naming any product sink.

use std::collections::HashMap;

use busbar_plugin_sdk::export::{self, Ack, AppendRec};
use busbar_plugin_sdk::fail::refused::{R_CONFIG, R_INVALID};
use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::need::ChainBytes;
use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
use busbar_plugin_sdk::records::{Reply, Writer, DEST_SCHEMA};
use busbar_plugin_sdk::Export;

/// The reference destination sink: the destination handle core bound for the instance.
pub struct RefDest {
    dest: u32,
}

/// The handle in a bound bag: exactly `{"$dest": n}`.
fn dest_of(bag: &[u8]) -> Result<u32, Fail> {
    busbar_plugin_sdk::json::parse::<HashMap<String, u32>>(bag)
        .ok()
        .filter(|map| map.len() == 1)
        .and_then(|map| map.get("$dest").copied())
        .filter(|n| *n >= 1)
        .ok_or_else(|| {
            Fail::refused_because(R_CONFIG, r#"settings: expected exactly {"$dest": n}"#)
        })
}

impl Open for RefDest {
    async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        config.with(dest_of).map(|dest| Self { dest })
    }

    fn check(_h: &Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        dest_of(config).map(|_| ())
    }

    fn describe(d: &mut Describe<'_>) {
        use busbar_plugin_sdk::export::DescribeExt as _;
        d.methods(export::M_DELIVER)
            .schema(DEST_SCHEMA)
            .dest_path("")
            .item(export::tag::D_STREAMS, &[export::STREAM_LOGS as u8]);
    }
}

impl Export for RefDest {
    async fn deliver(
        &self,
        _h: &'static Host,
        stream: u32,
        _delivery: u64,
        _attempt: u32,
        lines: u32,
        _batch: ChainBytes,
    ) -> Result<Reply, Fail> {
        if stream != export::STREAM_LOGS {
            return Err(Fail::refused_because(
                R_INVALID,
                "this sink carries only the logs stream",
            ));
        }
        let mut reply = Reply::new();
        if lines > 0 {
            reply.put_pod(
                export::tag::APPEND,
                &AppendRec {
                    dest: self.dest,
                    _r: 0,
                },
            )?;
        }
        reply.put_pod(
            export::tag::ACK,
            &Ack {
                accepted: u64::from(lines),
            },
        )?;
        Ok(reply)
    }
}

busbar_plugin_sdk::plugin!(Export, RefDest, former_names: "ref-export-dest", name: "reference-export-dest");
