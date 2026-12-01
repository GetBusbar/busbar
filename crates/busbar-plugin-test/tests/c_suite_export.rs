// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `suites::export` end to end (ABI-MIN3-INTERFACE §14): a `plugin!`-built accepting sink admitted through
//! `admit_header` and driven through the registry. The red-first proof of the harness and the export suite.

use busbar_plugin_test::fake_needs::FakeNeeds;
use busbar_plugin_test::suites;

use crate::min3_export::PLUGIN;

#[test]
fn the_export_suite_passes_over_a_plugin_built_sink() {
    suites::export(PLUGIN.plugin(), b"{}", FakeNeeds::new());
}

/// A metrics-only exporter (STREAM_METRICS and M_RENDER, the SDK's default `deliver`) passes too: core never
/// pushes on the metrics stream, so the suite requires no delivery of it.
#[test]
fn the_export_suite_passes_over_a_metrics_only_exporter() {
    suites::export(
        crate::min3_export_metrics::PLUGIN.plugin(),
        b"{}",
        FakeNeeds::new(),
    );
}

/// A content line (busbar.content.v1) as busbar-export-s3's cases deliver one.
const CONTENT_LINE: &[u8] =
    br#"{"schema":"busbar.content.v1","correlation_id":"c1","ts":1,"data":"hello"}"#;

/// A content-only exporter, as busbar-export-s3 is: it declares STREAM_CONTENT alone and refuses, R_INVALID, a
/// batch holding any line that is not a content line (so the suite's own `{"suite":"line"}` is refused).
mod content_sink {
    use busbar_plugin_sdk::export::{tag, Ack, M_DELIVER, STREAM_CONTENT};
    use busbar_plugin_sdk::fail::refused::R_INVALID;
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{tag as record, Records, Reply, Writer};
    use busbar_plugin_sdk::Export;

    pub struct ContentSink;

    impl Open for ContentSink {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(ContentSink)
        }

        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }

        fn describe(d: &mut Describe<'_>) {
            d.schema(r#"{"type":"object"}"#);
            d.methods(M_DELIVER);
            d.item(tag::D_STREAMS, &[STREAM_CONTENT as u8]);
        }
    }

    impl Export for ContentSink {
        async fn deliver(
            &self,
            _h: &'static Host,
            _stream: u32,
            _delivery: u64,
            _attempt: u32,
            _lines: u32,
            batch: ChainBytes,
        ) -> Result<Reply, Fail> {
            let content = batch.with(|bytes| {
                Records::new(bytes)
                    .filter_map(Result::ok)
                    .filter(|rec| rec.tag == record::TEXT)
                    .map(|rec| rec.body.starts_with(br#"{"schema":"busbar.content.v1""#))
                    .collect::<Vec<bool>>()
            });
            if content.contains(&false) {
                return Err(Fail::refused_because(R_INVALID, "not a content line"));
            }
            let accepted = content.len() as u64;
            let mut reply = Reply::new();
            reply
                .put_pod(tag::ACK, &Ack { accepted })
                .map_err(Fail::from)?;
            Ok(reply)
        }
    }

    busbar_plugin_sdk::plugin!(Export, ContentSink, name: "fixture-export-content");
}

/// A content-only exporter passes when its `[[export]]` case supplies the suite's lines: the suite delivers them,
/// not its own `{"suite":"line"}`, which the sink refuses as a non-content line.
#[test]
fn the_export_suite_delivers_a_content_only_exporter_the_lines_its_case_supplies() {
    suites::on::export(
        &suites::Source::Header(content_sink::PLUGIN.plugin()),
        b"{}",
        FakeNeeds::new(),
        &[CONTENT_LINE],
    );
}
