// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The typed export adapter is the legacy wire, byte for byte: each pair below is one sink written twice, once on the
//! legacy `Open` + `Export` traits and records (as the rc.2 sinks are) and once on `typed`, and the golden recorder's
//! transcripts of the two images (describe, check, open with its settled answer, every deliver with its NEED steps,
//! every render and confirm) are equal.

use busbar_plugin_sdk::export as wire;
use busbar_plugin_sdk::export::{tag as etag, FamilyRec, SampleRec};
use busbar_plugin_sdk::need::op;
use busbar_plugin_sdk::records::{Reply, Writer};
use busbar_plugin_test::golden::{export as transcript, need_res, Deliver};

const SCHEMA: &str = r#"{"type":"object","maxProperties":0}"#;
const ERRORS: &[u16] = &[7073, 7074];

fn opened(settings: &[u8]) -> Result<(), busbar_plugin_sdk::fail::Fail> {
    match settings {
        b"" | b"{}" => Ok(()),
        _ => Err(busbar_plugin_sdk::fail::Fail::refused_because(
            busbar_plugin_sdk::fail::refused::R_CONFIG,
            "takes no settings",
        )),
    }
}

/// The log lines of the first deliver, and the one trace line of the last (typed consts, so they are `static`).
const LOG_LINES: &[&[u8]] = &[b"{\"a\":1}", b"  ", b"{\"b\":2}"];
const TRACE_LINES: &[&[u8]] = &[b"x"];

/// The delivers both images get: the sink's stream with lines, with none, and another stream.
fn delivers() -> Vec<Deliver<'static>> {
    vec![
        Deliver {
            stream: wire::STREAM_LOGS,
            delivery: 7,
            attempt: 1,
            lines: LOG_LINES,
        },
        Deliver {
            stream: wire::STREAM_LOGS,
            delivery: 8,
            attempt: 2,
            lines: &[],
        },
        Deliver {
            stream: wire::STREAM_TRACES,
            delivery: 9,
            attempt: 1,
            lines: TRACE_LINES,
        },
    ]
}

/// A snapshot as core encodes one: a counter with a labelled sample, a histogram bucket, a family with no name.
fn snapshot(stray: bool) -> Vec<u8> {
    let mut w = Reply::new();
    let sample = |role, value| SampleRec {
        value,
        bound: 0.5,
        ts_ms: 3,
        role,
        _r: 0,
    };
    w.put_pod_nested(
        etag::M_FAMILY,
        &FamilyRec {
            kind: wire::FAMILY_COUNTER,
            _r: 0,
        },
        |n| {
            n.put(etag::M_NAME, b"requests")?;
            n.put(etag::M_HELP, b"how many")?;
            n.put_pod_nested(etag::M_SAMPLE, &sample(wire::SAMPLE_VALUE, 4.0), |m| {
                m.put_pair(etag::M_LABEL, "route", b"/a")
            })
        },
    )
    .unwrap();
    w.put_pod_nested(
        etag::M_FAMILY,
        &FamilyRec {
            kind: wire::FAMILY_HISTOGRAM,
            _r: 0,
        },
        |n| {
            n.put(etag::M_NAME, b"latency")?;
            n.put_pod_nested(
                etag::M_SAMPLE,
                &sample(wire::SAMPLE_BUCKET, 1.0),
                |_| Ok(()),
            )?;
            n.put_pod_nested(etag::M_SAMPLE, &sample(99, 1.0), |_| Ok(()))
        },
    )
    .unwrap();
    if stray {
        w.put(etag::BODY, b"stray").unwrap();
    }
    w.as_bytes().to_vec()
}

/// A file-shaped sink: core appends the batch; custody ACCEPTED in settled; only the logs stream.
mod legacy_file {
    use busbar_plugin_sdk::export::{self, Ack, AppendRec, CustodyRec, DescribeExt as _};
    use busbar_plugin_sdk::fail::{refused, Fail};
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{Full, Out, Reply, Writer};

    pub struct S;
    impl Open for S {
        async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
            config.with(super::opened)?;
            Ok(S)
        }
        fn settled(&self, w: &mut Out<'_>) -> Result<(), Full> {
            w.put_pod(
                export::tag::CUSTODY,
                &CustodyRec {
                    level: export::CUSTODY_ACCEPTED,
                    recheck_s: 0,
                },
            )
        }
        fn check(_h: &'static Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            super::opened(config)
        }
        fn describe(d: &mut Describe<'_>) {
            d.methods(export::M_DELIVER | export::M_CONFIRM)
                .schema(super::SCHEMA)
                .dest_path("")
                .item(export::tag::D_STREAMS, &[export::STREAM_LOGS as u8])
                .errors(super::ERRORS);
        }
    }
    impl busbar_plugin_sdk::Export for S {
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
                    refused::R_INVALID,
                    "only the logs stream",
                ));
            }
            let mut reply = Reply::new();
            if lines != 0 {
                reply.put_pod(export::tag::APPEND, &AppendRec { dest: 3, _r: 0 })?;
            }
            reply.put_pod(
                export::tag::ACK,
                &Ack {
                    accepted: u64::from(lines),
                },
            )?;
            Ok(reply)
        }
        async fn confirm(&self, _h: &'static Host, delivery: u64) -> Result<Reply, Fail> {
            let mut reply = Reply::new();
            let level = if delivery == 7 {
                export::CUSTODY_DURABLE
            } else {
                export::CUSTODY_ACCEPTED
            };
            reply.put_pod(
                export::tag::CUSTODY,
                &CustodyRec {
                    level,
                    recheck_s: 30,
                },
            )?;
            Ok(reply)
        }
    }
    busbar_plugin_sdk::plugin!(Export, S, name: "twin-file");
}

mod typed_file {
    use busbar_plugin_sdk::typed::export::{
        Batch, Confirmed, Custody, Delivery, Export, ExportDescribe, ExportSettled, Receipt, Stream,
    };
    use busbar_plugin_sdk::typed::{refused, Ctx, Describe, Fail, Full, Plugin, Settled};

    pub struct S;
    impl Plugin for S {
        const SCHEMA: &'static str = super::SCHEMA;
        fn open(_cx: Ctx<'static>, settings: &[u8]) -> Result<Self, Fail> {
            super::opened(settings).map(|()| S)
        }
        fn settled(&self, out: &mut Settled<'_, '_>) -> Result<(), Full> {
            out.custody(Custody::Accepted, 0)
        }
        fn describe(d: &mut Describe<'_>) {
            d.dest_path("")
                .streams(&[Stream::LOGS])
                .errors(super::ERRORS);
        }
    }
    impl Export for S {
        const DELIVERS: bool = true;
        const CONFIRMS: bool = true;
        async fn deliver(
            &self,
            _cx: Ctx<'static>,
            d: Delivery,
            batch: Batch,
            out: &mut Receipt,
        ) -> Result<(), Fail> {
            if d.stream != Stream::LOGS {
                return Err(Fail::refused_because(
                    refused::R_INVALID,
                    "only the logs stream",
                ));
            }
            if batch.lines() != 0 {
                out.append(3)?;
            }
            Ok(out.ack(u64::from(batch.lines()))?)
        }
        async fn confirm(&self, _cx: Ctx<'static>, delivery: u64) -> Result<Confirmed, Fail> {
            let custody = if delivery == 7 {
                Custody::Durable
            } else {
                Custody::Accepted
            };
            Ok(Confirmed {
                custody,
                recheck_s: 30,
            })
        }
    }
    busbar_plugin_sdk::typed_plugin!(Export, S, name: "twin-file");
}

/// A webhook-shaped sink: each non-blank line POSTed on its own (the line kept across the FETCH), ACK the
/// delivered prefix; stops at the first non-2xx.
mod legacy_post {
    use busbar_plugin_sdk::export::{self, Ack};
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::need::{fetch, Fetch};
    use busbar_plugin_sdk::need::{egress, ChainBytes, TrustHandle};
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{tag, Records, Reply, Writer};

    pub struct S;
    impl Open for S {
        async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
            config.with(super::opened)?;
            Ok(S)
        }
        fn check(_h: &'static Host, config: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            ends.fetch("https://sink.example/", egress::OPEN_WEB);
            super::opened(config)
        }
        fn describe(d: &mut Describe<'_>) {
            d.methods(export::M_DELIVER)
                .facts(export::FB_SPAN_RECORDS)
                .schema(super::SCHEMA)
                .ref_path("/url")
                .errors(super::ERRORS)
                .item(
                    export::tag::D_STREAMS,
                    &[export::STREAM_LOGS as u8, export::STREAM_TRACES as u8],
                );
        }
    }
    impl busbar_plugin_sdk::Export for S {
        async fn deliver(
            &self,
            _h: &'static Host,
            _stream: u32,
            _delivery: u64,
            _attempt: u32,
            _lines: u32,
            batch: ChainBytes,
        ) -> Result<Reply, Fail> {
            let (mut at, mut accepted) = (0usize, 0u64);
            loop {
                let line = batch.with(|bytes| {
                    let mut recs = Records::new(bytes.get(at..).unwrap_or_default());
                    match recs.next_rec() {
                        None => Ok(None),
                        Some(Ok(rec)) if rec.tag == tag::TEXT => {
                            Ok(Some((rec.body.to_vec(), bytes.len() - recs.rest().len())))
                        }
                        Some(Ok(rec)) => Err(Fail::refused_because(
                            busbar_plugin_sdk::fail::refused::R_INVALID,
                            format!("found record tag {:#06x}", rec.tag),
                        )),
                        Some(Err(_)) => {
                            Err(Fail::refused(busbar_plugin_sdk::fail::refused::R_INVALID))
                        }
                    }
                })?;
                let Some((line, next)) = line else { break };
                at = next;
                if !line.iter().all(u8::is_ascii_whitespace) {
                    let got = fetch(&Fetch {
                        method: "POST",
                        url: "https://sink.example/",
                        headers: &[],
                        body: &line,
                        max_body: 1024,
                        trust: TrustHandle::NONE,
                        cert: None,
                        egress: egress::OPEN_WEB,
                    })
                    .await?;
                    if got.status / 100 != 2 {
                        break;
                    }
                }
                accepted += 1;
            }
            let mut reply = Reply::with_capacity(16);
            reply.put_pod(export::tag::ACK, &Ack { accepted })?;
            Ok(reply)
        }
    }
    busbar_plugin_sdk::plugin!(Export, S, name: "twin-post");
}

mod typed_post {
    use busbar_plugin_sdk::typed::export::{
        BadLine, Batch, Delivery, Export, ExportDescribe, Receipt, Stream,
    };
    use busbar_plugin_sdk::typed::{
        egress, refused, Ctx, Describe, Endpoints, Fail, Fetch, Plugin, TrustHandle,
    };

    pub struct S;
    impl Plugin for S {
        const SCHEMA: &'static str = super::SCHEMA;
        fn open(_cx: Ctx<'static>, settings: &[u8]) -> Result<Self, Fail> {
            super::opened(settings).map(|()| S)
        }
        fn check(_cx: Ctx<'static>, settings: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            ends.fetch("https://sink.example/", egress::OPEN_WEB);
            super::opened(settings)
        }
        fn describe(d: &mut Describe<'_>) {
            d.ref_path("/url")
                .errors(super::ERRORS)
                .streams(&[Stream::LOGS, Stream::TRACES]);
        }
    }
    impl Export for S {
        const DELIVERS: bool = true;
        const SPAN_RECORDS: bool = true;
        async fn deliver(
            &self,
            cx: Ctx<'static>,
            _d: Delivery,
            batch: Batch,
            out: &mut Receipt,
        ) -> Result<(), Fail> {
            let (mut at, mut accepted) = (0usize, 0u64);
            loop {
                let line = batch.read(|lines| {
                    let mut lines = lines.starting_at(at);
                    match lines.next() {
                        None => Ok(None),
                        Some(Ok(line)) => Ok(Some((line.to_vec(), lines.offset()))),
                        Some(Err(BadLine::NotALine(t))) => Err(Fail::refused_because(
                            refused::R_INVALID,
                            format!("found record tag {t:#06x}"),
                        )),
                        Some(Err(BadLine::Framing)) => Err(Fail::refused(refused::R_INVALID)),
                    }
                })?;
                let Some((line, next)) = line else { break };
                at = next;
                if !line.iter().all(u8::is_ascii_whitespace) {
                    let got = cx
                        .need(&Fetch {
                            method: "POST",
                            url: "https://sink.example/",
                            headers: &[],
                            body: &line,
                            max_body: 1024,
                            trust: TrustHandle::NONE,
                            cert: None,
                            egress: egress::OPEN_WEB,
                        })
                        .await?;
                    if got.status / 100 != 2 {
                        break;
                    }
                }
                accepted += 1;
            }
            Ok(out.ack(accepted)?)
        }
    }
    busbar_plugin_sdk::typed_plugin!(Export, S, name: "twin-post");
}

/// A prometheus-shaped renderer: per family its kind, name, help and samples (role, value, labels) as text.
mod legacy_render {
    use busbar_plugin_sdk::export::{self, FamilyRec, SampleRec};
    use busbar_plugin_sdk::fail::{refused, Fail};
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{Out, Records, Writer};
    use busbar_plugin_sdk::types::Bytes;

    pub struct S;
    impl Open for S {
        async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
            config.with(super::opened)?;
            Ok(S)
        }
        fn check(_h: &'static Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            super::opened(config)
        }
        fn describe(d: &mut Describe<'_>) {
            d.methods(export::M_RENDER)
                .schema(super::SCHEMA)
                .max_out(1 << 20)
                .item(export::tag::D_STREAMS, &[export::STREAM_METRICS as u8])
                .item_parts(
                    export::tag::D_RECORDER,
                    &[&0u64.to_le_bytes(), &2000u64.to_le_bytes()],
                );
            for (scope, path) in [
                (export::SCOPE_METRICS, "/metrics"),
                (export::SCOPE_HOOKS, "/metrics/hooks"),
            ] {
                d.item_parts(
                    export::tag::D_SCOPE,
                    &[&scope.to_le_bytes(), &[0; 4], path.as_bytes()],
                );
            }
        }
    }
    impl busbar_plugin_sdk::Export for S {
        fn render(
            &self,
            _h: &Host,
            scope: u32,
            snapshot: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            let mut body = Vec::new();
            for rec in Records::new(snapshot.get()) {
                let rec = rec?;
                if rec.tag != export::tag::M_FAMILY {
                    return Err(Fail::refused_because(refused::R_INVALID, "not a family"));
                }
                let (f, parts) = rec.pod_tail::<FamilyRec>()?;
                body.push(match f.kind {
                    export::FAMILY_COUNTER => b'c',
                    export::FAMILY_HISTOGRAM => b'h',
                    _ => b'u',
                });
                for part in Records::new(parts) {
                    let part = part?;
                    match part.tag {
                        export::tag::M_NAME | export::tag::M_HELP => {
                            body.extend_from_slice(part.body)
                        }
                        export::tag::M_SAMPLE => {
                            let (s, labels) = part.pod_tail::<SampleRec>()?;
                            body.push(match s.role {
                                export::SAMPLE_VALUE => b'v',
                                export::SAMPLE_BUCKET => b'b',
                                _ => b'?',
                            });
                            body.extend_from_slice(&s.value.to_le_bytes());
                            for label in Records::new(labels) {
                                let label = label?;
                                if label.tag != export::tag::M_LABEL {
                                    return Err(Fail::refused_because(
                                        refused::R_INVALID,
                                        "not a label",
                                    ));
                                }
                                let (k, v) = label.pair()?;
                                body.extend_from_slice(k.as_bytes());
                                body.extend_from_slice(v);
                            }
                        }
                        _ => return Err(Fail::refused_because(refused::R_INVALID, "not a part")),
                    }
                }
            }
            out.put_text(
                export::tag::CONTENT_TYPE,
                if scope == export::SCOPE_HOOKS {
                    "text/h"
                } else {
                    "text/m"
                },
            )?;
            out.put(export::tag::BODY, &body)?;
            Ok(())
        }
    }
    busbar_plugin_sdk::plugin!(Export, S, name: "twin-render");
}

mod typed_render {
    use busbar_plugin_sdk::typed::export::{
        Body, Export, ExportDescribe, FamilyKind, FamilyPart, Role, Scope, Snapshot, Stream,
    };
    use busbar_plugin_sdk::typed::{refused, Ctx, Describe, Fail, Plugin};

    pub struct S;
    impl Plugin for S {
        const SCHEMA: &'static str = super::SCHEMA;
        fn open(_cx: Ctx<'static>, settings: &[u8]) -> Result<Self, Fail> {
            super::opened(settings).map(|()| S)
        }
        fn describe(d: &mut Describe<'_>) {
            d.max_out(1 << 20)
                .streams(&[Stream::METRICS])
                .recorder(0, 2000);
            d.scope(Scope::METRICS, "/metrics")
                .scope(Scope::HOOKS, "/metrics/hooks");
        }
    }
    impl Export for S {
        const RENDERS: bool = true;
        fn render(
            &self,
            _cx: Ctx<'_>,
            scope: Scope,
            snapshot: Snapshot<'_>,
            out: &mut Body<'_, '_>,
        ) -> Result<(), Fail> {
            let mut body = Vec::new();
            for family in snapshot.families() {
                let Some(f) = family? else {
                    return Err(Fail::refused_because(refused::R_INVALID, "not a family"));
                };
                body.push(match f.kind() {
                    FamilyKind::Counter => b'c',
                    FamilyKind::Histogram => b'h',
                    _ => b'u',
                });
                for part in f.parts() {
                    match part? {
                        FamilyPart::Name(t) | FamilyPart::Help(t) => body.extend_from_slice(t),
                        FamilyPart::Sample(s) => {
                            body.push(match s.role() {
                                Role::Value => b'v',
                                Role::Bucket => b'b',
                                _ => b'?',
                            });
                            body.extend_from_slice(&s.value().to_le_bytes());
                            for label in s.labels() {
                                let Some((k, v)) = label? else {
                                    return Err(Fail::refused_because(
                                        refused::R_INVALID,
                                        "not a label",
                                    ));
                                };
                                body.extend_from_slice(k.as_bytes());
                                body.extend_from_slice(v);
                            }
                        }
                        FamilyPart::Other => {
                            return Err(Fail::refused_because(refused::R_INVALID, "not a part"));
                        }
                    }
                }
            }
            out.content_type(if scope == Scope::HOOKS {
                "text/h"
            } else {
                "text/m"
            })?;
            Ok(out.body(&body)?)
        }
    }
    busbar_plugin_sdk::typed_plugin!(Export, S, name: "twin-render");
}

/// A confirming sink: its D_DELIVERY (the pending-custody capacity core requires beside M_CONFIRM, with
/// STREAM_CONTENT declared and no D_DEST_PATH) written as the raw item, and through `ExportDescribe::delivery`.
const PENDING_CAPACITY: u64 = 64;

mod legacy_custody {
    use busbar_plugin_sdk::export;
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};

    pub struct S;
    impl Open for S {
        async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
            config.with(super::opened)?;
            Ok(S)
        }
        fn check(_h: &'static Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            super::opened(config)
        }
        fn describe(d: &mut Describe<'_>) {
            d.methods(export::M_DELIVER | export::M_CONFIRM)
                .schema(super::SCHEMA)
                .item(
                    export::tag::D_STREAMS,
                    &[export::STREAM_LOGS as u8, export::STREAM_CONTENT as u8],
                )
                .item(
                    export::tag::D_DELIVERY,
                    &super::PENDING_CAPACITY.to_le_bytes(),
                )
                .errors(super::ERRORS);
        }
    }
    impl busbar_plugin_sdk::Export for S {}
    busbar_plugin_sdk::plugin!(Export, S, name: "twin-custody");
}

mod typed_custody {
    use busbar_plugin_sdk::typed::export::{Export, ExportDescribe, Stream};
    use busbar_plugin_sdk::typed::{Ctx, Describe, Fail, Plugin};

    pub struct S;
    impl Plugin for S {
        const SCHEMA: &'static str = super::SCHEMA;
        fn open(_cx: Ctx<'static>, settings: &[u8]) -> Result<Self, Fail> {
            super::opened(settings).map(|()| S)
        }
        fn describe(d: &mut Describe<'_>) {
            d.streams(&[Stream::LOGS, Stream::CONTENT])
                .delivery(super::PENDING_CAPACITY)
                .errors(super::ERRORS);
        }
    }
    impl Export for S {
        const DELIVERS: bool = true;
        const CONFIRMS: bool = true;
    }
    busbar_plugin_sdk::typed_plugin!(Export, S, name: "twin-custody");
}

fn answers() -> impl FnMut(&[u8]) -> Vec<u8> {
    let mut canned = vec![
        need_res(op::FETCH, 0, 500, b"", &[]),
        need_res(op::FETCH, 0, 202, b"", &[]),
        need_res(op::FETCH, 0, 200, b"ok", &[]),
        need_res(op::FETCH, 0, 200, b"ok", &[]),
    ];
    move |_need| canned.pop().unwrap_or_default()
}

#[test]
fn a_typed_delivering_sink_is_the_legacy_wire_byte_for_byte() {
    let d = delivers();
    let legacy = transcript(&legacy_file::PLUGIN, b"{}", &d, &[], &[7, 8], |_| {
        Vec::new()
    });
    let typed = transcript(&typed_file::PLUGIN, b"{}", &d, &[], &[7, 8], |_| Vec::new());
    assert!(
        legacy.contains("confirm.1 0 "),
        "every crossing answered:\n{legacy}"
    );
    assert_eq!(typed, legacy);
    assert_eq!(
        transcript(&typed_file::PLUGIN, br#"{"x":1}"#, &[], &[], &[], |_| {
            Vec::new()
        }),
        transcript(&legacy_file::PLUGIN, br#"{"x":1}"#, &[], &[], &[], |_| {
            Vec::new()
        })
    );
}

#[test]
fn a_typed_sink_over_host_io_is_the_legacy_wire_byte_for_byte() {
    let d = delivers();
    let legacy = transcript(&legacy_post::PLUGIN, b"{}", &d, &[], &[], answers());
    let typed = transcript(&typed_post::PLUGIN, b"{}", &d, &[], &[], answers());
    assert!(
        legacy.contains("deliver.0.2 0 "),
        "two FETCH steps, then the ACK:\n{legacy}"
    );
    assert_eq!(typed, legacy);
}

#[test]
fn a_typed_renderer_is_the_legacy_wire_byte_for_byte() {
    let (good, stray) = (snapshot(false), snapshot(true));
    let renders: [(u32, &[u8]); 4] = [
        (wire::SCOPE_METRICS, &good),
        (wire::SCOPE_HOOKS, &good),
        (wire::SCOPE_METRICS, &stray),
        (wire::SCOPE_METRICS, &good[..good.len() - 5]),
    ];
    let legacy = transcript(&legacy_render::PLUGIN, b"{}", &[], &renders, &[], |_| {
        Vec::new()
    });
    let typed = transcript(&typed_render::PLUGIN, b"{}", &[], &renders, &[], |_| {
        Vec::new()
    });
    assert!(
        legacy.contains("render.0 0 "),
        "the snapshot renders:\n{legacy}"
    );
    assert_eq!(typed, legacy);
}

static NO_HOST: busbar_plugin_sdk::host::Host = busbar_plugin_sdk::host::Host::new(
    0,
    busbar_plugin_sdk::host::HostFns {
        now: None,
        mono: None,
        random: None,
        crypto: None,
        log: None,
        log_level: None,
        grow: None,
        deployment: None,
        service: None,
    },
);

#[test]
fn a_typed_confirming_sink_declares_its_delivery_capacity() {
    use busbar_plugin_sdk::ffi::host::OutLease;
    use busbar_plugin_sdk::ffi::image::Admitted;
    use busbar_plugin_sdk::records::Records;
    use busbar_plugin_sdk::types::Status;
    use busbar_ports::codec::export::decode_delivery;

    let legacy = transcript(&legacy_custody::PLUGIN, b"{}", &[], &[], &[], |_| {
        Vec::new()
    });
    let typed = transcript(&typed_custody::PLUGIN, b"{}", &[], &[], &[], |_| Vec::new());
    assert_eq!(typed, legacy);

    // The typed describe holds exactly one D_DELIVERY, a DeliveryRec of the declared capacity, and core's
    // describe rules (M_CONFIRM with D_DELIVERY, STREAM_CONTENT, no D_DEST_PATH) admit it.
    let image = Admitted::linked(&typed_custody::PLUGIN).expect("a linked image");
    let mut lease = OutLease::new(vec![0; 4096], 4096).expect("an out lease");
    assert_eq!(image.describe(&NO_HOST, &mut lease), Status::OK);
    lease.with_answer(|bytes| {
        let delivery = Records::new(bytes)
            .map(Result::unwrap)
            .filter(|r| r.tag == etag::D_DELIVERY)
            .collect::<Vec<_>>();
        assert_eq!(delivery.len(), 1);
        assert_eq!(delivery[0].body, &PENDING_CAPACITY.to_le_bytes()[..]);
        assert_eq!(
            delivery[0]
                .pod::<wire::DeliveryRec>()
                .unwrap()
                .pending_capacity,
            PENDING_CAPACITY
        );
        assert_eq!(
            decode_delivery(Records::new(bytes), wire::M_DELIVER | wire::M_CONFIRM).unwrap(),
            Some(PENDING_CAPACITY)
        );
    });
}
