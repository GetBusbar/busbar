// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `ConnInfo` a session is begun on ([`crate::kinds::Conn`]).

use super::*;

#[test]
fn a_conn_hands_begin_every_fact_it_states() {
    let conn = Conn {
        role: ROLE_SERVER,
        flags: t::CONN_UPGRADED,
        peer: "10.0.0.1:5000",
        local: "10.0.0.2:443",
        alpn: "h2",
        sni: "api.example",
        cert: b"leaf",
        head: b"head",
        leftover: b"rest",
    };
    let info = conn.info();
    assert_eq!((info.role, info.flags), (ROLE_SERVER, t::CONN_UPGRADED));
    assert_eq!(info.peer.get(), "10.0.0.1:5000");
    assert_eq!(info.local.get(), "10.0.0.2:443");
    assert_eq!((info.alpn.get(), info.sni.get()), ("h2", "api.example"));
    assert_eq!(info.tls_peer_cert.get(), b"leaf");
    assert_eq!(
        (info.head.get(), info.leftover.get()),
        (&b"head"[..], &b"rest"[..])
    );
    let plain = Conn::default().info();
    assert!(plain.alpn.is_empty() && plain.leftover.get().is_empty());
    assert_eq!(plain.flags, 0);
}

#[test]
fn conn_tls_flag_round_trips_and_distinguishes_empty_alpn_tls_from_h2c() {
    use busbar_plugin_sdk::typed::transport::Conn as TypedConn;

    assert_eq!(t::CONN_TLS, 8);
    assert_eq!(
        t::CONN_TLS & (t::CONN_ACCEPT | t::CONN_DIAL | t::CONN_UPGRADED),
        0
    );

    let tls_no_alpn = Conn {
        role: ROLE_SERVER,
        flags: t::CONN_TLS,
        ..Conn::default()
    }
    .info();
    assert!(tls_no_alpn.alpn.is_empty());
    assert!(TypedConn::of(&tls_no_alpn).tls());
    assert!(!TypedConn::of(&tls_no_alpn).upgraded());

    let upgraded_tls = Conn {
        role: ROLE_SERVER,
        flags: t::CONN_UPGRADED | t::CONN_TLS,
        ..Conn::default()
    }
    .info();
    assert!(TypedConn::of(&upgraded_tls).tls());
    assert!(TypedConn::of(&upgraded_tls).upgraded());

    let h2c = Conn {
        role: ROLE_CLIENT,
        flags: 0,
        alpn: "h2",
        ..Conn::default()
    }
    .info();
    assert_eq!(TypedConn::of(&h2c).alpn(), "h2");
    assert!(!TypedConn::of(&h2c).tls());
}

#[test]
fn client_protocol_transport_selects_fb_client_former_names_without_d_protocol() {
    let former = vec!["rpc".to_owned()];
    assert_eq!(
        select_client_transport(
            KindCode::Transport,
            t::FB_CLIENT,
            None,
            "framed-rpc",
            &former,
            Some("default-http"),
        ),
        Some(vec!["framed-rpc".to_owned(), "rpc".to_owned()])
    );
    assert_eq!(
        select_client_transport(
            KindCode::Transport,
            t::FB_CLIENT,
            None,
            "default-http",
            &[],
            Some("default-http"),
        ),
        None
    );
    assert_eq!(
        select_client_transport(
            KindCode::Transport,
            t::FB_CLIENT | t::FB_DATAGRAM,
            None,
            "media-dgram",
            &["dgram".to_owned()],
            Some("default-http"),
        ),
        None
    );
    assert_eq!(
        select_client_transport(
            KindCode::Transport,
            t::FB_CLIENT,
            Some("stream".to_owned()),
            "framed-stream",
            &["alt".to_owned()],
            Some("default-http"),
        ),
        Some(vec![
            "stream".to_owned(),
            "framed-stream".to_owned(),
            "alt".to_owned(),
        ])
    );
}

mod fix1_body_auth {
    use busbar_plugin_sdk::auth::{self as a, AuthReq};
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{tag, Out, Writer as _};

    /// Identifies every caller but a `PUT`, which it says is not its own; reads bodies of up to 4 bytes.
    pub(super) struct Reads;

    impl Open for Reads {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Self)
        }
        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }
        fn describe(d: &mut Describe<'_>) {
            d.methods(a::M_VERIFY).facts(a::FB_NEEDS_BODY);
            d.schema(r#"{"type":"object"}"#);
            d.item(a::tag::D_BODY_MAX, &4u64.to_ne_bytes());
        }
    }

    impl busbar_plugin_sdk::Auth for Reads {
        fn verify(&self, _h: &Host, req: &AuthReq<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
            if req.method.get() == "PUT" {
                return Err(Fail::refused(a::NOT_MINE));
            }
            out.put_text(tag::ID_SUBJECT, "alice")?;
            Ok(())
        }
    }

    busbar_plugin_sdk::plugin!(Auth, Reads, name: "fix1-body-auth");
}

mod fix1_bad_limit_auth {
    use busbar_plugin_sdk::auth as a;
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};

    /// States its body limit in 4 bytes, not 8.
    pub(super) struct BadLimit;

    impl Open for BadLimit {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Self)
        }
        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }
        fn describe(d: &mut Describe<'_>) {
            d.methods(a::M_VERIFY).facts(a::FB_NEEDS_BODY);
            d.schema(r#"{"type":"object"}"#);
            d.item(a::tag::D_BODY_MAX, &4u32.to_ne_bytes());
        }
    }

    impl busbar_plugin_sdk::Auth for BadLimit {}

    busbar_plugin_sdk::plugin!(Auth, BadLimit, name: "fix1-bad-limit-auth");
}

mod fix1_tick_plane {
    use busbar_plugin_sdk::fail::{refused::R_DENIED, Fail};
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plane::{self as p, PlaneReq, Target};
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{Out, Reply};
    use busbar_plugin_sdk::types::Bytes;

    /// Refuses every admin call.
    pub(super) struct Refuses;

    impl Open for Refuses {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Self)
        }
        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }
        fn describe(d: &mut Describe<'_>) {
            d.methods(p::M_REQUEST | p::M_UPSTREAM | p::M_PIECE | p::M_END | p::M_ADMIN);
            d.schema(r#"{"type":"object"}"#);
            d.item_text(p::tag::D_ROOT_TERM, "fix1tick");
        }
    }

    impl busbar_plugin_sdk::Plane for Refuses {
        type Session = u32;

        fn request(
            &self,
            _h: &Host,
            _req: &PlaneReq<'_>,
            _body: Bytes<'_>,
            _out: &mut Out<'_>,
        ) -> Result<u32, Fail> {
            Ok(0)
        }
        fn upstream(
            &self,
            _h: &Host,
            _s: &mut u32,
            _target: &Target<'_>,
            _out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            Ok(())
        }
        fn piece(
            &self,
            _h: &Host,
            _s: &mut u32,
            _from: u32,
            _exchange: u32,
            _flags: u32,
            _bytes: Bytes<'_>,
            _out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            Ok(())
        }
        fn end(&self, _h: &Host, _s: u32, _out: &mut Out<'_>) -> Result<(), Fail> {
            Ok(())
        }
        async fn admin(&self, _h: &'static Host, _op: u32, _a: ChainBytes) -> Result<Reply, Fail> {
            Err(Fail::refused(R_DENIED))
        }
    }

    busbar_plugin_sdk::plugin!(Plane, Refuses, name: "fix1-tick-plane");
}

mod echoing_export {
    use busbar_plugin_sdk::export as x;
    use busbar_plugin_sdk::fail::{refused::R_DENIED, Fail};
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{Out, Reply};
    use busbar_plugin_sdk::types::Bytes;

    /// Refuses every batch and every scrape, and repeats its own credential when it does.
    pub(super) struct Echoes;

    impl Open for Echoes {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Self)
        }
        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }
        fn describe(d: &mut Describe<'_>) {
            d.methods(x::M_DELIVER | x::M_RENDER);
            d.schema(r#"{"type":"object"}"#);
            d.item(x::tag::D_STREAMS, &[x::STREAM_LOGS as u8]);
            let mut scope = u64::from(x::SCOPE_METRICS).to_le_bytes().to_vec();
            scope.extend_from_slice(b"/metrics");
            d.item(x::tag::D_SCOPE, &scope);
        }
    }

    impl busbar_plugin_sdk::Export for Echoes {
        async fn deliver(
            &self,
            _h: &'static Host,
            _stream: u32,
            _delivery: u64,
            _attempt: u32,
            _lines: u32,
            _batch: ChainBytes,
        ) -> Result<Reply, Fail> {
            let said = "no entry for s3cr3t-canary-token";
            Err(Fail::refused_because(R_DENIED, said))
        }

        fn render(
            &self,
            _h: &Host,
            _scope: u32,
            _snapshot: Bytes<'_>,
            _out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            let said = "no entry for s3cr3t-canary-token";
            Err(Fail::refused_because(R_DENIED, said))
        }
    }

    busbar_plugin_sdk::plugin!(Export, Echoes, name: "echoing-export");
}

fn fix1_image(alias: &'static str, plugin: &'static busbar_plugin_sdk::ffi::LinkedPlugin) -> Image {
    crate::admit(crate::Linked { alias, plugin }, 0).expect("admit the stub")
}

/// An exporter that holds the credential `s3cr3t-canary-token` and repeats it in every refusal.
fn echoing_export() -> Export {
    let image = fix1_image("echoing-export", &echoing_export::PLUGIN);
    let transport = Arc::new(crate::instance::test_stub::opened("echoing-export"));
    let outbound = Arc::new(crate::tls::Outbound::default());
    let secret = SecureVec::from(&b"s3cr3t-canary-token"[..]);
    let opening = Opening::new(transport, outbound, None).holding(Some(secret));
    Export::open(&image, "logs", b"{}", &opening, Accept::default()).expect("open")
}

/// Whether `why` is what the exporter said, less its credential.
fn told_without_its_secret(why: &str) -> bool {
    why.contains("no entry for") && !why.contains("s3cr3t")
}

#[test]
fn what_an_exporter_says_of_a_refused_batch_is_scrubbed() {
    let runtime = crate::rt::current_thread().expect("a runtime");
    let export = echoing_export();
    let said = runtime.block_on(export.deliver(x::STREAM_LOGS, 1, 0, &[b"{}"]));
    let said = said.map_err(|failed| failed.detail);
    assert!(
        matches!(&said, Err(why) if told_without_its_secret(why)),
        "{said:?}"
    );
}

#[test]
fn an_audit_batch_an_exporter_refuses_is_an_error_that_says_why() {
    let runtime = crate::rt::current_thread().expect("a runtime");
    let export = echoing_export();
    let batch = xcodec::AuditBatch {
        node: [0; 16],
        first: 1,
        last: 1,
        prev_hash: [0; 32],
        last_hash: [1; 32],
        lines: &[b"{}"],
    };
    let said = runtime.block_on(export.deliver_audit(&batch));
    let said = said.map_err(|refused| refused.to_string());
    assert!(
        matches!(&said, Err(why) if told_without_its_secret(why)),
        "{said:?}"
    );
}

#[test]
fn a_scrape_an_exporter_refuses_is_an_error_that_says_why() {
    let said = echoing_export().render(x::SCOPE_METRICS, &[]);
    let said = said.map(drop).map_err(|refused| refused.to_string());
    assert!(
        matches!(&said, Err(why) if told_without_its_secret(why)),
        "{said:?}"
    );
}

#[test]
fn fix1_a_body_over_the_stated_limit_is_refused_not_identified() {
    let image = fix1_image("fix1-body-auth", &fix1_body_auth::PLUGIN);
    let auth = Auth::open(&image, "limit", b"{}", None, Accept::default()).expect("open");
    let verify = |method: &str, body: &[u8]| {
        let asked = AuthIn {
            method,
            path: "/",
            query: "",
            authority: "gw.example",
            headers: &[],
            peer: "",
            tls_peer_cert: &[],
            body,
            now_s: 1,
        };
        auth.verify(&asked, &|_, _| SecureVec::new())
    };
    let within = verify("POST", b"1234");
    assert!(matches!(within, Verdict::Identity { .. }), "{within:?}");
    assert_eq!(verify("POST", b"12345"), Verdict::Rejected);
    assert_eq!(verify("PUT", b"12345"), Verdict::NotMine);
}

#[test]
fn fix1_an_unreadable_body_limit_refuses_the_open() {
    let image = fix1_image("fix1-bad-limit-auth", &fix1_bad_limit_auth::PLUGIN);
    let opened = Auth::open(&image, "bad-limit", b"{}", None, Accept::default());
    assert!(opened.is_err(), "a malformed D_BODY_MAX is no limit at all");
}

#[test]
fn fix1_a_refused_admin_tick_is_an_error() {
    let image = fix1_image("fix1-tick-plane", &fix1_tick_plane::PLUGIN);
    let plane = Plane::open(&image, "tick", b"{}", None, Accept::default()).expect("open");
    let runtime = crate::rt::current_thread().expect("a runtime");
    let ticked = runtime.block_on(plane.admin_tick());
    assert!(ticked.is_err(), "{ticked:?}");
}

#[test]
fn only_a_stores_declared_max_out_raises_its_bound_and_only_so_far() {
    use crate::image::STORE_OUT_MAX;
    use crate::instance::out_bound;
    use busbar_plugin_sdk::records::{U64Rec, Writer as _};

    let declares = |bytes: u64| {
        let mut items = BufQueues::global().acquire(OUT_MAX);
        items
            .put_pod(generic::D_MAX_OUT, &U64Rec { value: bytes })
            .expect("fits");
        items
    };
    let of = |kind, bytes| out_bound(kind, declares(bytes).bytes());
    assert_eq!(of(KindCode::Store, 16 << 20), STORE_OUT_MAX);
    assert_eq!(of(KindCode::Store, u64::MAX), STORE_OUT_MAX);
    assert_eq!(of(KindCode::Store, 512 << 10), 512 << 10);
    assert_eq!(of(KindCode::Store, 4 << 10), 4 << 10);
    assert_eq!(of(KindCode::Store, 0), 0);
    assert_eq!(of(KindCode::Store, (OUT_MAX - 1) as u64), OUT_MAX - 1);
    assert_eq!(of(KindCode::Store, OUT_MAX as u64), OUT_MAX);
    assert_eq!(out_bound(KindCode::Store, &[]), OUT_MAX);
    assert_eq!(of(KindCode::Plane, 16 << 20), OUT_MAX);
}

#[test]
fn p0_1_plane_buffer_holds_rewritten_payload_over_256_kib() {
    let mut buf = Plane::buffer();
    let payload = vec![0xA5u8; OUT_MAX + 64 * 1024];
    assert!(
        buf.put_bytes(&payload).is_ok(),
        "plane output buffer must hold rewritten requests and replies over 256 KiB"
    );
}

/// One `ingest` answer that is a sole slab, laid out by hand: nine bytes taken, a `GET /v1` head on stream 3,
/// `body`, and what `bits` states beside them.
fn sole_slab(bits: u32, body: &[u8]) -> Reply {
    use busbar_plugin_sdk::records::Writer as _;
    use busbar_plugin_sdk::slab::{flags, method, op, AnswerSlab, Span, SLAB_VERSION};

    let path = b"/v1".as_slice();
    let [path_len, body_len] = [path, body].map(|part| u32::try_from(part.len()).expect("short"));
    let slab = AnswerSlab {
        version: SLAB_VERSION,
        op: op::TRANSPORT_INGEST,
        flags: flags::T_TAKEN | flags::T_HEAD | flags::HAS_PATH | flags::T_BODY | bits,
        method_id: method::GET,
        taken: 9,
        stream: 3,
        path: Span {
            off: 0,
            len: path_len,
        },
        body: Span {
            off: path_len,
            len: body_len,
        },
        lists_at: 88,
        arena_at: 88,
        text_len: path_len,
        secret_at: path_len + body_len,
        arena_len: path_len + body_len,
        ..AnswerSlab::default()
    };
    let mut out = Reply::new();
    out.put_pod_tail(generic::ANSWER_SLAB, &slab, &[path, body].concat())
        .expect("fits");
    out
}

/// The events `absorb_inner` gives for one answer to an `ingest` of `input` bytes, in words, and its flow.
fn absorbed(answer: &Reply, input: u32, coalesce: bool) -> (Vec<String>, Result<Flow, String>) {
    let image = fix1_image("fix1-body-auth", &fix1_body_auth::PLUGIN);
    let (instance, _) = image
        .open::<a::Marker>("absorbed", b"{}", None, Accept::default())
        .expect("open");
    let answer = Answer::deferred(Status::OK, answer.as_bytes()).expect("an OK answer");
    let mut wire = Wire::new().with_answer_slab(true);
    let (mut out, mut seen) = (Vec::new(), Vec::new());
    let flow = absorb_inner(
        ("ingest", instance.as_ref()),
        answer,
        Call::Ingest { input },
        &mut wire,
        &mut out,
        coalesce,
        &mut |event| {
            let ends = body_followed_by_end();
            seen.push(match event {
                Event::SlabHead { stream, end, slab } => {
                    format!("head {stream} {:?} end={end}", slab.path())
                }
                Event::SlabWhole {
                    stream,
                    end,
                    slab,
                    body,
                } => format!("whole {stream} {:?} {} end={end}", slab.path(), body.len()),
                Event::Body { stream, bytes, .. } => {
                    format!("body {stream} {} ends={ends}", bytes.len())
                }
                Event::End(stream) => format!("end {stream} ends={ends}"),
                _ => "other".to_owned(),
            });
        },
    );
    assert!(out.is_empty(), "an ingest that writes nothing");
    (seen, flow)
}

#[test]
fn a_whole_message_gives_the_events_its_batch_gives() {
    use busbar_plugin_sdk::slab::flags;

    // The second answer states one thing more, so the batch decodes it.
    for (bits, no_new) in [(0, false), (flags::T_NO_NEW_STREAMS, true)] {
        let whole = |body: &[u8]| sole_slab(flags::T_STREAM_END | bits, body);
        let flow = Flow {
            taken: 9,
            no_new,
            ..Flow::default()
        };
        let (seen, got) = absorbed(&whole(b"hello"), 9, true);
        assert_eq!((seen.len(), got), (1, Ok(flow)));
        assert_eq!(seen[0], "whole 3 Some(\"/v1\") 5 end=true");
        for (body, line) in [
            (&b"hello"[..], "body 3 5 ends=true"),
            (&b""[..], "body 3 0 ends=false"),
        ] {
            let (seen, got) = absorbed(&whole(body), 9, false);
            assert_eq!(got, Ok(flow));
            let head = "head 3 Some(\"/v1\") end=false";
            assert_eq!(seen, [head, line, "end 3 ends=false"]);
        }
        assert!(!body_followed_by_end(), "the mark outlives no callback");

        // One byte more than the call gave: no event, and the same words whichever decoded it.
        let (seen, got) = absorbed(&whole(b"hello"), 8, true);
        assert!(seen.is_empty(), "{seen:?}");
        assert_eq!(
            got,
            Err("the transport's answer is refused: Rec(Size)".to_owned())
        );
    }
}

/// A datagram transport that declares `D_FLUSH` and `D_PACED`.
mod paced_transport {
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::Out;
    use busbar_plugin_sdk::transport::{self as t, tag, ConnInfo};
    use busbar_plugin_sdk::Transport;

    pub struct Paced;

    impl Open for Paced {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Self)
        }

        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }

        fn describe(d: &mut Describe<'_>) {
            d.methods(t::M_BEGIN)
                .facts(t::FB_DATAGRAM)
                .schema(r#"{"type":"object"}"#)
                .item(tag::D_FLUSH, b"")
                .item(tag::D_PACED, b"");
        }
    }

    impl Transport for Paced {
        type Session = ();

        fn begin(&self, _h: &Host, _conn: &ConnInfo<'_>, _out: &mut Out<'_>) -> Result<(), Fail> {
            Ok(())
        }
    }

    busbar_plugin_sdk::plugin!(Transport, Paced, name: "host-paced-transport");
}

#[test]
fn a_transport_states_the_media_pieces_it_declared() {
    let linked = crate::Linked {
        alias: "host-paced-transport",
        plugin: &paced_transport::PLUGIN,
    };
    let image = crate::admit(linked, 0).expect("admit the transport");
    let paced = Transport::open(&image, "paced").expect("open the transport");
    assert_eq!(paced.media(), (true, true));
    let plain = crate::instance::test_stub::opened("plain");
    assert_eq!(plain.media(), (false, false));
}
