// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Unit tests for `AnswerSlab` layout, Q24 custody, single-pass validation, and host codec parity.

use super::*;
#[cfg(feature = "answer-slab")]
use crate::records::{Fixed, Full, RawWrite, RecErr, Records, Reply, Writer, tag as g};

#[cfg(feature = "answer-slab")]
struct SpySink {
    buf: Vec<u8>,
    plain_ranges: Vec<(usize, usize)>,
    secret_ranges: Vec<(usize, usize)>,
}

#[cfg(feature = "answer-slab")]
impl SpySink {
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            plain_ranges: Vec::new(),
            secret_ranges: Vec::new(),
        }
    }

    fn only_slab_body(&self) -> &[u8] {
        let mut recs = Records::new(&self.buf);
        let rec = recs.next().expect("one record").expect("well-framed");
        assert_eq!(rec.tag, g::ANSWER_SLAB);
        assert!(recs.next().is_none());
        rec.body
    }
}

#[cfg(feature = "answer-slab")]
impl RawWrite for SpySink {
    fn written(&self) -> usize {
        self.buf.len()
    }
    fn room(&mut self, _need: usize) -> Result<(), Full> {
        Ok(())
    }
    fn append(&mut self, bytes: &[u8]) {
        let start = self.buf.len();
        self.buf.extend_from_slice(bytes);
        if !bytes.is_empty() {
            self.plain_ranges.push((start, self.buf.len()));
        }
    }
    fn append_secret(&mut self, bytes: &[u8]) {
        let start = self.buf.len();
        self.buf.extend_from_slice(bytes);
        if !bytes.is_empty() {
            self.secret_ranges.push((start, self.buf.len()));
        }
    }
    fn patch(&mut self, at: usize, bytes: &[u8]) {
        self.buf[at..at + bytes.len()].copy_from_slice(bytes);
    }
    fn truncate(&mut self, len: usize) {
        if let Some(tail) = self.buf.get_mut(len..) {
            crate::secure::wipe(tail);
        }
        self.buf.truncate(len);
    }
}

#[test]
fn layout_and_ffi_shim_constants_match() {
    assert_eq!(size_of::<Span>(), 8);
    assert_eq!(size_of::<AnswerSlab>(), 88);
    assert_eq!(size_of::<FactSlot>(), 16);
    assert_eq!(size_of::<UsageSlot>(), 16);
    assert_eq!(size_of::<PartSlot>(), 24);
    assert_eq!(size_of::<PairSlot>(), 20);
    assert_eq!(TAG_ANSWER_SLAB, 0x0063);
    assert_eq!(crate::ffi::shim::TAG_ANSWER_SLAB, TAG_ANSWER_SLAB);
    assert_eq!(crate::ffi::shim::SLAB_HEADER_LEN, size_of::<AnswerSlab>());
    assert_eq!(crate::ffi::shim::SLAB_VERSION, SLAB_VERSION);
    assert_eq!(
        crate::ffi::shim::SLAB_FLAG_FINISH_CLOSED,
        flags::FINISH_CLOSED
    );
}

#[cfg(feature = "answer-slab")]
#[test]
fn q24_custody_routes_only_secrets_to_append_secret_and_enforces_secret_at() {
    let mut b = SlabBuilder::new(op::PLANE_PIECE_UPSTREAM);
    b.status(200)
        .pair("content-type", b"application/json", pair_flags::UTF8)
        .pair("authorization", b"Bearer sk-secret-canary", 0)
        .body_secret(b"{\"secret\":\"payload\"}")
        .flag(flags::END | flags::FINISH_CLOSED);

    let mut spy = SpySink::new();
    b.finish_raw(&mut spy).expect("finish");

    let secret_bytes: Vec<u8> = spy
        .secret_ranges
        .iter()
        .flat_map(|&(a, e)| spy.buf[a..e].iter().copied())
        .collect();
    let plain_bytes: Vec<u8> = spy
        .plain_ranges
        .iter()
        .flat_map(|&(a, e)| spy.buf[a..e].iter().copied())
        .collect();

    assert!(
        secret_bytes
            .windows(b"sk-secret-canary".len())
            .any(|w| w == b"sk-secret-canary"),
        "secret header must be written via append_secret"
    );
    assert!(
        !plain_bytes
            .windows(b"sk-secret-canary".len())
            .any(|w| w == b"sk-secret-canary"),
        "secret header must never touch plain append"
    );
    assert!(
        secret_bytes
            .windows(b"payload".len())
            .any(|w| w == b"payload"),
        "body_secret must be written via append_secret"
    );
    assert!(
        plain_bytes
            .windows(b"application/json".len())
            .any(|w| w == b"application/json"),
        "public content-type stays in plain region"
    );

    let body = spy.only_slab_body();
    let v = validate_slab(body).expect("valid slab");
    assert_eq!(v.header().status, 200);
    assert!(v.is_secret_span(v.header().body));
    for (name, _val, slot) in v.pairs() {
        if name == "authorization" {
            assert_eq!(slot.flags & pair_flags::PUBLIC, 0);
            assert!(v.is_secret_span(slot.value));
        } else {
            assert_ne!(slot.flags & pair_flags::PUBLIC, 0);
            assert!(!v.is_secret_span(slot.value));
        }
    }

    // Mutate BODY_SECRET off while body span remains >= secret_at -> must reject.
    let mut tampered = body.to_vec();
    let flags_off = core::mem::offset_of!(AnswerSlab, flags);
    let mut hdr_flags = u32::from_le_bytes(tampered[flags_off..flags_off + 4].try_into().unwrap());
    hdr_flags &= !flags::BODY_SECRET;
    tampered[flags_off..flags_off + 4].copy_from_slice(&hdr_flags.to_le_bytes());
    assert_eq!(validate_slab(&tampered).err(), Some(RecErr::Size));
}

#[cfg(feature = "answer-slab")]
#[test]
fn ext_records_automatically_detects_secret_tags() {
    let mut sensitive = Reply::new();
    sensitive
        .put_pair(g::PAIR, "authorization", b"Bearer sk-ext-canary")
        .expect("pair");
    let mut b = SlabBuilder::new(op::PLANE_REQUEST);
    b.flag(flags::FORWARD).ext_records(1, sensitive.as_bytes());
    let mut spy = SpySink::new();
    b.finish_raw(&mut spy).expect("finish");
    let secret_bytes: Vec<u8> = spy
        .secret_ranges
        .iter()
        .flat_map(|&(a, e)| spy.buf[a..e].iter().copied())
        .collect();
    assert!(
        secret_bytes
            .windows(b"sk-ext-canary".len())
            .any(|w| w == b"sk-ext-canary"),
        "sensitive ext record must be written via append_secret without caller bool"
    );
}

#[cfg(feature = "answer-slab")]
#[test]
fn custom_method_validates_ext_record_zero_and_forbids_duplicates() {
    let mut b = SlabBuilder::new(op::TRANSPORT_INGEST);
    b.taken(16)
        .stream(1)
        .flag(flags::T_HEAD | flags::T_END_STREAM)
        .method_str("PROPFIND")
        .path("/dav");
    let mut spy = SpySink::new();
    b.finish_raw(&mut spy).expect("finish");
    let body = spy.only_slab_body();
    let v = validate_slab(body).expect("valid custom method slab");
    assert_eq!(v.method_str(), Some("PROPFIND"));
    assert!(
        v.ext_records().next().is_none(),
        "ext_records skips consumed H_METHOD record 0"
    );

    // Replace ext record 0 tag with TEXT -> must reject.
    let mut bad = body.to_vec();
    let ext_at = v.header().ext_at as usize;
    bad[ext_at..ext_at + 2].copy_from_slice(&g::TEXT.to_le_bytes());
    assert_eq!(validate_slab(&bad).err(), Some(RecErr::Size));

    // Set method_id = CUSTOM with n_ext = 0 -> must reject.
    let mut no_ext = SlabBuilder::new(op::TRANSPORT_INGEST);
    no_ext
        .taken(8)
        .stream(1)
        .flag(flags::T_HEAD | flags::T_END_STREAM)
        .method(method::CUSTOM)
        .path("/dav");
    let mut spy2 = SpySink::new();
    no_ext.finish_raw(&mut spy2).expect("finish");
    assert_eq!(
        validate_slab(spy2.only_slab_body()).err(),
        Some(RecErr::Size)
    );
}

#[cfg(feature = "answer-slab")]
#[test]
fn validator_rejects_padding_parity_gaps_and_bad_msg_flags() {
    // Non-zero padding between lists and arena -> RecErr::Reserved.
    let mut b = SlabBuilder::new(op::PLANE_END);
    b.usage("tokens", 42);
    let mut spy = SpySink::new();
    b.finish_raw(&mut spy).expect("finish");
    let mut bad_pad = spy.only_slab_body().to_vec();
    // Corrupt _r0 -> RecErr::Reserved.
    let r0_off = core::mem::offset_of!(AnswerSlab, _r0);
    bad_pad[r0_off] = 1;
    assert_eq!(validate_slab(&bad_pad).err(), Some(RecErr::Reserved));

    // PLANE_END with pairs -> rejected.
    let mut end_pairs = SlabBuilder::new(op::PLANE_END);
    end_pairs.pair("content-type", b"text/plain", 0);
    let mut s1 = SpySink::new();
    end_pairs.finish_raw(&mut s1).expect("finish");
    assert_eq!(validate_slab(s1.only_slab_body()).err(), Some(RecErr::Size));

    // PLANE_UPSTREAM with PLANE_MSG -> rejected.
    let mut up_msg = SlabBuilder::new(op::PLANE_UPSTREAM);
    up_msg.plane_msg(false, crate::plane::MSG_TEXT, b"hi");
    let mut s2 = SpySink::new();
    up_msg.finish_raw(&mut s2).expect("finish");
    assert_eq!(validate_slab(s2.only_slab_body()).err(), Some(RecErr::Size));

    // PLANE_RENDER with UPSTREAM pair -> rejected.
    let mut render_up = SlabBuilder::new(op::PLANE_RENDER);
    render_up.status(200).flag(flags::END).pair(
        "content-type",
        b"text/plain",
        pair_flags::UPSTREAM,
    );
    let mut s3 = SpySink::new();
    render_up.finish_raw(&mut s3).expect("finish");
    assert_eq!(validate_slab(s3.only_slab_body()).err(), Some(RecErr::Size));

    // FORWARD + PLANE_MSG -> rejected.
    let mut fwd_msg = SlabBuilder::new(op::PLANE_REQUEST);
    fwd_msg
        .flag(flags::FORWARD)
        .plane_msg(false, crate::plane::MSG_TEXT, b"no");
    let mut s4 = SpySink::new();
    fwd_msg.finish_raw(&mut s4).expect("finish");
    assert_eq!(validate_slab(s4.only_slab_body()).err(), Some(RecErr::Size));

    // FINISH_CLOSED + PLANE_UP_MSG -> rejected.
    let mut fc_up = SlabBuilder::new(op::PLANE_PIECE_CLIENT);
    fc_up
        .flag(flags::FINISH_CLOSED)
        .plane_msg(true, crate::plane::MSG_TEXT, b"no");
    let mut s5 = SpySink::new();
    fc_up.finish_raw(&mut s5).expect("finish");
    assert_eq!(validate_slab(s5.only_slab_body()).err(), Some(RecErr::Size));

    // TRANSPORT_INGEST STREAM_BODY with MSG_TEXT | MSG_BINARY -> rejected.
    let mut bad_msg = SlabBuilder::new(op::TRANSPORT_INGEST);
    bad_msg.taken(4).stream_body(
        1,
        crate::transport::MSG_TEXT | crate::transport::MSG_BINARY,
        b"bad",
    );
    let mut s6 = SpySink::new();
    bad_msg.finish_raw(&mut s6).expect("finish");
    assert_eq!(validate_slab(s6.only_slab_body()).err(), Some(RecErr::Size));

    // TRANSPORT_INGEST with T_TRAILERS -> rejected (removed from allow mask).
    let mut bad_tr = SlabBuilder::new(op::TRANSPORT_INGEST);
    bad_tr.taken(0).flag(flags::T_TRAILERS);
    let mut s7 = SpySink::new();
    bad_tr.finish_raw(&mut s7).expect("finish");
    assert_eq!(validate_slab(s7.only_slab_body()).err(), Some(RecErr::Size));

    // TRANSPORT_INGEST with pairs without T_HEAD -> rejected.
    let mut no_head = SlabBuilder::new(op::TRANSPORT_INGEST);
    no_head.taken(0).pair("content-type", b"text/plain", 0);
    let mut s8 = SpySink::new();
    no_head.finish_raw(&mut s8).expect("finish");
    assert_eq!(validate_slab(s8.only_slab_body()).err(), Some(RecErr::Size));
}

#[cfg(feature = "answer-slab")]
#[test]
fn sink_write_slab_works_on_reply_and_fixed_writers() {
    use crate::typed::transport::Sink as _;

    let mut b = SlabBuilder::new(op::TRANSPORT_EMIT);
    b.stream_opened(1)
        .wire_end(1, crate::transport::END_FLUSH, 0);

    let mut reply = Reply::new();
    reply.write_slab(&b).expect("Reply Sink::write_slab");
    let rec = Records::new(reply.as_bytes()).next().unwrap().unwrap();
    assert_eq!(rec.tag, g::ANSWER_SLAB);
    assert!(validate_slab(rec.body).is_ok());

    let mut storage = [0u8; 512];
    let mut fixed = Fixed::new(&mut storage);
    fixed.write_slab(&b).expect("Fixed Sink::write_slab");
    let rec2 = Records::new(fixed.as_bytes()).next().unwrap().unwrap();
    assert_eq!(rec2.tag, g::ANSWER_SLAB);
    assert_eq!(rec.body, rec2.body);
}

#[cfg(all(feature = "host", feature = "answer-slab"))]
mod host_codec_tests {
    use super::*;
    use crate::fail::FaultReason;
    use crate::host_side::codec::plane::answer::{Call as PCall, Silent, decode_answer};
    use crate::host_side::codec::plane::out::PlaneOut;
    use crate::host_side::codec::plane::usage::Declaration;
    use crate::host_side::codec::transport::{Bad, Call as TCall, TransportOut, decode_batch};
    use crate::plane as p;
    use crate::transport as t;
    use crate::wire::Wire;

    #[test]
    fn plane_and_transport_reject_undeclared_answer_slab() {
        let mut pb = SlabBuilder::new(op::PLANE_END);
        pb.usage("tokens", 10);
        let mut preply = Reply::new();
        pb.finish_raw(&mut preply).expect("slab");
        let err = decode_answer(
            PCall::End,
            false,
            Declaration::legacy(),
            Records::new(preply.as_bytes()),
            &mut |_| {},
            &mut Silent,
        );
        assert_eq!(err, Err(FaultReason::UnknownTag(g::ANSWER_SLAB)));

        let mut tb = SlabBuilder::new(op::TRANSPORT_INGEST);
        tb.taken(0);
        let mut treply = Reply::new();
        tb.finish_raw(&mut treply).expect("slab");
        let mut wire = Wire::new();
        let terr = decode_batch(
            Records::new(treply.as_bytes()),
            TCall::Ingest { input: 0 },
            &mut wire,
        );
        assert_eq!(terr.err(), Some(Bad::Tag(g::ANSWER_SLAB)));
    }

    #[test]
    fn plane_slab_ordering_ext_seen_and_w_needs_parity() {
        // Message ordering: Msg arrives BEFORE Trailers and End; FinishClosed arrives last.
        let mut b = SlabBuilder::new(op::PLANE_PIECE_UPSTREAM);
        b.status(200)
            .pair("content-type", b"text/plain", 0)
            .plane_msg(false, p::MSG_TEXT | p::MSG_FIN, b"hello")
            .flag(flags::TRAILERS | flags::END | flags::FINISH_CLOSED)
            .pair("x-request-id", b"r1", pair_flags::TRAILER);
        let mut reply = Reply::new();
        b.finish_raw(&mut reply).expect("slab");

        let mut order = Vec::new();
        let decl = Declaration::legacy().with_answer_slab(true);
        decode_answer(
            PCall::Piece(p::FROM_UPSTREAM),
            false,
            decl,
            Records::new(reply.as_bytes()),
            &mut |out| match out {
                PlaneOut::Respond { .. } => order.push("respond"),
                PlaneOut::Header(k, _) => order.push(if k == "x-request-id" {
                    "trailer-hdr"
                } else {
                    "hdr"
                }),
                PlaneOut::Msg { .. } => order.push("msg"),
                PlaneOut::Trailers => order.push("trailers"),
                PlaneOut::End => order.push("end"),
                PlaneOut::FinishClosed => order.push("finish_closed"),
                _ => order.push("other"),
            },
            &mut Silent,
        )
        .expect("valid plane piece slab");
        assert_eq!(
            order,
            [
                "respond",
                "hdr",
                "msg",
                "trailers",
                "trailer-hdr",
                "end",
                "finish_closed"
            ]
        );

        // `ext_at` RESPOND alongside slab FORWARD must fail via shared `Seen`.
        let mut ext = Reply::new();
        ext.put_pod(
            p::tag::RESPOND,
            &p::Respond {
                status: 200,
                flags: 0,
            },
        )
        .expect("respond");
        let mut conflict = SlabBuilder::new(op::PLANE_REQUEST);
        conflict.flag(flags::FORWARD).ext_records(1, ext.as_bytes());
        let mut c_reply = Reply::new();
        conflict.finish_raw(&mut c_reply).expect("slab");
        assert!(
            decode_answer(
                PCall::Request,
                false,
                decl,
                Records::new(c_reply.as_bytes()),
                &mut |_| {},
                &mut Silent,
            )
            .is_err()
        );

        // W_NEEDS with "+1" must fail digits-only check.
        let want_keys: Vec<Box<str>> = vec!["gpu".into()];
        let decl_w = Declaration::legacy()
            .with_answer_slab(true)
            .with_wants(&want_keys);
        let mut bad_need = SlabBuilder::new(op::PLANE_REQUEST);
        bad_need
            .flag(flags::FORWARD)
            .fact_text(p::W_NEEDS, "gpu=+1");
        let mut n_reply = Reply::new();
        bad_need.finish_raw(&mut n_reply).expect("slab");
        assert!(
            decode_answer(
                PCall::Request,
                false,
                decl_w,
                Records::new(n_reply.as_bytes()),
                &mut |_| {},
                &mut Silent,
            )
            .is_err()
        );
    }

    #[test]
    fn transport_slab_delivers_slab_head_in_order_and_encodes_identically() {
        let mut b = SlabBuilder::new(op::TRANSPORT_INGEST);
        b.taken(64)
            .stream(1)
            .flag(flags::T_HEAD | flags::T_STREAM_END)
            .method(method::POST)
            .path("/v1/chat")
            .fact_text(u32::from(g::H_SCHEME), "https")
            .fact_text(u32::from(g::H_AUTHORITY), "api.example")
            .pair_known(known_header::CONTENT_TYPE, b"application/json", 0)
            .pair("authorization", b"Bearer sk-tr", 0)
            .body_secret(b"{}");
        let mut reply = Reply::new();
        b.finish_raw(&mut reply).expect("slab");

        let mut wire = Wire::new().with_answer_slab(true);
        let batch = decode_batch(
            Records::new(reply.as_bytes()),
            TCall::Ingest { input: 64 },
            &mut wire,
        )
        .expect("decode transport slab");

        let mut items = Vec::new();
        let mut encoded_head = Reply::new();
        for item in batch {
            match item {
                TransportOut::Taken(n) => items.push(format!("taken:{n}")),
                TransportOut::SlabHead {
                    stream,
                    end_stream,
                    slab,
                } => {
                    encode_slab_head(slab, &mut encoded_head).expect("encode head");
                    items.push(format!("slab_head:{stream}:{end_stream}"));
                }
                TransportOut::StreamBody { stream, bytes, .. } => {
                    items.push(format!("body:{stream}:{}", bytes.len()));
                }
                TransportOut::StreamEnd(stream) => items.push(format!("end:{stream}")),
                _ => items.push("other".into()),
            }
        }
        assert_eq!(
            items,
            ["taken:64", "slab_head:1:false", "body:1:2", "end:1"]
        );

        let head_tags: Vec<u16> = Records::new(encoded_head.as_bytes())
            .map(|r| r.unwrap().tag)
            .collect();
        assert_eq!(
            head_tags,
            [
                g::H_METHOD,
                g::H_PATH,
                g::H_SCHEME,
                g::H_AUTHORITY,
                g::PAIR,
                g::PAIR
            ]
        );

        // Emit crossing with StreamOpened + WirePart + WireEnd.
        wire.asked(0, t::E_HEAD | t::E_BODY | t::E_END, 2, &[]);
        let mut eb = SlabBuilder::new(op::TRANSPORT_EMIT);
        eb.stream_opened(7)
            .wire_control(7, b"POST / HTTP/1.1\r\n\r\n")
            .wire_payload(7, b"{}")
            .wire_end(7, t::END_FLUSH, 0);
        let mut ereply = Reply::new();
        eb.finish_raw(&mut ereply).expect("emit slab");
        let ebatch = decode_batch(
            Records::new(ereply.as_bytes()),
            TCall::Emit {
                piece: t::E_HEAD | t::E_BODY | t::E_END,
                stream: 0,
                head: &[],
            },
            &mut wire,
        )
        .expect("decode emit slab");
        assert_eq!(ebatch.len(), 4);
    }

    #[test]
    fn encode_slab_head_marks_secret_for_long_path_with_only_public_headers() {
        // Path > 256 bytes forces `Reply` regrowth before any header is written; even with ONLY
        // public headers, `dst` must be marked secret up front so the path/query is wiped (Q24).
        let long_path = format!("/v1/chat/completions?key={}", "s".repeat(300));
        let mut b = SlabBuilder::new(op::TRANSPORT_INGEST);
        b.taken(64)
            .stream(1)
            .flag(flags::T_HEAD | flags::T_END_STREAM)
            .method(method::GET)
            .path(&long_path)
            .pair_known(known_header::CONTENT_TYPE, b"application/json", 0)
            .pair_known(known_header::HOST, b"api.example", 0);
        let mut wire_reply = Reply::new();
        assert!(!wire_reply.is_secret());
        b.finish_raw(&mut wire_reply).expect("slab");
        assert!(wire_reply.is_secret());

        let mut spy = SpySink::new();
        b.finish_raw(&mut spy).expect("spy slab");
        let secret_bytes: Vec<u8> = spy
            .secret_ranges
            .iter()
            .flat_map(|&(a, e)| spy.buf[a..e].iter().copied())
            .collect();
        assert!(
            secret_bytes.windows(b"?key=".len()).any(|w| w == b"?key="),
            "request path query must use append_secret"
        );

        let slab_rec = Records::new(wire_reply.as_bytes())
            .next()
            .expect("one record")
            .expect("valid");
        let validated = validate_slab(slab_rec.body).expect("valid slab");

        let mut dst = Reply::new();
        assert!(!dst.is_secret());
        encode_slab_head(validated, &mut dst).expect("encode head");
        assert!(dst.is_secret());

        let mut recs = Records::new(dst.as_bytes());
        assert_eq!(recs.next().unwrap().unwrap().text().unwrap(), "GET");
        assert_eq!(recs.next().unwrap().unwrap().text().unwrap(), long_path);
        assert_eq!(recs.next().unwrap().unwrap().tag, g::PAIR);
        assert_eq!(recs.next().unwrap().unwrap().tag, g::PAIR);
        assert!(recs.next().is_none());
        dst.clear();
        assert!(!dst.is_secret());
        wire_reply.clear();
        assert!(!wire_reply.is_secret());
    }

    #[test]
    fn rejects_transport_stray_path_unsupported_facts_ext_metrics_and_post_terminal_ext() {
        // 1. Transport `HAS_PATH` without `T_HEAD` must be refused.
        let mut bad_path = SlabBuilder::new(op::TRANSPORT_INGEST);
        bad_path.taken(8).stream(1).path("/orphan");
        let mut reply = Reply::new();
        bad_path.finish_raw(&mut reply).expect("slab");
        let rec = Records::new(reply.as_bytes()).next().unwrap().unwrap();
        assert!(validate_slab(rec.body).is_err());

        // 2. Unsupported / numeric transport head facts must be refused.
        let mut bad_fact = SlabBuilder::new(op::TRANSPORT_INGEST);
        bad_fact
            .taken(8)
            .stream(1)
            .flag(flags::T_HEAD)
            .method(method::GET)
            .path("/")
            .fact_u64(u32::from(g::H_SCHEME), 42);
        let mut reply2 = Reply::new();
        bad_fact.finish_raw(&mut reply2).expect("slab");
        let rec2 = Records::new(reply2.as_bytes()).next().unwrap().unwrap();
        assert!(validate_slab(rec2.body).is_err());

        // 3. Transport `PartSlot::STREAM_BODY` is delivered before `T_STREAM_END`.
        let mut order_b = SlabBuilder::new(op::TRANSPORT_INGEST);
        order_b
            .taken(16)
            .stream(3)
            .flag(flags::T_HEAD | flags::T_STREAM_END)
            .method(method::POST)
            .path("/")
            .stream_body(3, 0, b"chunk");
        let mut reply3 = Reply::new();
        order_b.finish_raw(&mut reply3).expect("slab");
        let mut wire = Wire::new().with_answer_slab(true);
        let batch = decode_batch(
            Records::new(reply3.as_bytes()),
            TCall::Ingest { input: 16 },
            &mut wire,
        )
        .expect("decode ordered body + end");
        let kinds: Vec<&str> = batch
            .map(|o| match o {
                TransportOut::Taken(_) => "taken",
                TransportOut::SlabHead { .. } => "head",
                TransportOut::StreamBody { .. } => "body",
                TransportOut::StreamEnd(_) => "end",
                _ => "other",
            })
            .collect();
        assert_eq!(kinds, ["taken", "head", "body", "end"]);

        // 3b. PartSlot::STREAM_END followed by STREAM_BODY or duplicate STREAM_END on same stream fails.
        let mut bad_part_order = SlabBuilder::new(op::TRANSPORT_INGEST);
        bad_part_order
            .taken(8)
            .stream(5)
            .stream_end(5)
            .stream_body(5, 0, b"late");
        let mut reply3b = Reply::new();
        bad_part_order.finish_raw(&mut reply3b).expect("slab");
        let mut wire3b = Wire::new().with_answer_slab(true);
        assert!(
            decode_batch(
                Records::new(reply3b.as_bytes()),
                TCall::Ingest { input: 8 },
                &mut wire3b,
            )
            .is_err()
        );

        // 4. Transport slab `ext_at` rejects `METRIC` and duplicate `CLOSE`.
        let mut ext_metric = Reply::new();
        ext_metric.put_metric(1, 0, 1.0, &[]).expect("metric");
        let mut bm = SlabBuilder::new(op::TRANSPORT_INGEST);
        bm.taken(4).ext_records(1, ext_metric.as_bytes());
        let mut reply4 = Reply::new();
        bm.finish_raw(&mut reply4).expect("slab");
        let mut wire4 = Wire::new().with_answer_slab(true);
        assert!(
            decode_batch(
                Records::new(reply4.as_bytes()),
                TCall::Ingest { input: 4 },
                &mut wire4,
            )
            .is_err()
        );

        let mut ext_close = Reply::new();
        ext_close
            .put_pod(
                t::tag::CLOSE,
                &t::CloseRec {
                    how: t::CLOSE_GRACEFUL,
                    _r: 0,
                },
            )
            .expect("close");
        let mut bc = SlabBuilder::new(op::TRANSPORT_INGEST);
        bc.taken(4)
            .flag(flags::T_CLOSE_GRACEFUL)
            .ext_records(1, ext_close.as_bytes());
        let mut reply5 = Reply::new();
        bc.finish_raw(&mut reply5).expect("slab");
        let mut wire5 = Wire::new().with_answer_slab(true);
        assert!(
            decode_batch(
                Records::new(reply5.as_bytes()),
                TCall::Ingest { input: 4 },
                &mut wire5,
            )
            .is_err()
        );

        // 5. Plane slab rejects extension `t::MSG` when primary already set `END`.
        let mut ext_msg = Reply::new();
        ext_msg
            .put_pod_tail(
                p::tag::MSG,
                &crate::records::U32Rec { value: 0, _r: 0 },
                b"late",
            )
            .expect("msg");
        let mut bp = SlabBuilder::new(op::PLANE_REQUEST);
        bp.flag(flags::RESPOND | flags::END)
            .status(200)
            .ext_records(1, ext_msg.as_bytes());
        let mut reply6 = Reply::new();
        bp.finish_raw(&mut reply6).expect("slab");
        let decl = Declaration::legacy().with_answer_slab(true);
        assert!(
            decode_answer(
                PCall::Request,
                false,
                decl,
                Records::new(reply6.as_bytes()),
                &mut |_| {},
                &mut Silent,
            )
            .is_err()
        );

        // 6. Body span straddling `secret_at` is rejected.
        let mut bs = SlabBuilder::new(op::PLANE_REQUEST);
        bs.flag(flags::RESPOND | flags::END)
            .status(200)
            .body(b"plain")
            .pair("authorization", b"Bearer sk-boundary", 0);
        let mut reply7 = Reply::new();
        bs.finish_raw(&mut reply7).expect("slab");
        let mut raw = Records::new(reply7.as_bytes())
            .next()
            .unwrap()
            .unwrap()
            .body
            .to_vec();
        let (mut hdr, _) = AnswerSlab::read_from_prefix(&raw).expect("hdr");
        hdr.body.len = hdr.secret_at - hdr.body.off + 2;
        raw[..size_of::<AnswerSlab>()].copy_from_slice(hdr.as_bytes());
        assert!(validate_slab(&raw).is_err());
    }
}

#[test]
fn every_ratelimit_header_is_public_whatever_its_length() {
    for name in [
        "x-ratelimit-limit",
        "x-ratelimit-reset",
        "X-RateLimit-Remaining",
        "x-ratelimit-remaini",
        "x-ratelimit-limit-tokens",
        "x-ratelimit-limit-request",
        "x-busbar-route-policy",
        "x-content-type-options",
    ] {
        assert!(is_public_header(name), "{name}");
    }
    for name in [
        "x-api-key-of-tenant",
        "x-ratelimits-secret",
        "x-auth-token-value-x",
    ] {
        assert!(!is_public_header(name), "{name}");
    }
}

/// Once the slab's header ended the upstream exchange, no extension record may add to it: it would be delivered
/// after the end.
#[cfg(all(feature = "host", feature = "answer-slab"))]
#[test]
fn an_ended_upstream_exchange_takes_no_more_records() {
    use crate::fail::FaultReason;
    use crate::host_side::codec::plane::answer::{Call, Silent, decode_answer, misplaced};
    use crate::host_side::codec::plane::usage::Declaration;
    use crate::plane as p;

    let judge = |call: Call, op: u16, bits: u32, ext: &Reply| -> Result<(), FaultReason> {
        let n = Records::new(ext.as_bytes()).count();
        let mut slab = SlabBuilder::new(op);
        slab.flag(bits)
            .ext_records(u16::try_from(n).expect("few"), ext.as_bytes());
        let mut reply = Reply::new();
        slab.finish_raw(&mut reply).expect("slab");
        decode_answer(
            call,
            false,
            Declaration::legacy()
                .with_answer_slab(true)
                .with_single_ask(true),
            Records::new(reply.as_bytes()),
            &mut |_| {},
            &mut Silent,
        )
    };
    let mut pair = Reply::new();
    pair.put_pair(g::PAIR, "x-late", b"v").expect("fits");
    let mut carrier = Reply::new();
    let default = p::UpCarrier {
        carrier: p::CARRIER_DEFAULT,
        outbound: 0,
    };
    carrier.put_pod(p::tag::UP_CARRIER, &default).expect("fits");
    let inline = flags::FORWARD | flags::UP_END;
    for (ext, tag) in [(&pair, g::PAIR), (&carrier, p::tag::UP_CARRIER)] {
        for end in [flags::UP_END, flags::UP_CUT] {
            assert_eq!(
                judge(Call::Upstream, op::PLANE_UPSTREAM, end, ext),
                Err(misplaced(tag))
            );
        }
        assert_eq!(judge(Call::Upstream, op::PLANE_UPSTREAM, 0, ext), Ok(()));
        assert_eq!(
            judge(Call::Request, op::PLANE_REQUEST, inline, ext),
            Err(misplaced(tag))
        );
    }
    // In a piece's answer a PAIR is the client's.
    let piece = Call::Piece(p::FROM_UPSTREAM);
    assert_eq!(
        judge(piece, op::PLANE_PIECE_UPSTREAM, flags::UP_END, &pair),
        Ok(())
    );
}
