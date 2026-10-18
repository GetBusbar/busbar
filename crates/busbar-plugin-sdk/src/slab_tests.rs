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
    /// `append_secret` calls, the empty ones too.
    secret_calls: usize,
}

#[cfg(feature = "answer-slab")]
impl SpySink {
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            plain_ranges: Vec::new(),
            secret_ranges: Vec::new(),
            secret_calls: 0,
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
        self.secret_calls += 1;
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
fn ext_records_that_nest_secrets_are_copied_in_custody() {
    use crate::plane as p;

    let mut nested = Reply::new();
    nested
        .put_pair(g::PAIR, "authorization", b"Bearer sk-nested-canary")
        .expect("pair");
    let mut commit = Reply::new();
    let head = p::CommitRec { check: 1, _r: 0 };
    commit
        .put_pod_tail(p::tag::COMMIT, &head, nested.as_bytes())
        .expect("commit");
    let mut channel = Reply::new();
    let head = p::ChanRec {
        exchange: 1,
        carrier: p::CARRIER_DEFAULT,
        flags: 0,
        framing: 0,
    };
    channel
        .put_pod_tail(p::tag::CHANNEL, &head, nested.as_bytes())
        .expect("channel");
    let mut push_target = Reply::new();
    let head = p::PushTargetRec {
        check: 1,
        flags: 0,
        ttl_s: 60,
    };
    push_target
        .put_pod_tail(p::tag::PUSH_TARGET, &head, nested.as_bytes())
        .expect("push target");

    for ext in [&commit, &channel, &push_target] {
        let mut b = SlabBuilder::new(op::PLANE_PIECE_CLIENT);
        b.ext_records(1, ext.as_bytes());
        let mut spy = SpySink::new();
        b.finish_raw(&mut spy).expect("finish");
        let secret_bytes: Vec<u8> = spy
            .secret_ranges
            .iter()
            .flat_map(|&(a, e)| spy.buf[a..e].iter().copied())
            .collect();
        assert!(
            secret_bytes
                .windows(b"sk-nested-canary".len())
                .any(|w| w == b"sk-nested-canary"),
            "a secret nested in an ext record must be written via append_secret"
        );
    }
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

    // A second H_METHOD behind record 0 -> must reject; any other head record there is fine.
    for (tag, refused) in [(g::H_METHOD, true), (g::H_SCHEME, false)] {
        let mut ext = Reply::new();
        ext.put_text(tag, "PUT").expect("fits");
        let mut twice = SlabBuilder::new(op::TRANSPORT_INGEST);
        twice
            .taken(8)
            .stream(1)
            .flag(flags::T_HEAD | flags::T_END_STREAM)
            .method_str("PROPFIND")
            .path("/dav")
            .ext_records(1, ext.as_bytes());
        let mut spy3 = SpySink::new();
        twice.finish_raw(&mut spy3).expect("finish");
        assert_eq!(validate_slab(spy3.only_slab_body()).is_err(), refused);
    }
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
        // A path longer than the smallest block (256 bytes) with ONLY public headers: `dst` must be
        // marked secret up front so the path/query is wiped (Q24).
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
        crate::secure::reset_copied_bytes();
        encode_slab_head(validated, &mut dst).expect("encode head");
        assert!(dst.is_secret());
        // The head is one block from the start: only the path is copied in custody, nothing is moved.
        assert_eq!(crate::secure::copied_bytes(), long_path.len());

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
        // Each half of the rule alone: another key with good text, and a number that is also a good (empty) span.
        for (key, text, refused) in [
            (g::H_SCHEME, true, false),
            (g::H_STATUS, true, true),
            (g::H_SCHEME, false, true),
        ] {
            let mut fact = SlabBuilder::new(op::TRANSPORT_INGEST);
            fact.taken(8)
                .stream(1)
                .flag(flags::T_HEAD)
                .method(method::GET)
                .path("/");
            if text {
                fact.fact_text(u32::from(key), "https");
            } else {
                fact.fact_u64(u32::from(key), 0);
            }
            let mut reply = Reply::new();
            fact.finish_raw(&mut reply).expect("slab");
            let rec = Records::new(reply.as_bytes()).next().unwrap().unwrap();
            assert_eq!(validate_slab(rec.body).is_err(), refused);
        }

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

        for (second, refused) in [(5, true), (7, false)] {
            let mut ends = SlabBuilder::new(op::TRANSPORT_INGEST);
            ends.taken(8).stream(5).stream_end(5).stream_end(second);
            let mut reply = Reply::new();
            ends.finish_raw(&mut reply).expect("slab");
            let decoded = decode_batch(
                Records::new(reply.as_bytes()),
                TCall::Ingest { input: 8 },
                &mut Wire::new().with_answer_slab(true),
            );
            assert_eq!(decoded.is_err(), refused);
        }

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
        // Stated as a secret body, so only the straddle can refuse it.
        hdr.flags |= flags::BODY_SECRET;
        hdr.body.len = hdr.secret_at - hdr.body.off + 2;
        raw[..size_of::<AnswerSlab>()].copy_from_slice(hdr.as_bytes());
        assert!(validate_slab(&raw).is_err());
    }

    /// One line per item a plane slab hands over, in order.
    fn plane_items(call: PCall, b: &SlabBuilder<'_>) -> Vec<String> {
        let mut reply = Reply::new();
        b.finish_raw(&mut reply).expect("slab");
        let mut items = Vec::new();
        let decoded = decode_answer(
            call,
            false,
            Declaration::legacy().with_answer_slab(true),
            Records::new(reply.as_bytes()),
            &mut |out| {
                items.push(match out {
                    PlaneOut::Respond { status } => format!("respond {status}"),
                    PlaneOut::Header(name, _) => format!("header {name}"),
                    PlaneOut::Body(bytes) => format!("body {}", bytes.len()),
                    PlaneOut::Msg { bytes, .. } => format!("msg {}", bytes.len()),
                    PlaneOut::Trailers => "trailers".into(),
                    PlaneOut::End => "end".into(),
                    PlaneOut::UpMethod(method) => format!("up-method {method}"),
                    PlaneOut::UpPath(path) => format!("up-path {path}"),
                    PlaneOut::UpBody(bytes) => format!("up-body {}", bytes.len()),
                    PlaneOut::UpMsg { bytes, .. } => format!("up-msg {}", bytes.len()),
                    PlaneOut::UpEnd => "up-end".into(),
                    PlaneOut::Ledger { thing, .. } => format!("ledger {thing}"),
                    _ => "other".into(),
                });
            },
            &mut Silent,
        );
        assert_eq!(decoded, Ok(()));
        items
    }

    /// The walks a slab's own summary leaves out hand over nothing; the rest keep their order: the upstream's
    /// items, the client's, its trailers, then the ledger.
    #[test]
    fn a_plane_slab_hands_over_every_direction_it_states_in_order() {
        let client = PCall::Piece(p::FROM_CLIENT);
        let mut both = SlabBuilder::new(op::PLANE_PIECE_CLIENT);
        both.status(200)
            .pair("content-type", b"text/plain", 0)
            .pair("x-tail", b"t", pair_flags::TRAILER)
            .plane_msg(false, p::MSG_TEXT | p::MSG_FIN, b"1")
            .plane_msg(true, p::MSG_TEXT | p::MSG_FIN, b"22")
            .plane_msg(false, p::MSG_TEXT | p::MSG_FIN, b"333")
            .pair("vary", b"accept", 0)
            .usage("tokens", 7)
            .flag(flags::UP_END | flags::TRAILERS | flags::END);
        assert_eq!(
            plane_items(client, &both),
            [
                "up-msg 2",
                "up-end",
                "respond 200",
                "header content-type",
                "header vary",
                "msg 1",
                "msg 3",
                "trailers",
                "header x-tail",
                "end",
                "ledger tokens",
            ]
        );

        let mut up = SlabBuilder::new(op::PLANE_PIECE_CLIENT);
        up.plane_msg(true, p::MSG_TEXT | p::MSG_FIN, b"22");
        assert_eq!(plane_items(client, &up), ["up-msg 2"]);

        // A pair has no upstream exchange to go to in a piece's answer: it is refused, never the client's.
        let mut stray = SlabBuilder::new(op::PLANE_PIECE_CLIENT);
        stray.pair("authorization", b"Bearer up", pair_flags::UPSTREAM);
        let mut reply = Reply::new();
        stray.finish_raw(&mut reply).expect("slab");
        let refused = decode_answer(
            client,
            false,
            Declaration::legacy().with_answer_slab(true),
            Records::new(reply.as_bytes()),
            &mut |_| {},
            &mut Silent,
        );
        assert_eq!(
            refused,
            Err(FaultReason::BadRecords(RecErr::Unknown(g::PAIR)))
        );

        let mut down = SlabBuilder::new(op::PLANE_PIECE_CLIENT);
        down.status(200).pair("vary", b"accept", 0).plane_msg(
            false,
            p::MSG_TEXT | p::MSG_FIN,
            b"1",
        );
        assert_eq!(
            plane_items(client, &down),
            ["respond 200", "header vary", "msg 1"]
        );

        let mut trailers = SlabBuilder::new(op::PLANE_PIECE_CLIENT);
        trailers
            .pair("x-tail", b"t", pair_flags::TRAILER)
            .flag(flags::TRAILERS | flags::END);
        assert_eq!(
            plane_items(client, &trailers),
            ["trailers", "header x-tail", "end"]
        );

        // Every pair of an `upstream` answer is the upstream's, whether its slot says so or not.
        let mut call = SlabBuilder::new(op::PLANE_UPSTREAM);
        call.method(method::POST)
            .path("/v1")
            .pair("content-type", b"application/json", 0)
            .pair("x-up", b"1", pair_flags::UPSTREAM)
            .up_body(b"{}")
            .flag(flags::UP_END);
        assert_eq!(
            plane_items(PCall::Upstream, &call),
            [
                "up-method POST",
                "up-path /v1",
                "header content-type",
                "header x-up",
                "up-body 2",
                "up-end",
            ]
        );
    }

    /// A known id is handed over only to a host that asks and only where the slot states one: beside `NONE` any name
    /// may stand, `Authorization` and `Content-Length` too, and there [`PlaneOut::header`] finds the id by the name.
    #[test]
    fn a_known_id_goes_along_only_when_asked_for_and_never_as_none() {
        use crate::slab::known_header as kh;

        let mut b = SlabBuilder::new(op::PLANE_PIECE_CLIENT);
        b.status(200)
            .pair("Content-Type", b"text/plain", 0)
            .pair_known(kh::VARY, b"accept", 0)
            .pair("xuthorization", b"Bearer up", 0)
            .pair("xontent-length", b"2", 0)
            .pair_known(kh::AUTHORIZATION, b"Bearer known", 0)
            .pair("authorisation", b"near miss", 0)
            .pair("x-request-id", b"tail", pair_flags::TRAILER)
            .flag(flags::TRAILERS | flags::END);
        let mut reply = Reply::new();
        b.finish_raw(&mut reply).expect("slab");
        // The builder finds a known name's id. Spelled over in the text, these two slots keep the zero they have.
        let mut record = reply.as_bytes().to_vec();
        for (was, name) in [
            ("xuthorization", "Authorization"),
            ("xontent-length", "CONTENT-LENGTH"),
        ] {
            let at = record
                .windows(was.len())
                .position(|bytes| bytes == was.as_bytes())
                .expect("the name stands in the text");
            record[at..at + name.len()].copy_from_slice(name.as_bytes());
        }

        let fields = |ask: bool| {
            let mut fields = Vec::new();
            let decoded = decode_answer(
                PCall::Piece(p::FROM_CLIENT),
                false,
                Declaration::legacy()
                    .with_answer_slab(true)
                    .with_known_headers(ask),
                Records::new(&record),
                &mut |out| {
                    let came = matches!(out, PlaneOut::KnownHeader(..));
                    if let Some((id, name, value)) = out.header() {
                        fields.push((came, id, name.to_owned(), value.to_vec()));
                    }
                },
                &mut Silent,
            );
            assert_eq!(decoded, Ok(()));
            fields
        };
        let stated = |ask: bool| {
            [
                (ask, kh::CONTENT_TYPE, "content-type", "text/plain"),
                (ask, kh::VARY, "vary", "accept"),
                (false, kh::AUTHORIZATION, "Authorization", "Bearer up"),
                (false, kh::CONTENT_LENGTH, "CONTENT-LENGTH", "2"),
                (ask, kh::AUTHORIZATION, "authorization", "Bearer known"),
                (false, kh::NONE, "authorisation", "near miss"),
                (ask, kh::X_REQUEST_ID, "x-request-id", "tail"),
            ]
            .map(|(came, id, name, value)| (came, id, name.to_owned(), value.as_bytes().to_vec()))
        };
        assert_eq!(fields(false), stated(false));
        assert_eq!(fields(true), stated(true));

        // An id of `NONE` says nothing, by whichever item it comes.
        for name in ["AUTHORIZATION", "authorization"] {
            let item = PlaneOut::KnownHeader(kh::NONE, name, b"v");
            assert_eq!(item.header(), Some((kh::AUTHORIZATION, name, &b"v"[..])));
        }
        assert_eq!(PlaneOut::End.header(), None);
    }

    /// A `Reply` holds custody bytes from its first secret on, even one of no bytes; public bytes make it none.
    #[test]
    fn a_reply_is_secret_from_an_empty_secret_on() {
        let mut public = SlabBuilder::new(op::PLANE_PIECE_CLIENT);
        public.status(200).pair("vary", b"accept", 0).body(b"x");
        let mut reply = Reply::new();
        public.finish_raw(&mut reply).expect("slab");
        assert!(!reply.is_secret());
        let mut empty = SlabBuilder::new(op::PLANE_PIECE_CLIENT);
        empty.status(200).pair("authorization", b"", 0);
        empty.finish_raw(&mut reply).expect("slab");
        assert!(reply.is_secret());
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
    // The client's answer ended: it takes no more pairs, and a new exchange behind it still takes its own.
    assert_eq!(
        judge(piece, op::PLANE_PIECE_UPSTREAM, flags::END, &pair),
        Err(misplaced(g::PAIR))
    );
    let mut follow_up = Reply::new();
    let next = p::UpNew {
        exchange: 1,
        carrier: p::CARRIER_DEFAULT,
        outbound: 0,
        _r: 0,
    };
    follow_up.put_pod(p::tag::UP_NEW, &next).expect("fits");
    follow_up.put_text(g::H_PATH, "/v1").expect("fits");
    follow_up
        .put_pair(g::PAIR, "content-type", b"application/json")
        .expect("fits");
    follow_up.put(p::tag::UP_BODY, b"{}").expect("fits");
    assert_eq!(
        judge(piece, op::PLANE_PIECE_UPSTREAM, flags::END, &follow_up),
        Ok(())
    );
}

/// Where the bytes of a stated body or pair value belong in the arena.
#[cfg(feature = "answer-slab")]
#[derive(Clone, Copy, PartialEq)]
enum Place {
    Text,
    Public,
    Secret,
}

/// What one plane slab states: given to the builder under test, and laid out by [`laid_out`] beside it.
#[cfg(feature = "answer-slab")]
#[derive(Clone, Default)]
struct Stated<'a> {
    path: Option<&'a str>,
    body: Option<(&'a [u8], Place)>,
    facts: Vec<(u32, &'a str)>,
    usage: Vec<(&'a str, u64)>,
    msgs: Vec<&'a [u8]>,
    pairs: Vec<(&'a str, &'a [u8], Place)>,
}

#[cfg(feature = "answer-slab")]
impl<'a> Stated<'a> {
    fn builder(&self) -> SlabBuilder<'a> {
        let mut b = SlabBuilder::new(op::PLANE_PIECE_CLIENT);
        if let Some(path) = self.path {
            b.path(path);
        }
        if let Some((bytes, place)) = self.body {
            if place == Place::Secret {
                b.body_secret(bytes);
            } else {
                b.body(bytes);
            }
        }
        for &(key, text) in &self.facts {
            b.fact_text(key, text);
        }
        for &(name, micros) in &self.usage {
            b.usage(name, micros);
        }
        for &bytes in &self.msgs {
            b.plane_msg(false, 0, bytes);
        }
        for &(name, value, place) in &self.pairs {
            match place {
                Place::Text => b.pair(name, value, pair_flags::UTF8),
                Place::Secret if is_public_header(name) => b.pair_secret(name, value, 0),
                Place::Public | Place::Secret => b.pair(name, value, 0),
            };
        }
        b
    }

    /// The bytes the builder writes, and which of them it wrote as secrets.
    fn written(&self) -> SpySink {
        let mut spy = SpySink::new();
        self.builder().finish_raw(&mut spy).expect("the slab fits");
        spy
    }
}

/// The record `s` must be, put down field after field as the layout documents it, by a writer that stages,
/// skips and reserves nothing; and the ranges of it only `append_secret` may write.
#[cfg(feature = "answer-slab")]
fn laid_out(s: &Stated<'_>) -> (Vec<u8>, Vec<(usize, usize)>) {
    fn put(region: &mut Vec<u8>, bytes: &[u8]) -> [u32; 2] {
        let at = region.len() as u32;
        region.extend_from_slice(bytes);
        [at, bytes.len() as u32]
    }
    let (mut text, mut public, mut secret) = (Vec::new(), Vec::new(), Vec::new());
    let path = s.path.map(|path| put(&mut text, path.as_bytes()));
    let body = s.body.map(|(bytes, place)| match place {
        Place::Secret => (put(&mut secret, bytes), place),
        _ => (put(&mut public, bytes), Place::Public),
    });
    let mut lists: Vec<u8> = Vec::new();
    for (key, value) in &s.facts {
        let [off, len] = put(&mut text, value.as_bytes());
        for word in [*key, fact_kind::TEXT, off, len] {
            lists.extend(word.to_le_bytes());
        }
    }
    for (name, micros) in &s.usage {
        for word in put(&mut text, name.as_bytes()) {
            lists.extend(word.to_le_bytes());
        }
        lists.extend(micros.to_le_bytes());
    }
    let msgs: Vec<_> = s.msgs.iter().map(|m| put(&mut public, m)).collect();
    let mut pairs = Vec::new();
    for &(name, value, place) in &s.pairs {
        let known_id = known_header::from_str(name);
        let name = match known_id {
            known_header::NONE => put(&mut text, name.as_bytes()),
            _ => [0, 0],
        };
        let value = match place {
            Place::Text => put(&mut text, value),
            Place::Public => put(&mut public, value),
            Place::Secret => put(&mut secret, value),
        };
        pairs.push((name, value, place, known_id));
    }

    // Every region is whole now: a span of the arena is its region's start and its place in it.
    let public_at = text.len() as u32;
    let secret_at = public_at + public.len() as u32;
    let arena_len = secret_at + secret.len() as u32;
    let in_arena = |[off, len]: [u32; 2], place: Place| match place {
        Place::Text => [off, len],
        Place::Public => [public_at + off, len],
        Place::Secret => [secret_at + off, len],
    };
    for msg in msgs {
        for word in in_arena(msg, Place::Public) {
            lists.extend(word.to_le_bytes());
        }
        lists.extend([0u8; 8]); // stream
        lists.extend(part_cls::PLANE_MSG.to_le_bytes());
        lists.extend([0u8; 4]); // MSG_* flags
    }
    for (name, value, place, known_id) in pairs {
        for word in name.into_iter().chain(in_arena(value, place)) {
            lists.extend(word.to_le_bytes());
        }
        let bits = match place {
            Place::Text => pair_flags::PUBLIC | pair_flags::UTF8,
            Place::Public => pair_flags::PUBLIC,
            Place::Secret => 0,
        };
        lists.extend(known_id.to_le_bytes());
        lists.extend(bits.to_le_bytes());
    }
    lists.resize(lists.len().next_multiple_of(8), 0);
    let arena_at = 88 + lists.len() as u32;

    let mut bits = 0u32;
    if path.is_some() {
        bits |= flags::HAS_PATH;
    }
    if let Some((_, place)) = body {
        bits |= flags::BODY;
        if place == Place::Secret {
            bits |= flags::BODY_SECRET;
        }
    }
    let mut slab: Vec<u8> = Vec::new();
    slab.extend(SLAB_VERSION.to_le_bytes());
    slab.extend(op::PLANE_PIECE_CLIENT.to_le_bytes());
    slab.extend(bits.to_le_bytes());
    slab.extend([0u8; 4]); // status, method_id
    for count in [s.pairs.len(), s.facts.len(), s.usage.len(), s.msgs.len()] {
        slab.extend((count as u16).to_le_bytes());
    }
    slab.extend([0u8; 28]); // n_ext, _r0, taken, wake_at, stream
    let body = body.map_or([0, 0], |(span, place)| in_arena(span, place));
    let ends = [88, arena_at, public_at, secret_at, arena_len, 0];
    for word in path.unwrap_or([0, 0]).into_iter().chain(body).chain(ends) {
        slab.extend(word.to_le_bytes());
    }
    assert_eq!(slab.len(), 88);
    for region in [&lists, &text, &public, &secret] {
        slab.extend_from_slice(region);
    }

    let mut record: Vec<u8> = Vec::new();
    record.extend(g::ANSWER_SLAB.to_le_bytes());
    record.extend([0u8; 2]);
    record.extend((slab.len() as u32).to_le_bytes());
    record.extend_from_slice(&slab);
    record.resize(record.len().next_multiple_of(8), 0);
    let arena = 8 + arena_at as usize;
    let hidden = [
        (arena, arena + s.path.map_or(0, str::len)),
        (arena + secret_at as usize, arena + arena_len as usize),
    ];
    (record, joined(&hidden))
}

/// The non-empty ones of `ranges`, those that touch as one.
#[cfg(feature = "answer-slab")]
fn joined(ranges: &[(usize, usize)]) -> Vec<(usize, usize)> {
    let mut out: Vec<(usize, usize)> = Vec::new();
    for &(start, end) in ranges.iter().filter(|(start, end)| start < end) {
        match out.last_mut() {
            Some(last) if last.1 == start => last.1 = end,
            _ => out.push((start, end)),
        }
    }
    out
}

/// The builder's bytes are [`laid_out`]'s in every sink, its secrets are written as secrets, and they validate.
#[cfg(feature = "answer-slab")]
#[track_caller]
fn assert_laid_out(shape: &Stated<'_>, what: &str) {
    let (record, hidden) = laid_out(shape);
    let spy = shape.written();
    assert!(spy.buf == record, "{what}: not the documented bytes");
    assert_eq!(joined(&spy.secret_ranges), hidden, "{what}");
    assert_eq!(validate_slab(spy.only_slab_body()).err(), None, "{what}");
    let mut reply = Reply::new();
    shape.builder().finish_raw(&mut reply).expect("fits");
    assert!(reply.as_bytes() == record, "{what}: a Reply differs");
    let mut storage = vec![0u8; record.len()];
    let mut fixed = Fixed::new(&mut storage);
    shape.builder().finish_raw(&mut fixed).expect("fits");
    assert!(fixed.as_bytes() == record, "{what}: a Fixed differs");
    fixed.truncate(0);
    assert!(
        storage.iter().all(|b| *b == 0),
        "{what}: a slab taken back stays"
    );
    let mut short = vec![0u8; record.len() - 1];
    let mut fixed = Fixed::new(&mut short);
    assert!(shape.builder().finish_raw(&mut fixed).is_err(), "{what}");
    assert!(fixed.as_bytes().is_empty(), "{what}: half a slab");
}

/// One slice after another, of every length up to past the 512-byte stage: the ones that just fit in what the
/// header and slots left of it (511, 512 and 513 staged bytes among them), and the ones that go past it.
#[cfg(feature = "answer-slab")]
#[test]
fn a_staged_slab_is_its_documented_layout_at_every_length() {
    let filler = "a".repeat(4096);
    for n in (0..=520).chain([1023, 1024, 1025, 4096]) {
        let text = &filler[..n];
        let bytes = text.as_bytes();
        let shapes = [
            Stated {
                facts: vec![(1, text)],
                ..Stated::default()
            },
            Stated {
                body: Some((bytes, Place::Public)),
                ..Stated::default()
            },
            Stated {
                body: Some((bytes, Place::Secret)),
                pairs: vec![("content-type", "text/plain".as_bytes(), Place::Public)],
                ..Stated::default()
            },
            Stated {
                path: Some("/v1?key=k"),
                facts: vec![(1, text), (2, "tail")],
                usage: vec![("tokens", 7)],
                ..Stated::default()
            },
            Stated {
                msgs: vec![bytes, "next".as_bytes()],
                pairs: vec![
                    ("x-custom", "hidden".as_bytes(), Place::Secret),
                    ("content-type", "text/plain".as_bytes(), Place::Text),
                    ("Vary", bytes, Place::Public),
                    ("server", bytes, Place::Secret),
                    ("x-ratelimit-limit", bytes, Place::Text),
                ],
                ..Stated::default()
            },
        ];
        for (at, shape) in shapes.iter().enumerate() {
            assert_laid_out(shape, &format!("shape {at} of {n} bytes"));
        }
    }
}

/// Lists longer than their inline slots keep their order, and an absent list leaves nothing behind.
#[cfg(feature = "answer-slab")]
#[test]
fn spilled_and_absent_lists_are_their_documented_layout() {
    let names: Vec<String> = (0..40).map(|n| format!("thing_{n}")).collect();
    let first = |count: usize| names[..count].iter().map(String::as_str);
    let places = [Place::Secret, Place::Public, Place::Text];
    for count in [0, 1, 7, 8, 9, 15, 16, 17, 40] {
        let facts: Vec<_> = first(count).map(|name| (9, name)).collect();
        let usage: Vec<_> = first(count).map(|name| (name, 3)).collect();
        let msgs: Vec<_> = first(count).map(str::as_bytes).collect();
        let pairs: Vec<_> = (first(count).zip(places.iter().cycle()))
            .map(|(value, &place)| match place {
                Place::Secret => (value, value.as_bytes(), place),
                _ => ("x-ratelimit-limit", value.as_bytes(), place),
            })
            .collect();
        let whole = Stated {
            facts,
            usage,
            msgs,
            pairs,
            ..Stated::default()
        };
        assert_laid_out(&whole, &format!("{count} of each"));
        let alone = Stated {
            pairs: whole.pairs.clone(),
            ..Stated::default()
        };
        assert_laid_out(&alone, &format!("{count} pairs alone"));
    }
}

/// An empty secret is written by `append_secret` too: that call is what tells a sink it holds custody bytes.
#[cfg(feature = "answer-slab")]
#[test]
fn an_empty_secret_is_still_written_as_one() {
    let calls = |state: fn(&mut SlabBuilder<'static>)| {
        let mut b = SlabBuilder::new(op::PLANE_PIECE_CLIENT);
        state(&mut b);
        let mut spy = SpySink::new();
        b.finish_raw(&mut spy).expect("finish");
        assert!(spy.secret_ranges.is_empty(), "nothing but empty secrets");
        spy.secret_calls
    };
    let none = calls(|b| {
        b.pair("vary", b"accept", 0).body(b"");
    });
    let path = calls(|b| {
        b.path("");
    });
    let body = calls(|b| {
        b.body_secret(b"");
    });
    let credential = calls(|b| {
        b.pair("authorization", b"", 0);
    });
    let stated = calls(|b| {
        b.pair_secret("vary", b"", 0);
    });
    assert_eq!([none, path, body, credential, stated], [0, 1, 1, 1, 1]);
}

/// The word-wise pad check says what a byte loop would, wherever the one stray byte is.
#[test]
fn a_stray_byte_in_a_pad_is_seen_and_one_beside_it_is_not() {
    for from in 88..96usize {
        for to in from..from + 26 {
            assert!(zero_pad(&[0u8; 128], from, to), "{from}..{to}");
            for at in 80..128usize {
                let mut bytes = [0u8; 128];
                bytes[at] = 0x80u8 >> (at % 8);
                let inside = (from..to).contains(&at);
                assert_eq!(zero_pad(&bytes, from, to), !inside, "{at} of {from}..{to}");
            }
        }
    }
}

/// A slab may leave a gap before its lists, its arena and its `ext_at` tail; every byte of each is zero.
#[cfg(feature = "answer-slab")]
#[test]
fn every_pad_byte_of_a_slab_is_reserved() {
    let mut b = SlabBuilder::new(op::TRANSPORT_INGEST);
    b.taken(1)
        .stream(1)
        .flag(flags::T_HEAD)
        .method_str("PROPFIND")
        .path("/dav!")
        .pair_known(known_header::VARY, b"a", 0);
    let mut spy = SpySink::new();
    b.finish_raw(&mut spy).expect("finish");
    let whole = spy.only_slab_body();
    let (hdr, _) = AnswerSlab::read_from_prefix(whole).expect("header");
    let (lists_end, arena_at) = (88 + size_of::<PairSlot>(), hdr.arena_at as usize);
    let (arena_end, ext_at) = (arena_at + hdr.arena_len as usize, hdr.ext_at as usize);
    assert_eq!((arena_at - lists_end, ext_at - arena_end), (4, 2));

    for before_lists in [0, 8, 24] {
        for before_arena in [0, 8, 24] {
            for before_ext in [0, 8, 40] {
                let mut moved = hdr;
                moved.lists_at += before_lists as u32;
                moved.arena_at += (before_lists + before_arena) as u32;
                moved.ext_at += (before_lists + before_arena + before_ext) as u32;
                let mut slab = moved.as_bytes().to_vec();
                let mut pads: Vec<usize> = Vec::new();
                for (pad, rest) in [
                    (before_lists, &whole[88..lists_end]),
                    (4 + before_arena, &whole[arena_at..arena_end]),
                    (2 + before_ext, &whole[ext_at..]),
                ] {
                    pads.extend(slab.len()..slab.len() + pad);
                    slab.resize(slab.len() + pad, 0);
                    slab.extend_from_slice(rest);
                }
                let valid = validate_slab(&slab).expect("zero pads are fine");
                assert_eq!(valid.method_str(), Some("PROPFIND"));
                assert_eq!(valid.path(), Some("/dav!"));
                assert_eq!(valid.facts().count(), 0);
                assert_eq!(valid.pairs().next().map(|(name, ..)| name), Some("vary"));
                for at in pads {
                    slab[at] = 1;
                    assert_eq!(validate_slab(&slab).err(), Some(RecErr::Reserved), "{at}");
                    slab[at] = 0;
                }
            }
        }
    }
}

/// The bound a transport slab's validation summed is the walk's own, and holds the head it is made for.
#[cfg(feature = "answer-slab")]
#[test]
fn a_pair_bound_summed_while_validating_is_the_walk_over_the_pairs() {
    let walked = |slab: &ValidatedSlab<'_>| -> usize {
        slab.pairs()
            .map(|(name, value, _)| 24 + name.len() + value.len())
            .sum()
    };
    let pairs: [(&str, &[u8]); 5] = [
        ("content-type", b"application/json"),
        ("Content-Type", b""),
        ("authorization", b"Bearer sk"),
        ("X-Custom", b"v"),
        ("x-empty", b""),
    ];
    for count in 0..=pairs.len() {
        let mut head = SlabBuilder::new(op::TRANSPORT_INGEST);
        head.taken(1)
            .stream(1)
            .flag(flags::T_HEAD)
            .method_str("PROPFIND")
            .path("/dav")
            .fact_text(u32::from(g::H_SCHEME), "https")
            .fact_text(u32::from(g::H_AUTHORITY), "api.example");
        let mut piece = SlabBuilder::new(op::PLANE_PIECE_CLIENT);
        for (name, value) in &pairs[..count] {
            head.pair(name, value, 0);
            piece.pair(name, value, 0);
        }
        let (mut a, mut b) = (SpySink::new(), SpySink::new());
        head.finish_raw(&mut a).expect("finish");
        piece.finish_raw(&mut b).expect("finish");
        let head = validate_slab(a.only_slab_body()).expect("a transport slab");
        let piece = validate_slab(b.only_slab_body()).expect("a plane slab");
        assert_eq!(head.pairs_bound(), walked(&head), "{count} pairs");
        assert_eq!(piece.pairs_bound(), walked(&head), "{count} pairs");

        let bound = slab_head_encoded_bound(head);
        let texts = ["PROPFIND", "/dav", "https", "api.example"];
        let stated: usize = texts.iter().map(|text| 16 + text.len()).sum();
        assert_eq!(bound, 32 + stated + walked(&head));
        let mut encoded = Reply::new();
        encode_slab_head(head, &mut encoded).expect("encode");
        assert!(encoded.as_bytes().len() <= bound, "{count} pairs");
        let facts: Vec<u32> = head.facts().map(|fact| fact.key).collect();
        assert_eq!(facts, [g::H_SCHEME, g::H_AUTHORITY].map(u32::from));
    }
    assert_eq!(add_pair_bound(usize::MAX - 30, 3, 4), usize::MAX);
    assert_eq!(add_pair_bound(1, usize::MAX, usize::MAX), usize::MAX);
}

#[cfg(feature = "answer-slab")]
#[test]
fn specialized_slab_shapes_and_fact_summaries_match_wire_contract() {
    // Shape 1 (header + optional body across 511/512/513 boundaries and empty secret body).
    for len in [0usize, 1, 511, 512, 513] {
        let payload = vec![0x41u8; len];
        let mut plain = SlabBuilder::new(op::PLANE_PIECE_UPSTREAM);
        plain.status(200).body(&payload).flag(flags::END);
        let mut sink_p = SpySink::new();
        plain.finish_raw(&mut sink_p).expect("finish plain");
        assert_eq!(sink_p.secret_calls, 0);
        let vp = validate_slab(sink_p.only_slab_body()).expect("valid plain");
        assert_eq!(vp.body(), Some(payload.as_slice()));
        assert_eq!(vp.fact_flags(), 0);

        let mut sec = SlabBuilder::new(op::PLANE_PIECE_UPSTREAM);
        sec.status(200).body_secret(&payload).flag(flags::END);
        let mut sink_s = SpySink::new();
        sec.finish_raw(&mut sink_s).expect("finish secret");
        assert_eq!(
            sink_s.secret_calls, 1,
            "even empty secret body marks custody"
        );
        let vs = validate_slab(sink_s.only_slab_body()).expect("valid secret");
        assert_eq!(vs.body(), Some(payload.as_slice()));
    }

    // Shape 2 (header + parts only: transport emit).
    let mut emit = SlabBuilder::new(op::TRANSPORT_EMIT);
    emit.stream_opened(7)
        .wire_control(7, b"POST /v1 HTTP/1.1\r\n\r\n")
        .wire_payload(7, b"{\"ok\":true}")
        .wire_end(7, crate::transport::END_FLUSH, 0);
    let mut sink_e = SpySink::new();
    emit.finish_raw(&mut sink_e).expect("finish emit");
    assert_eq!(
        sink_e.secret_calls, 1,
        "wire_control routes via append_secret"
    );
    let ve = validate_slab(sink_e.only_slab_body()).expect("valid emit");
    assert_eq!(ve.parts().len(), 4);
    assert_eq!(
        ve.part_mask(),
        (1 << part_cls::STREAM_OPENED)
            | (1 << part_cls::WIRE_CONTROL)
            | (1 << part_cls::WIRE_PAYLOAD)
            | (1 << part_cls::WIRE_END)
    );

    // Checked fact and pair summaries.
    let mut plain_want = SlabBuilder::new(op::PLANE_REQUEST);
    plain_want
        .flag(flags::FORWARD)
        .fact_text(crate::plane::W_MEMBER, "m1")
        .pair("content-type", b"application/json", pair_flags::UPSTREAM);
    let mut sw = SpySink::new();
    plain_want.finish_raw(&mut sw).expect("finish");
    let vw = validate_slab(sw.only_slab_body()).expect("valid");
    assert_eq!(vw.fact_flags(), 1);
    assert!(vw.has_upstream_pair());
    assert!(!vw.has_client_header_pair());
    assert!(!vw.has_trailer_pair());

    let mut special = SlabBuilder::new(op::PLANE_PIECE_UPSTREAM);
    special
        .status(200)
        .flag(flags::TRAILERS | flags::END)
        .fact_u64(crate::plane::F_ASK_PENDING, 1)
        .pair("x-trailer", b"1", pair_flags::TRAILER);
    let mut ss = SpySink::new();
    special.finish_raw(&mut ss).expect("finish");
    let vs = validate_slab(ss.only_slab_body()).expect("valid");
    assert_eq!(vs.fact_flags(), 2);
    assert!(vs.has_non_upstream_pair());
    assert!(!vs.has_client_header_pair());
    assert!(vs.has_trailer_pair());
}
