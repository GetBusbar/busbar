// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

#[test]
fn fixed_writer_never_grows_and_rolls_back_failed_nested_records() {
    let mut bytes = [0u8; 48];
    let mut fixed = Fixed::new(&mut bytes);
    fixed.put_text(tag::TEXT, "kept").unwrap();
    assert_eq!(fixed.len(), record_size(4).unwrap());
    let before = fixed.len();
    assert!(
        fixed
            .put_nested(tag::TEXT, |nested| {
                nested.put_text(tag::TEXT, "inside")?;
                nested.put_text(tag::TEXT, "cannot fit")
            })
            .is_err()
    );
    assert_eq!(fixed.len(), before);
    assert_eq!(
        Records::new(fixed.as_bytes())
            .next()
            .unwrap()
            .unwrap()
            .text()
            .unwrap(),
        "kept"
    );
    assert!(fixed.bytes[before..].iter().all(|byte| *byte == 0));
    assert!(fixed.put_text(tag::TEXT, &"x".repeat(48)).is_err());
    assert_eq!(fixed.capacity(), 48);
    assert_eq!(fixed.len(), before);
}

#[test]
fn fixed_record_quote_checks_overflow_and_exact_padding() {
    assert_eq!(record_size(0), Some(8));
    assert_eq!(record_size(4), Some(16));
    assert_eq!(record_size(8), Some(16));
    assert_eq!(record_size(usize::MAX), None);
    let mut bytes = [0; 16];
    let mut fixed = Fixed::new(&mut bytes);
    fixed
        .put_pod(tag::H_STATUS, &U32Rec { value: 200, _r: 0 })
        .unwrap();
    assert_eq!(fixed.len(), 16);
    assert!(fixed.put_text(tag::TEXT, "").is_err());
}

struct Sink {
    bytes: [u8; 64],
    len: usize,
    cap: usize,
}

impl Sink {
    fn new(cap: usize) -> Self {
        let mut bytes = [0; 64];
        bytes[..8].copy_from_slice(b"retained");
        Self { bytes, len: 8, cap }
    }

    fn rolled_back(&self) {
        assert_eq!(self.len, 8);
        assert_eq!(&self.bytes[..8], b"retained");
        assert!(self.bytes[8..].iter().all(|&byte| byte == 0));
    }
}

impl RawWrite for Sink {
    fn written(&self) -> usize {
        self.len
    }
    fn room(&mut self, need: usize) -> Result<(), Full> {
        self.len
            .checked_add(need)
            .filter(|&end| end <= self.cap)
            .map(|_| ())
            .ok_or(Full)
    }
    fn append(&mut self, bytes: &[u8]) {
        let end = self.len + bytes.len();
        self.bytes[self.len..end].copy_from_slice(bytes);
        self.len = end;
    }
    fn append_secret(&mut self, bytes: &[u8]) {
        let end = self.len + bytes.len();
        crate::secure::copy_bytes(&mut self.bytes[self.len..end], bytes);
        self.len = end;
    }
    fn patch(&mut self, at: usize, bytes: &[u8]) {
        self.bytes[at..at + bytes.len()].copy_from_slice(bytes);
    }
    fn truncate(&mut self, len: usize) {
        self.bytes[len..self.len].zeroize();
        self.len = len;
    }
}

#[test]
fn flat_word_failure_restores_prefix_at_header_body_and_padding() {
    for cap in [8, 16, 20] {
        let mut sink = Sink::new(cap);
        assert!(put_u32s_in(&mut sink, 0x101, |words| words.push(u32::MAX)).is_err());
        sink.rolled_back();
    }
    let mut sink = Sink::new(24);
    assert!(put_u32s_in(&mut sink, 0x101, |words| words.push(u32::MAX)).is_ok());
    assert_eq!(sink.len, 24);
    assert_eq!(&sink.bytes[16..20], &[255; 4]);
    assert_eq!(&sink.bytes[20..24], &[0; 4]);
}

#[test]
fn swallowed_push_error_poison_cannot_publish_a_short_order() {
    let mut sink = Sink::new(20);
    assert!(
        put_u32s_in(&mut sink, 0x101, |words| {
            words.push(7)?;
            assert!(words.push(8).is_err());
            assert!(words.push(9).is_err());
            Ok(())
        })
        .is_err()
    );
    sink.rolled_back();
}

#[test]
fn caller_error_and_unwind_roll_back_flat_words() {
    let mut sink = Sink::new(64);
    assert!(
        put_u32s_in(&mut sink, 0x101, |words| {
            words.push(7)?;
            Err(Full)
        })
        .is_err()
    );
    sink.rolled_back();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = put_u32s_in(&mut sink, 0x101, |words| {
            words.push(8)?;
            std::panic::panic_any(())
        });
    }));
    assert!(result.is_err());
    sink.rolled_back();
}

#[test]
fn body_length_overflow_poison_is_sticky_without_a_large_allocation() {
    for initial in [usize::MAX, u32::MAX as usize - 3] {
        let mut sink = Sink::new(64);
        let mut body = initial;
        let mut failed = false;
        let mut words = U32s {
            w: &mut sink,
            body: &mut body,
            failed: &mut failed,
        };
        assert!(words.push(1).is_err());
        assert!(words.push(2).is_err());
        assert!(failed);
        assert_eq!(body, initial);
        sink.rolled_back();
    }
}

#[test]
fn scratch_finish_reuses_capacity_and_restores_terminal_limit() {
    let mut scratch = Reply::with_capacity(512).into_scratch(3).unwrap();
    scratch.put(b"abc").unwrap();
    let cap = scratch.reply.buf.capacity();
    assert!(scratch.put(b"d").is_err());
    assert_eq!(scratch.as_bytes(), b"abc");
    let mut reply = scratch.finish();
    assert_eq!(reply.len(), 0);
    assert_eq!(reply.buf.capacity(), cap);
    // Spare capacity is uninitialized to safe Rust; do not read it or claim this proves erasure.
    reply.put(0x101, &[9; 300]).unwrap();
    assert_eq!(reply.buf.capacity(), cap);
    assert_eq!(
        Records::new(reply.as_bytes()).next().unwrap().unwrap().body,
        &[9; 300]
    );
    let before = reply.as_bytes().to_vec();
    assert!(reply.room(REPLY_CAP).is_err());
    assert_eq!(reply.as_bytes(), before);
}

#[test]
fn scratch_refuses_nonempty_reply_and_invalid_limits() {
    let mut reply = Reply::new();
    reply.put_text(tag::TEXT, "record").unwrap();
    assert!(reply.into_scratch(100).is_err());
    assert!(Reply::new().into_scratch(REPLY_CAP + 1).is_err());
    let mut zero = Reply::new().into_scratch(0).unwrap();
    zero.put(b"").unwrap();
    assert!(zero.put(b"x").is_err());
    assert!(zero.finish().as_bytes().is_empty());
}

#[test]
fn scratch_grows_and_returns_the_exact_bytes_before_finish() {
    let mut scratch = Reply::with_capacity(1).into_scratch(300).unwrap();
    scratch.put(b"a").unwrap();
    scratch.put(&[b'b'; 299]).unwrap();
    assert_eq!(scratch.as_bytes().len(), 300);
    assert_eq!(scratch.as_bytes()[0], b'a');
    assert!(scratch.as_bytes()[1..].iter().all(|&b| b == b'b'));
    assert!(scratch.put(b"c").is_err());
    let reply = scratch.finish();
    assert_eq!(reply.len(), 0);
    assert!(reply.buf.capacity() >= 300);
}

#[test]
fn prefixed_nested_failure_wipes_header_prefix_records_and_final_padding() {
    // One-byte prefix makes final outer padding observable, unlike IssuedShapeRec's eight bytes.
    for cap in [8, 16, 17, 33, 48, 49] {
        let mut sink = Sink::new(cap);
        let mut invoked = false;
        let result = put_prefixed_nested_in(&mut sink, 0x101, b"x", |nested| {
            invoked = true;
            nested.put_text(tag::TEXT, "first")?;
            nested.put_text(tag::TEXT, "second")
        });
        assert!(result.is_err(), "cap {cap}");
        assert_eq!(invoked, cap >= 17);
        sink.rolled_back();
    }
    let mut sink = Sink::new(64);
    put_prefixed_nested_in(&mut sink, 0x101, b"x", |nested| {
        nested.put_text(tag::TEXT, "first")?;
        nested.put_text(tag::TEXT, "second")
    })
    .unwrap();
    assert_eq!(sink.len, 56);
    let record = Records::new(&sink.bytes[8..sink.len])
        .next()
        .unwrap()
        .unwrap();
    assert_eq!(record.body[0], b'x');
    assert_eq!(Records::new(&record.body[1..]).count(), 2);
}

#[test]
fn nested_callback_unwind_restores_the_retained_prefix() {
    let mut sink = Sink::new(64);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = put_prefixed_nested_in(&mut sink, 0x101, &[], |nested| {
            nested.put_text(tag::TEXT, "ordinary")?;
            std::panic::panic_any(())
        });
    }));
    assert!(result.is_err());
    sink.rolled_back();
}

#[test]
fn prefixed_nested_callback_error_restores_the_retained_prefix() {
    let mut sink = Sink::new(64);
    assert!(
        put_prefixed_nested_in(
            &mut sink,
            0x101,
            U32Rec { value: 7, _r: 0 }.as_bytes(),
            |nested| {
                nested.put_text(tag::TEXT, "ordinary")?;
                Err(Full)
            }
        )
        .is_err()
    );
    sink.rolled_back();
}

fn two_records() -> Reply {
    let mut reply = Reply::new();
    reply.put_text(tag::TEXT, "alpha").unwrap();
    reply.put_text(tag::TEXT, "bravo").unwrap();
    reply
}

#[test]
fn put_records_full_checks_room_for_all_and_leaves_fixed_byte_identical() {
    let one = record_size(5).unwrap();
    // One prior record, then room for exactly one of the two records.
    let mut bytes = vec![0u8; 2 * one];
    let mut fixed = Fixed::new(&mut bytes);
    fixed.put_text(tag::TEXT, "prior").unwrap();
    let before_len = fixed.len();
    let two = two_records();
    assert!(fixed.put_records(&two).is_err());
    assert_eq!(fixed.len(), before_len);
    let mut expected = vec![0u8; 2 * one];
    let mut again = Fixed::new(&mut expected);
    again.put_text(tag::TEXT, "prior").unwrap();
    assert_eq!(bytes, expected, "the whole backing is byte-identical");
}

#[test]
fn put_records_with_room_appends_exactly_the_records() {
    let one = record_size(5).unwrap();
    let mut bytes = vec![0u8; 3 * one];
    let mut fixed = Fixed::new(&mut bytes);
    fixed.put_text(tag::TEXT, "prior").unwrap();
    fixed.put_records(&two_records()).unwrap();
    let mut want = Reply::new();
    want.put_text(tag::TEXT, "prior").unwrap();
    want.put_text(tag::TEXT, "alpha").unwrap();
    want.put_text(tag::TEXT, "bravo").unwrap();
    assert_eq!(fixed.as_bytes(), want.as_bytes());
}

#[test]
fn put_records_full_leaves_reply_at_its_cap_byte_identical() {
    let one = record_size(5).unwrap();
    // A first record that leaves room for exactly one of the two records under REPLY_CAP.
    let body = REPLY_CAP - one - HEAD;
    assert_eq!(record_size(body).unwrap(), REPLY_CAP - one);
    let mut dest = Reply::new();
    dest.put(tag::TEXT, &vec![7u8; body]).unwrap();
    let before = dest.as_bytes().to_vec();
    assert!(dest.put_records(&two_records()).is_err());
    assert_eq!(dest.as_bytes(), before.as_slice());
}

#[test]
fn put_records_full_inside_a_nested_record_writes_nothing() {
    let one = record_size(5).unwrap();
    let mut bytes = vec![0u8; HEAD + one + one / 2];
    let mut fixed = Fixed::new(&mut bytes);
    let two = two_records();
    fixed
        .put_nested(tag::TEXT, |nested| {
            nested.put_text(tag::TEXT, "prior")?;
            let before = nested.w.written();
            assert!(nested.put_records(&two).is_err());
            assert_eq!(nested.w.written(), before);
            Ok(())
        })
        .unwrap();
    let records: Vec<_> = Records::new(fixed.as_bytes()).collect();
    assert_eq!(records.len(), 1);
}

/// A writer that does not override `put_records`: every other method is `Fixed`'s.
struct Defaulted<'a>(Fixed<'a>);
impl Writer for Defaulted<'_> {
    fn put(&mut self, tag: u16, body: &[u8]) -> Result<(), Full> {
        self.0.put(tag, body)
    }
    fn put_parts(&mut self, tag: u16, parts: &[&[u8]]) -> Result<(), Full> {
        self.0.put_parts(tag, parts)
    }
    fn put_pod_nested<T: Pod>(
        &mut self,
        tag: u16,
        prefix: &T,
        fill: impl FnOnce(&mut Nested<'_>) -> Result<(), Full>,
    ) -> Result<(), Full> {
        self.0.put_pod_nested(tag, prefix, fill)
    }
    fn put_u32s(
        &mut self,
        tag: u16,
        fill: impl FnOnce(&mut U32s<'_>) -> Result<(), Full>,
    ) -> Result<(), Full> {
        self.0.put_u32s(tag, fill)
    }
    fn put_pod<T: Pod>(&mut self, tag: u16, v: &T) -> Result<(), Full> {
        self.0.put_pod(tag, v)
    }
    fn put_pod_tail<T: Pod>(&mut self, tag: u16, v: &T, tail: &[u8]) -> Result<(), Full> {
        self.0.put_pod_tail(tag, v, tail)
    }
    fn put_text(&mut self, tag: u16, s: &str) -> Result<(), Full> {
        self.0.put_text(tag, s)
    }
    fn put_pair(&mut self, tag: u16, name: &str, value: &[u8]) -> Result<(), Full> {
        self.0.put_pair(tag, name, value)
    }
    fn put_fact(&mut self, key: u32, value: u64) -> Result<(), Full> {
        self.0.put_fact(key, value)
    }
    fn put_fact_text(&mut self, key: u32, value: &str) -> Result<(), Full> {
        self.0.put_fact_text(key, value)
    }
    fn put_metric(&mut self, id: u32, op: u32, value: f64, labels: &[&str]) -> Result<(), Full> {
        self.0.put_metric(id, op, value, labels)
    }
    fn put_nested(
        &mut self,
        tag: u16,
        f: impl FnOnce(&mut Nested<'_>) -> Result<(), Full>,
    ) -> Result<(), Full> {
        self.0.put_nested(tag, f)
    }
}

/// A writer that does not override `put_records` refuses (fails closed): Full, with ample room, and
/// its output byte-identical, never a loop over `put` that could leave a partial append.
#[test]
fn a_writer_without_its_own_put_records_refuses_and_writes_nothing() {
    let one = record_size(5).unwrap();
    let mut bytes = vec![0u8; 8 * one];
    let mut writer = Defaulted(Fixed::new(&mut bytes));
    writer.put_text(tag::TEXT, "prior").unwrap();
    let before = writer.0.as_bytes().to_vec();
    assert!(writer.put_records(&two_records()).is_err());
    assert_eq!(writer.0.as_bytes(), before.as_slice());
    let mut expected = vec![0u8; 8 * one];
    let mut again = Fixed::new(&mut expected);
    again.put_text(tag::TEXT, "prior").unwrap();
    assert_eq!(bytes, expected, "the whole backing is byte-identical");
}

#[test]
fn wire_part_marks_reply_sensitive_by_default() {
    let mut reply = Reply::new();
    reply
        .put_parts(
            crate::transport::tag::WIRE_PART,
            &[&[0u8; 16], b"authorization: Bearer secret-canary"],
        )
        .expect("wire part");
    assert!(reply.secret, "WIRE_PART must default to protected copy");
}

#[test]
fn wire_part_control_and_stream_head_use_protected_copy_while_payload_stays_plain() {
    use crate::typed::transport::{HeadBuf, HeadWrite, Sink, end};
    struct ReplySink(Reply);
    impl Sink for ReplySink {
        fn __w(&mut self) -> &mut impl Writer {
            &mut self.0
        }
    }

    let secret = b"authorization: Bearer secret-canary-token-0123456789";
    let mut sink = ReplySink(Reply::new());
    crate::secure::reset_copied_bytes();
    sink.part(1, end::CONTROL, secret).expect("control 1");
    sink.parts(1, end::CONTROL, &[b"a:", secret])
        .expect("control 2");
    sink.parts(1, end::CONTROL, &[b"a:", b" ", secret])
        .expect("control 3");
    sink.parts(1, end::CONTROL, &[b"a", b":", b" ", secret])
        .expect("control 4");
    assert!(
        crate::secure::copied_bytes() >= secret.len() * 4,
        "CONTROL WIRE_PART across 1..=4 pieces must copy via secure::copy_bytes"
    );
    assert!(sink.0.secret, "CONTROL WIRE_PART must mark Reply sensitive");

    let mut plain = ReplySink(Reply::new());
    crate::secure::reset_copied_bytes();
    plain
        .part(1, end::PAYLOAD, b"public-body-bytes")
        .expect("payload 1");
    plain
        .parts(1, end::PAYLOAD, &[b"chunk-a", b"chunk-b"])
        .expect("payload 2");
    assert_eq!(
        crate::secure::copied_bytes(),
        0,
        "PAYLOAD WIRE_PART must stay on the plain copy path"
    );
    assert!(
        !plain.0.secret,
        "PAYLOAD WIRE_PART must not mark Reply sensitive"
    );

    let cookie = b"sid=secret-cookie-value";
    let mut head = HeadBuf::new();
    head.status(200).expect("status");
    head.pair("set-cookie", cookie).expect("cookie");
    let mut head_sink = ReplySink(Reply::new());
    crate::secure::reset_copied_bytes();
    head_sink.head(1, false, &head).expect("head");
    head_sink.trailers(1, &head).expect("trailers");
    assert!(
        crate::secure::copied_bytes() >= cookie.len() * 2,
        "prebuilt STREAM_HEAD and STREAM_TRAILERS must copy via secure::copy_bytes"
    );
    assert!(head_sink.0.secret);
}

#[cfg(feature = "memio")]
#[test]
fn memio_wire_part_protects_control_and_keeps_payload_plain() {
    use crate::memio::records::{WIRE_CONTROL, WIRE_PAYLOAD, WirePart};
    let secret = b"authorization: Bearer memio-secret-canary";
    let mut ctl = Reply::new();
    crate::secure::reset_copied_bytes();
    WirePart {
        stream: 1,
        class: WIRE_CONTROL,
    }
    .put(&mut ctl, secret)
    .expect("control");
    assert!(crate::secure::copied_bytes() >= secret.len());
    assert!(ctl.secret);

    let mut pay = Reply::new();
    crate::secure::reset_copied_bytes();
    WirePart {
        stream: 1,
        class: WIRE_PAYLOAD,
    }
    .put(&mut pay, b"plain-payload")
    .expect("payload");
    assert_eq!(crate::secure::copied_bytes(), 0);
    assert!(!pay.secret);
}

/// The chaining state a held stream updates per frame is kept as the seed it starts from is.
#[test]
fn the_next_chaining_state_is_a_secret() {
    let mut reply = Reply::new();
    crate::secure::reset_copied_bytes();
    reply
        .put(crate::auth::tag::FR_CHAIN_NEXT, b"chaining-state")
        .expect("fits");
    assert!(reply.secret, "wiped on drop");
    assert_eq!(crate::secure::copied_bytes(), b"chaining-state".len());
}

/// A frame's wrapped message is the caller's payload: a growth moves it in custody.
#[test]
fn a_framed_message_is_a_secret() {
    let mut reply = Reply::new();
    crate::secure::reset_copied_bytes();
    reply
        .put(crate::auth::tag::FR_OUT, b"framed caller bytes")
        .expect("fits");
    assert!(reply.secret, "wiped on drop");
    assert_eq!(crate::secure::copied_bytes(), b"framed caller bytes".len());
}

/// A request target may carry a query credential.
#[test]
fn a_request_path_is_a_secret() {
    let mut reply = Reply::new();
    reply
        .put_text(tag::H_PATH, "/v1?key=secret-canary")
        .expect("fits");
    assert!(reply.secret, "wiped on drop");
}

/// A scanned row is the store's key and value, kept as a read value is.
#[test]
fn a_scanned_row_is_a_secret() {
    let mut scratch = crate::secure::SecureVec::from(b"old".as_slice());
    let mut reply = Reply::new();
    crate::kinds::store::plumbing::write_row(&mut reply, &mut scratch, b"key", b"secret-canary")
        .expect("fits");
    assert!(reply.secret, "wiped on drop");
}

/// A staged answer lives in the plugin's own memory: a payload in it is moved in custody when it grows.
#[test]
fn a_staged_payload_is_moved_in_custody_as_it_grows() {
    use crate::typed::plane::{Sink as _, Staged};

    let mut staged = Staged::new();
    staged.body(&[1; 200]).expect("fits");
    crate::secure::reset_copied_bytes();
    staged.body(&[2; 4096]).expect("fits");
    assert!(crate::secure::copied_bytes() >= 200);
}

/// A transport keeps payload for a later answer in the plugin's own memory: it too is moved in custody as it grows.
#[test]
fn a_kept_part_is_moved_in_custody_as_the_backlog_grows() {
    use crate::typed::transport::{Backlog, Sink as _, end};

    let mut kept = Backlog::new();
    kept.part(1, end::PAYLOAD, &[1; 200]).expect("fits");
    crate::secure::reset_copied_bytes();
    kept.part(1, end::PAYLOAD, &[2; 4096]).expect("fits");
    assert!(crate::secure::copied_bytes() >= 200);
}

#[test]
fn fenced_copy_and_shift_front_cover_all_lengths_and_overlaps() {
    for n in 0..=96usize {
        let src: Vec<u8> = (0..n).map(|i| (i.wrapping_mul(37) ^ 0x5A) as u8).collect();
        let mut dst = vec![0xFFu8; n + 4];
        crate::secure::reset_copied_bytes();
        crate::secure::copy_bytes(&mut dst[..n], &src);
        assert_eq!(&dst[..n], src.as_slice(), "copy_bytes mismatch at len={n}");
        assert!(dst[n..].iter().all(|&b| b == 0xFF), "guard bytes touched");
        assert_eq!(crate::secure::copied_bytes(), n);
    }
    for head in [0usize, 1, 3, 7, 8, 9, 15, 16, 24, 31, 32, 37] {
        for len in 0..=80usize {
            let end = head + len;
            let orig: Vec<u8> = (0..end + 4)
                .map(|i| (i.wrapping_mul(13) ^ 0xA5) as u8)
                .collect();
            let mut buf = orig.clone();
            crate::secure::reset_copied_bytes();
            crate::secure::shift_front(&mut buf, head, end);
            assert_eq!(
                &buf[..len],
                &orig[head..end],
                "shift_front mismatch head={head} len={len}"
            );
            assert_eq!(&buf[end..], &orig[end..], "tail beyond end touched");
            assert_eq!(crate::secure::copied_bytes(), len);
        }
    }
}

/// A PAIR body by hand: the length it gives its name, the reserved word, then what follows.
fn pair_body(name_len: u32, reserved: u32, rest: &[u8]) -> Vec<u8> {
    [
        &name_len.to_le_bytes()[..],
        &reserved.to_le_bytes()[..],
        rest,
    ]
    .concat()
}

#[test]
fn a_pair_is_split_by_the_checks_that_read_it_all_but_the_names_text() {
    use crate::typed::transport_adapter::Head;

    let whole = pair_body(6, 0, b"x-name value");
    let mut bodies: Vec<Vec<u8>> = (0..=whole.len()).map(|n| whole[..n].to_vec()).collect();
    for name_len in [0, 1, 5, 7, 12, 13, 1 << 16, u32::MAX] {
        for reserved in [0, 1, 1 << 24] {
            bodies.push(pair_body(name_len, reserved, b"x-name value"));
        }
    }
    bodies.push(pair_body(4, 0, b"caf\xe9 value"));
    bodies.push(pair_body(5, 0, "caf\u{e9} value".as_bytes()));
    for body in &bodies {
        let rec = Rec {
            tag: tag::PAIR,
            body,
        };
        let raw = rec.pair_bytes();
        let read = rec.pair().map(|(name, value)| (name.as_bytes(), value));
        match raw {
            Ok((name, _)) if core::str::from_utf8(name).is_err() => {
                assert_eq!(read, Err(RecErr::Utf8), "{body:?}");
            }
            _ => assert_eq!(read, raw, "{body:?}"),
        }
        // What a transport reads of the same record.
        let mut head = Reply::new();
        head.put(tag::PAIR, body).unwrap();
        let field = Head::of(head.as_bytes()).fields().next();
        let value = field.expect("one field").expect("it frames").value;
        assert_eq!(value.pair_bytes().ok(), raw.ok(), "{body:?}");
        assert_eq!(
            value.pair().ok(),
            rec.pair().ok(),
            "{body:?} read as a transport's"
        );
    }

    let split = |body: &[u8]| {
        let rec = Rec {
            tag: tag::PAIR,
            body,
        };
        rec.pair_bytes()
            .map(|(name, value)| (name.to_vec(), value.to_vec()))
    };
    assert_eq!(split(&whole), Ok((b"x-name".to_vec(), b" value".to_vec())));
    assert_eq!(split(&whole[..7]), Err(RecErr::Size), "no whole prefix");
    // The reserved word is judged before the length beside it.
    assert_eq!(split(&pair_body(99, 1, b"")), Err(RecErr::Reserved));
    assert_eq!(split(&pair_body(99, 0, b"")), Err(RecErr::Size));
    assert_eq!(
        split(&pair_body(4, 0, b"caf\xe9")),
        Ok((b"caf\xe9".to_vec(), Vec::new()))
    );
}

#[test]
fn the_pair_cursor_passes_over_other_records_and_ends_at_one_that_does_not_frame() {
    use crate::typed::transport_adapter::Head;

    let mut head = Reply::new();
    head.put_text(tag::H_METHOD, "GET").unwrap();
    head.put_pair(tag::PAIR, "Accept", b"*/*").unwrap();
    head.put_text(tag::H_PATH, "/").unwrap();
    head.put(tag::PAIR, &pair_body(2, 0, b"\xff\xfev")).unwrap();
    head.put(tag::PAIR, &pair_body(9, 0, b"short")).unwrap();
    head.put(tag::H_SEALED_PAIR, &pair_body(4, 7, b"auth"))
        .unwrap();
    head.put_pair(tag::PAIR, "vary", b"").unwrap();
    let bytes = head.as_bytes();
    let stated = [
        Ok((&b"Accept"[..], &b"*/*"[..])),
        Ok((&b"\xff\xfe"[..], &b"v"[..])),
        Err(RecErr::Size),
        Ok((&b"vary"[..], &b""[..])),
    ];
    assert_eq!(Records::new(bytes).pairs().collect::<Vec<_>>(), stated);
    let read: Vec<_> = Head::of(bytes).pairs().map(Result::ok).collect();
    assert_eq!(read, stated.map(Result::ok));

    // Cut in its last record: what came before it, that it does not frame, and then nothing more.
    let mut cut = Records::new(&bytes[..bytes.len() - 1]).pairs();
    assert_eq!(cut.by_ref().take(3).collect::<Vec<_>>(), stated[..3]);
    assert_eq!(cut.next(), Some(Err(RecErr::Truncated)));
    assert_eq!(cut.next(), None);
    assert_eq!(Records::new(&[]).pairs().next(), None);
}
