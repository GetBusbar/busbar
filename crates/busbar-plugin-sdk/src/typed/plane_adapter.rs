// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Typed plane adapter (`typed::plane::Plane`) over `kinds::plane` wire records.

use super::plane::Plane;
use super::{Ctx, Fail};
use crate::host::Host;
use crate::need::ChainBytes;
use crate::plane::{self as wire, tag};
use crate::plugin::Describe;
use crate::records::{self, Full, RecErr, Records, Reply, Writer, tag as rtag};
use crate::types::{Bytes, HeldBytes};
use zerocopy::IntoBytes;

pub use crate::records::commit::{
    APPLIED, CONFLICT, PRED_ABSENT, PRED_EQUALS, PRED_PRESENT, REC_CALLER,
};

/// The lent request body a plane may hold past the call with no copy.
pub type Held = HeldBytes;

/// One client request (a view into core's call).
#[derive(Clone, Copy)]
pub struct Req<'a> {
    r: &'a wire::PlaneReq<'a>,
}

impl<'a> Req<'a> {
    /// The D_ROUTE id core matched.
    pub fn route(&self) -> u32 {
        self.r.route
    }
    /// RQ_* words.
    pub fn flags(&self) -> u32 {
        self.r.flags
    }
    /// The CALLER_* class that admitted this request.
    pub fn auth(&self) -> u32 {
        self.r.auth
    }
    pub fn method(&self) -> &'a str {
        self.r.method.get()
    }
    pub fn path(&self) -> &'a str {
        self.r.path.get()
    }
    pub fn query(&self) -> &'a str {
        self.r.query.get()
    }
    /// The request head, in order.
    pub fn headers(&self) -> impl ExactSizeIterator<Item = (&'a str, &'a [u8])> + Clone + 'a {
        self.r
            .headers
            .get()
            .iter()
            .map(|p| (p.name.get(), p.value.get()))
    }
    /// The identity records of the admitting credential (read with `Answers`).
    pub fn identity(&self) -> &'a [u8] {
        self.r.identity.get()
    }
    pub fn request_id(&self) -> u64 {
        self.r.request_id
    }
    /// The line carrier this request is one line of (0: none).
    pub fn carrier(&self) -> u64 {
        self.r.carrier
    }
    /// The durable-work reference core is recovering (empty: none).
    pub fn work(&self) -> &'a str {
        self.r.work.get()
    }
    /// What the plane stored with the core-issued credential that admitted this request.
    pub fn ticket_record(&self) -> &'a [u8] {
        self.r.ticket_record.get()
    }
    /// Host-provided primary candidate target for single-ask inline upstream formatting
    /// (present only when `RQ_INLINE_TARGET` is set in `flags` and the plane declared `D_SINGLE_ASK`).
    pub fn candidate_target(&self) -> Option<wire::CandidateTarget<'a>> {
        if self.r.flags & wire::RQ_INLINE_TARGET == 0 {
            return None;
        }
        Records::new(self.r.identity.get())
            .flatten()
            .find(|r| r.tag == tag::CANDIDATE_TARGET)
            .and_then(|r| wire::decode_candidate_target(r.body))
    }
}

/// One upstream attempt (or probe target) core chose.
#[derive(Clone, Copy)]
pub struct Target<'a> {
    t: &'a wire::Target<'a>,
}

impl<'a> Target<'a> {
    pub fn attempt(&self) -> u32 {
        self.t.attempt
    }
    /// TGT_* words.
    pub fn flags(&self) -> u32 {
        self.t.flags
    }
    pub fn protocol(&self) -> &'a str {
        self.t.protocol.get()
    }
    pub fn member(&self) -> &'a str {
        self.t.member.get()
    }
    pub fn base_path(&self) -> &'a str {
        self.t.base_path.get()
    }
    pub fn upstream(&self) -> &'a str {
        self.t.upstream.get()
    }
    /// The plane-owned keys of the member's provider entry (one JSON object).
    pub fn provider(&self) -> &'a str {
        self.t.provider.get()
    }
    /// The route's configured parameters, in order.
    pub fn params(&self) -> impl ExactSizeIterator<Item = (&'a str, &'a [u8])> + Clone + 'a {
        self.t
            .params
            .get()
            .iter()
            .map(|p| (p.name.get(), p.value.get()))
    }
    /// Host-prepared admission records (read with `Answers`).
    pub fn admission(&self) -> &'a [u8] {
        self.t.admission.get()
    }
}

/// The request body core lent for this call.
#[derive(Clone, Copy)]
pub struct Body<'a> {
    bytes: Bytes<'a>,
    flags: u32,
    host: &'static Host,
}

impl<'a> Body<'a> {
    pub fn get(&self) -> &'a [u8] {
        self.bytes.get()
    }
    /// Hold the lent body past the call with no copy, when core offered it (RQ_BODY_HELD); `None`: copy.
    pub fn hold(&self) -> Option<Held> {
        if self.flags & wire::RQ_BODY_HELD == 0 {
            return None;
        }
        HeldBytes::hold(self.host, self.bytes)
    }
}

/// Bytes or a core answer for one exchange. `from`: FROM_*; `flags`: P_* words; core answers are read with
/// `Answers::new(piece.bytes)`.
#[derive(Clone, Copy)]
pub struct Piece<'a> {
    pub from: u32,
    pub exchange: u32,
    pub flags: u32,
    pub bytes: &'a [u8],
}

impl<'a> Piece<'a> {
    /// Splits a `FROM_UPSTREAM` piece carrying `P_HEAD` into `(head_records, body)`.
    /// When `P_BODY` is also set (coalesced single-ask response), `bytes` is framed as
    /// `[head_len: u32 LE][head_records][body]`; otherwise `body` is empty.
    pub fn head_and_body(&self) -> Option<(&'a [u8], &'a [u8])> {
        wire::split_head_body(self.flags, self.bytes)
    }
}

/// The argument of an `admin` call, readable for as long as the call runs.
pub struct Arg(ChainBytes);

impl Arg {
    pub fn with<R>(&self, f: impl for<'b> FnOnce(&'b [u8]) -> R) -> R {
        self.0.with(f)
    }
}

/// The answer buffer of one call: the host's own block.
pub struct Out<'w, 'o> {
    w: &'w mut records::Out<'o>,
}

impl Out<'_, '_> {
    /// Emits `FINISH_CLOSED` and marks the live session as retired inside this call (`request` or `piece`),
    /// so the entry shim drops the session slot before returning `Status::OK` and the host skips `end`/`cancel`.
    #[inline]
    pub fn finish_closed(&mut self) -> Result<(), Full> {
        self.w.put(tag::FINISH_CLOSED, &[])?;
        self.w.mark_session_closed();
        Ok(())
    }

    /// Writes a core 2.3 `AnswerSlab` atomically into the host output buffer, retiring the session
    /// when `flags::FINISH_CLOSED` is set.
    #[cfg(feature = "answer-slab")]
    #[inline]
    pub fn write_slab(&mut self, slab: &crate::slab::SlabBuilder<'_>) -> Result<(), Full> {
        slab.finish(self.w)
    }
}

/// An answer staged before it is sent (a commit's operations, a held response, an admin answer).
#[derive(Default)]
pub struct Staged(Reply);

impl Staged {
    pub fn new() -> Self {
        Staged(Reply::new())
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    /// The staged records as encoded, for a test that reads them back.
    #[doc(hidden)]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
    /// Whether a RESPOND record is staged.
    pub fn responds(&self) -> bool {
        Records::new(self.0.as_bytes())
            .flatten()
            .any(|r| r.tag == tag::RESPOND)
    }
    /// Copy every staged record into `out` in order, holding back OUTPUT and OUTPUT_UNREAD (read them from the
    /// answer: `Screened::outputs`, `Screened::unread`).
    pub fn screened_into<S: Sink>(&self, out: &mut S) -> Result<Screened<'_>, Fail> {
        let mut seen = Screened {
            payload: false,
            ended: false,
            unread: false,
            staged: self.0.as_bytes(),
        };
        for rec in Records::new(self.0.as_bytes()) {
            let rec = rec?;
            match rec.tag {
                tag::OUTPUT => {}
                tag::OUTPUT_UNREAD => seen.unread = true,
                t => {
                    seen.payload |= t == tag::BODY || t == tag::CL_BODY_UNCHANGED || t == tag::MSG;
                    seen.ended |= t == tag::END;
                    out.w().put(t, rec.body)?;
                }
            }
        }
        Ok(seen)
    }
}

/// What `Staged::screened_into` copied: whether a payload (BODY, CL_BODY_UNCHANGED, MSG) or an END went out, whether an OUTPUT_UNREAD
/// was held back, and the OUTPUT documents held back, in order.
pub struct Screened<'s> {
    pub payload: bool,
    pub ended: bool,
    pub unread: bool,
    staged: &'s [u8],
}

impl<'s> Screened<'s> {
    pub fn outputs(&self) -> impl Iterator<Item = &'s [u8]> + 's {
        Records::new(self.staged)
            .flatten()
            .filter(|r| r.tag == tag::OUTPUT)
            .map(|r| r.body)
    }
}

/// A length as the u32 a record states (Full past u32::MAX).
fn len32(bytes: &[u8]) -> Result<u32, Full> {
    u32::try_from(bytes.len()).map_err(|_| Full)
}

/// The plane vocabulary: one typed method per record a plane writes, on every sink.
macro_rules! sink {
    ($($(#[$m:meta])* fn $name:ident($($a:ident: $t:ty),*) |$w:ident| $body:expr;)*) => {
        /// The plane vocabulary, written into the answer (`Out`) or a staged one (`Staged`).
        pub trait Sink {
            #[doc(hidden)]
            type W: Writer;
            #[doc(hidden)]
            fn w(&mut self) -> &mut Self::W;
            $($(#[$m])* #[inline] fn $name(&mut self, $($a: $t),*) -> Result<(), Full> {
                let $w = self.w();
                $body
            })*
        }
    };
}

sink! {
    /// To the client: the response head (then `pair`s).
    fn respond(status: u32, flags: u32) |w| w.put_pod(tag::RESPOND, &wire::Respond { status, flags });
    /// One head, trailer or upstream head field.
    fn pair(name: &str, value: &[u8]) |w| w.put_pair(rtag::PAIR, name, value);
    fn body(bytes: &[u8]) |w| w.put(tag::BODY, bytes);
    fn body_parts(parts: &[&[u8]]) |w| w.put_parts(tag::BODY, parts);
    /// Client response body is byte-identical to the upstream body slice handed to this `piece` call.
    fn body_unchanged() |w| w.put(tag::CL_BODY_UNCHANGED, &[]);
    /// One framed message (MSG_* flags).
    fn msg(flags: u32, bytes: &[u8]) |w| w.put_pod_tail(tag::MSG, &wire::MsgRec { flags, _r: 0 }, bytes);
    fn trailers() |w| w.put(tag::TRAILERS, &[]);
    fn end() |w| w.put(tag::END, &[]);
    fn output(document: &[u8]) |w| w.put(tag::OUTPUT, document);
    fn finish() |w| w.put(tag::FINISH, &[]);
    /// Upstream exchange 0: carrier and credential intent (CARRIER_*, OUTBOUND_*).
    fn up_carrier(carrier: u32, outbound: u32) |w| w.put_pod(tag::UP_CARRIER, &wire::UpCarrier { carrier, outbound });
    fn method(verb: &str) |w| w.put_text(rtag::H_METHOD, verb);
    fn path(target: &str) |w| w.put_text(rtag::H_PATH, target);
    /// H_PATH written as the one record of its `parts` (a base and a target).
    fn path_parts(parts: &[&[u8]]) |w| w.put_parts(rtag::H_PATH, parts);
    fn up_body(bytes: &[u8]) |w| w.put(tag::UP_BODY, bytes);
    /// One UP_BODY record of its `parts` (a body with one span replaced, no copy).
    fn up_body_parts(parts: &[&[u8]]) |w| w.put_parts(tag::UP_BODY, parts);
    /// Upstream exchange 0 request body is byte-identical to the client request body.
    fn up_body_unchanged() |w| w.put(tag::UP_BODY_UNCHANGED, &[]);
    fn up_end() |w| w.put(tag::UP_END, &[]);
    fn up_cut() |w| w.put(tag::UP_CUT, &[]);
    /// Start upstream exchange `exchange` (then `method`, `path`, `pair`s, `up_body`).
    fn up_new(exchange: u32, carrier: u32, outbound: u32) |w| w.put_pod(tag::UP_NEW, &wire::UpNew { exchange, carrier, outbound, _r: 0 });
    fn ex_msg(exchange: u32, flags: u32, stream: u64, bytes: &[u8]) |w| w.put_pod_tail(tag::EX_MSG, &wire::ExMsg { exchange, flags, stream }, bytes);
    /// FORWARD (FWD_* flags), then the wants as `fact` / `fact_text` (W_*).
    fn forward(flags: u32) |w| w.put_pod(tag::FORWARD, &wire::Forward { flags, _r: 0 });
    fn fact(key: u32, value: u64) |w| w.put_fact(key, value);
    fn fact_text(key: u32, value: &str) |w| w.put_fact_text(key, value);
    /// The attempt verdict (ATT_*, FC_*) and its reason.
    fn attempt(verdict: u32, class: u32, retry_after_s: u64, reason: &str) |w| w.put_pod_tail(tag::ATTEMPT, &wire::AttemptRec { verdict, class, retry_after_s }, reason.as_bytes());
    /// One audit row (AUDIT_*): `action`, then `resource`.
    fn audit(verdict: u32, action: &str, resource: &str) |w| w.put_parts(tag::AUDIT, &[wire::AuditRec { verdict, action_len: len32(action.as_bytes())? }.as_bytes(), action.as_bytes(), resource.as_bytes()]);
    fn refusal(status: u32, code: u32, text: &str) |w| w.put_pod_tail(tag::REFUSAL, &wire::RefusalRec { status, code }, text.as_bytes());
    /// LOOKUP (LK_* flags) of `key` (an LK_CHAIN key carries its 8-byte `after`).
    fn lookup(flags: u32, limit: u32, key: &[u8]) |w| w.put_pod_tail(tag::LOOKUP, &wire::LookupRec { flags, limit }, key);
    fn store(flags: u32, ttl_s: u64, key: &[u8], value: &[u8]) |w| w.put_parts(tag::STORE, &[wire::StoreRec { flags, key_len: len32(key)?, ttl_s }.as_bytes(), key, value]);
    /// COMMIT of the staged `rec_pred` / `rec_put` / `rec_del` operations.
    fn commit(check: u32, ops: &Staged) |w| w.put_pod_tail(tag::COMMIT, &wire::CommitRec { check, _r: 0 }, ops.0.as_bytes());
    fn rec_pred(flags: u32, key: &[u8], value: &[u8]) |w| w.put_parts(rtag::REC_PRED, &[records::RecPredRec { flags, key_len: len32(key)? }.as_bytes(), key, value]);
    fn rec_put(flags: u32, ttl_s: u64, key: &[u8], value: &[u8]) |w| w.put_parts(rtag::REC_PUT, &[records::RecPutRec { flags, key_len: len32(key)?, ttl_s }.as_bytes(), key, value]);
    /// WORK (WORK_* op) with its staged `wk_ref` / `wk_target` / `wk_lifetime`.
    fn work(check: u32, op: u32, tail: &Staged) |w| w.put_pod_tail(tag::WORK, &wire::WorkRec { check, op }, tail.0.as_bytes());
    fn wk_ref(reference: &str) |w| w.put_text(tag::WK_REF, reference);
    fn wk_target(target: &str) |w| w.put_text(tag::WK_TARGET, target);
    fn wk_lifetime(seconds: u32) |w| w.put_pod(tag::WK_LIFETIME, &records::U32Rec { value: seconds, _r: 0 });
    /// RUN_USAGE of the staged `wk_ref` / `ru_evidence`.
    fn run_usage(tail: &Staged) |w| w.put(tag::RUN_USAGE, tail.0.as_bytes());
    fn ru_evidence(digest: &[u8]) |w| w.put(tag::RU_EVIDENCE, digest);
    fn member_set_health(check: u32, name: &str) |w| w.put_pod_tail(tag::MEMBER_SET_HEALTH, &wire::MemberSetRec { check, _r: 0 }, name.as_bytes());
    fn wake_at(mono_ns: u64) |w| w.put_pod(tag::WAKE_AT, &wire::WakeAt { mono_ns });
    fn conversation(json: &[u8]) |w| w.put(rtag::CONVERSATION, json);
    fn project_field(name: &str, value: &[u8]) |w| w.put_pair(tag::PROJECT_FIELD, name, value);
    /// The request's running total of `thing`, in millionths.
    fn ledger(thing: &str, total_micros: u64) |w| w.put_ledger(thing, total_micros);
    fn ledger_unread(reason: u8) |w| w.put_ledger_unread(reason);
    fn metric(id: u32, op: u32, value: f64, labels: &[&str]) |w| w.put_metric(id, op, value, labels);
    /// Every record of `staged`, in one step (nothing on Full).
    fn staged(staged: &Staged) |w| w.put_records(&staged.0);
    /// One generic TEXT record (a staged tail's word).
    fn text(s: &str) |w| w.put_text(rtag::TEXT, s);
    fn rec_del(flags: u32, key: &[u8]) |w| w.put_pod_tail(rtag::REC_DEL, &records::RecDelRec { flags, _r: 0 }, key);
    /// DELETE (LK_* scope flags) of one record `key`.
    fn delete(flags: u32, key: &[u8]) |w| w.put_pod_tail(tag::DELETE, &records::U32Rec { value: flags, _r: 0 }, key);
    /// ENTITLE: does the caller hold `grant`? `check` is echoed in the answer.
    fn entitle(check: u32, grant: &str) |w| w.put_pod_tail(tag::ENTITLE, &wire::EntitleRec { check, _r: 0 }, grant.as_bytes());
    /// JUDGE one destination under `class` and `flags`.
    fn judge(check: u32, class: u32, flags: u32, dest: &str) |w| w.put_pod_tail(tag::JUDGE, &wire::JudgeRec { check, class, flags, _r: 0 }, dest.as_bytes());
    /// TRUST (TRUST_* op) with its staged `tr_party` / `tr_item` tail.
    fn trust(check: u32, op: u32, tail: &Staged) |w| w.put_pod_tail(tag::TRUST, &wire::TrustRec { check, op }, tail.0.as_bytes());
    /// SIGHT with its staged `tr_party` / `tr_catalog` / `tr_item` / `tr_manifest_*` tail.
    fn sight(flags: u32, tail: &Staged) |w| w.put_pod_tail(tag::SIGHT, &wire::SightRec { flags, _r: 0 }, tail.0.as_bytes());
    fn tr_party(party: &str) |w| w.put_text(tag::TR_PARTY, party);
    fn tr_item(name: &str, value: &[u8]) |w| w.put_pair(tag::TR_ITEM, name, value);
    fn tr_catalog(digest: &[u8]) |w| w.put(tag::TR_CATALOG, digest);
    fn tr_manifest_doc(raw_json: &[u8]) |w| w.put(tag::TR_MANIFEST_DOC, raw_json);
    fn tr_manifest_item(name: &str, raw_json: &[u8]) |w| w.put_pair(tag::TR_MANIFEST_ITEM, name, raw_json);
    /// HANDLE: the session id this request acts on.
    fn handle(id: &str) |w| w.put_text(tag::HANDLE, id);
    /// DETACH: outlive the client response for `ttl_s`, registered under `key`.
    fn detach(ttl_s: u64, flags: u32, key: &[u8]) |w| w.put_pod_tail(tag::DETACH, &wire::DetachRec { ttl_s, flags, _r: 0 }, key);
    /// SIGNAL (LK_* scope flags) the sessions registered under `key`.
    fn signal(flags: u32, key: &[u8]) |w| w.put_pod_tail(tag::SIGNAL, &wire::SignalRec { flags, _r: 0 }, key);
    /// EMIT: one line on line carrier `carrier`, outside any response.
    fn emit(carrier: u64, bytes: &[u8]) |w| w.put_pod_tail(tag::EMIT, &wire::EmitRec { carrier }, bytes);
    fn up_scope(scope: &str) |w| w.put_text(tag::UP_SCOPE, scope);
    fn up_origin_path() |w| w.put(tag::UP_ORIGIN_PATH, &[]);
    fn output_unread() |w| w.put(tag::OUTPUT_UNREAD, &[]);
    /// CHANNEL (CARRIER_*, CH_* flags and framing) with its staged tail.
    fn channel(exchange: u32, carrier: u32, flags: u32, framing: u32, tail: &Staged) |w| w.put_pod_tail(tag::CHANNEL, &wire::ChanRec { exchange, carrier, flags, framing }, tail.0.as_bytes());
    /// CH_READY: `value` and its tail.
    fn ch_ready(value: u32, tail: &[u8]) |w| w.put_pod_tail(tag::CH_READY, &records::U32Rec { value, _r: 0 }, tail);
    /// DEMUX to `slot` (DX_* flags), and the key form.
    fn demux(slot: u64, flags: u32) |w| w.put_pod(tag::DEMUX, &wire::DemuxRec { slot, flags, _r: 0 });
    fn demux_key(slot: u64, flags: u32, key: &[u8]) |w| w.put_pod_tail(tag::DEMUX, &wire::DemuxRec { slot, flags, _r: 0 }, key);
    /// PUSH_TARGET (PT_* flags) with its staged `method` / `push_url` / `push_trust` / `push_ref` / `pair` tail.
    fn push_target(check: u32, flags: u32, ttl_s: u64, tail: &Staged) |w| w.put_pod_tail(tag::PUSH_TARGET, &wire::PushTargetRec { check, flags, ttl_s }, tail.0.as_bytes());
    /// PUSH with its staged `push_ref` / `body` tail.
    fn push(ttl_s: u64, tail: &Staged) |w| w.put_pod_tail(tag::PUSH, &wire::PushRec { ttl_s }, tail.0.as_bytes());
    fn push_url(url: &str) |w| w.put_text(tag::PUSH_URL, url);
    fn push_trust(value: u32) |w| w.put_pod(tag::PUSH_TRUST, &records::U32Rec { value, _r: 0 });
    fn push_ref(reference: &str) |w| w.put_text(tag::PUSH_REF, reference);
    fn t_protocol(word: &str) |w| w.put_text(tag::T_PROTOCOL, word);
    fn tr_payload(bytes: &[u8]) |w| w.put(tag::TR_PAYLOAD, bytes);
    fn tr_signatures(bytes: &[u8]) |w| w.put(tag::TR_SIGNATURES, bytes);
    /// One upstream message (MSG_* flags).
    fn up_msg(flags: u32, bytes: &[u8]) |w| w.put_pod_tail(tag::UP_MSG, &wire::MsgRec { flags, _r: 0 }, bytes);
    /// RENDEZVOUS (RV_* flags) on `exchange` with its description.
    fn rendezvous(exchange: u32, flags: u32, description: &[u8]) |w| w.put_pod_tail(tag::RENDEZVOUS, &wire::RendezvousRec { exchange, flags }, description);
    /// I_ISSUE_FOR_RESOURCE (ISSUE_* flags): a credential for `resource`, carrying `record` back once.
    fn issue_for_resource(check: u32, flags: u32, ttl_s: u64, resource: &str, record: &[u8]) |w| w.put_pod_nested(tag::I_ISSUE_FOR_RESOURCE, &wire::IssueRec { check, flags, ttl_s }, |n| {
        n.put_text(tag::IR_RESOURCE, resource)?;
        n.put(tag::IR_RECORD, record)
    });
}

impl<'o> Sink for Out<'_, 'o> {
    type W = records::Out<'o>;
    fn w(&mut self) -> &mut Self::W {
        &mut *self.w
    }
}

impl Sink for Staged {
    type W = Reply;
    /// Staged bytes are a payload or a credential in the plugin's own memory: wiped as they grow and drop.
    fn w(&mut self) -> &mut Reply {
        self.0.mark_secret();
        &mut self.0
    }
}

/// The credential bytes of an [`Answer::Issued`], borrowed from core's answer. They read as a byte slice (`Deref`), but
/// `Debug` shows only their length, so an `Answer` printed in a log or a test failure never shows a credential.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct IssuedCredential<'a>(pub &'a [u8]);

impl core::ops::Deref for IssuedCredential<'_> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.0
    }
}

impl core::fmt::Debug for IssuedCredential<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "IssuedCredential({} bytes)", self.0.len())
    }
}

/// One record of a core answer (a piece from core, a render argument, identity), typed.
#[derive(Clone, Copy, Debug)]
pub enum Answer<'a> {
    /// The status of an upstream head.
    HeadStatus(u32),
    Pair(&'a str, &'a [u8]),
    Fact(u32, u64),
    Text(&'a str),
    Refusal {
        status: u32,
        code: u32,
        text: &'a [u8],
    },
    CatMember(&'a str),
    LookupHit {
        lookup: u32,
        key: &'a [u8],
        value: &'a [u8],
    },
    ChainState {
        lookup: u32,
        len: u64,
        broken_at: u64,
    },
    Committed {
        check: u32,
        outcome: u32,
        failed: u32,
        status: u32,
    },
    /// A WORK answer; `nested` holds its `WkRef` / `WkTarget`.
    WorkAns {
        check: u32,
        status: u32,
        state: u32,
        nested: Answers<'a>,
    },
    WkRef(&'a str),
    WkTarget(&'a str),
    MemberSetHealth {
        check: u32,
        status: u32,
        usable: u32,
        inflight: u64,
        trip_count: u64,
    },
    EntitleAns {
        check: u32,
        granted: u32,
    },
    /// A TRUST answer. After TRUST_STATE `nested` holds the catalogue digest, if any, and the item states. After
    /// TRUST_VERIFY it is the text of the algorithm or critical member the verdict names, or empty: read it with
    /// [`Answers::as_bytes`], not as records.
    TrustAns {
        check: u32,
        verdict: u32,
        nested: Answers<'a>,
    },
    JudgeAns {
        check: u32,
        verdict: u32,
        tail: &'a [u8],
    },
    /// The verified subject of an identity.
    IdSubject(&'a str),
    /// A BODY record beside a render argument (the refused request's body core lends).
    Body(&'a [u8]),
    /// The catalogue digest inside a TRUST answer's nested tail (TR_CATALOG).
    TrCatalog(&'a [u8]),
    /// The connect address a R_CONNECT_REQUIRED refusal carries (RF_CONNECT_URL).
    ConnectUrl(&'a [u8]),
    /// A channel attachment (CH_ATTACH): its generation, slot, greet word, reserved word and tail.
    ChAttach {
        generation: u64,
        slot: u64,
        greet: u32,
        reserved: u32,
        tail: &'a [u8],
    },
    /// A stream head's kind (SK_*), its line and its word.
    StreamKind {
        kind: u32,
        line: u32,
        word: &'a [u8],
    },
    /// The answer to I_ISSUE_FOR_RESOURCE: the credential and its expiry.
    Issued {
        check: u32,
        status: u32,
        expires_at_s: u64,
        credential: IssuedCredential<'a>,
    },
    /// One item's state inside a TRUST answer's nested tail.
    TrustItem {
        verdict: u32,
        flags: u32,
        name: &'a [u8],
        digests: &'a [u8],
    },
    /// A PUSH_TARGET answer (P_PUSH).
    PushTarget {
        check: u32,
        status: u32,
        reference: &'a [u8],
    },
    /// A record this reader does not type.
    Other,
}

/// A record [`Answers`] cannot read; it reads as R_INVALID (`Fail::from`), and none is skipped. `lookup` names the
/// LOOKUP slot of a malformed CHAIN_STATE (the wrong size, or a nonzero reserved field) so a plane marks that slot
/// unread; it is `None` for any other malformed record, a CHAIN_STATE too short to name its slot included.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnswerErr {
    pub lookup: Option<u32>,
}

impl From<RecErr> for AnswerErr {
    fn from(_: RecErr) -> Self {
        AnswerErr { lookup: None }
    }
}

impl From<AnswerErr> for Fail {
    fn from(_: AnswerErr) -> Self {
        Fail::refused(crate::fail::refused::R_INVALID)
    }
}

/// The typed records of a core answer, in order. `Debug` shows only the length: the records can hold a credential.
#[derive(Clone, Copy)]
pub struct Answers<'a>(Records<'a>);

impl core::fmt::Debug for Answers<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Answers({} bytes)", self.as_bytes().len())
    }
}

impl<'a> Answers<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Answers(Records::new(bytes))
    }
    /// The records not yet read, as core wrote them (a nested tail a plane reports as text).
    pub fn as_bytes(&self) -> &'a [u8] {
        self.0.rest()
    }
}

impl<'a> Iterator for Answers<'a> {
    type Item = Result<Answer<'a>, AnswerErr>;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let rec = self.0.next_rec()?;
        if rec.is_err() {
            self.0 = Records::new(&[]);
        }
        Some(rec.map_err(AnswerErr::from).and_then(|rec| answer(&rec)))
    }
}

/// `tail` split after its first `at` bytes.
fn split(tail: &[u8], at: u32) -> Result<(&[u8], &[u8]), RecErr> {
    let at = usize::try_from(at).map_err(|_| RecErr::Truncated)?;
    tail.split_at_checked(at).ok_or(RecErr::Truncated)
}

fn answer<'a>(rec: &records::Rec<'a>) -> Result<Answer<'a>, AnswerErr> {
    Ok(match rec.tag {
        rtag::H_STATUS => Answer::HeadStatus(rec.pod::<records::U32Rec>()?.value),
        rtag::PAIR => {
            let (name, value) = rec.pair()?;
            Answer::Pair(name, value)
        }
        rtag::FACT => {
            let f = rec.pod::<records::FactRec>()?;
            Answer::Fact(f.key, f.value)
        }
        rtag::TEXT => Answer::Text(rec.text()?),
        tag::REFUSAL => {
            let (r, text) = rec.pod_tail::<wire::RefusalRec>()?;
            Answer::Refusal {
                status: r.status,
                code: r.code,
                text,
            }
        }
        tag::CAT_MEMBER => Answer::CatMember(rec.text()?),
        tag::LOOKUP_HIT => {
            let (hit, tail) = rec.pod_tail::<wire::LookupHit>()?;
            let (key, value) = split(tail, hit.key_len)?;
            Answer::LookupHit {
                lookup: hit.lookup,
                key,
                value,
            }
        }
        tag::CHAIN_STATE => match rec.pod::<wire::ChainState>() {
            Ok(c) if c._r == 0 => Answer::ChainState {
                lookup: c.lookup,
                len: c.len,
                broken_at: c.broken_at,
            },
            _ => {
                let lookup = rec.body.first_chunk::<4>().map(|s| u32::from_le_bytes(*s));
                return Err(AnswerErr { lookup });
            }
        },
        tag::COMMITTED => {
            let c = rec.pod::<wire::CommittedRec>()?;
            Answer::Committed {
                check: c.check,
                outcome: c.outcome,
                failed: c.failed,
                status: c.status,
            }
        }
        tag::WORK_ANS => {
            let (a, tail) = rec.pod_tail::<wire::WorkAns>()?;
            Answer::WorkAns {
                check: a.check,
                status: a.status,
                state: a.state,
                nested: Answers::new(tail),
            }
        }
        tag::WK_REF => Answer::WkRef(rec.text()?),
        tag::WK_TARGET => Answer::WkTarget(rec.text()?),
        tag::MEMBER_SET_HEALTH_ANS => {
            let a = rec.pod::<wire::MemberSetAns>()?;
            Answer::MemberSetHealth {
                check: a.check,
                status: a.status,
                usable: a.usable,
                inflight: a.inflight,
                trip_count: a.trip_count,
            }
        }
        tag::ENTITLE_ANS => {
            let a = rec.pod::<wire::EntitleAns>()?;
            Answer::EntitleAns {
                check: a.check,
                granted: a.granted,
            }
        }
        tag::TRUST_ANS => {
            let (a, tail) = rec.pod_tail::<wire::TrustAns>()?;
            Answer::TrustAns {
                check: a.check,
                verdict: a.verdict,
                nested: Answers::new(tail),
            }
        }
        tag::JUDGE_ANS => {
            let (a, tail) = rec.pod_tail::<wire::JudgeAns>()?;
            Answer::JudgeAns {
                check: a.check,
                verdict: a.verdict,
                tail,
            }
        }
        rtag::ID_SUBJECT => Answer::IdSubject(rec.text()?),
        tag::BODY => Answer::Body(rec.body),
        tag::TR_CATALOG => Answer::TrCatalog(rec.body),
        tag::RF_CONNECT_URL => Answer::ConnectUrl(rec.body),
        tag::CH_ATTACH => {
            let (a, tail) = rec.pod_tail::<wire::ChanAttach>()?;
            Answer::ChAttach {
                generation: a.generation,
                slot: a.slot,
                greet: a.greet,
                reserved: a._r,
                tail,
            }
        }
        tag::STREAM_KIND => {
            let (k, word) = rec.pod_tail::<wire::StreamKindRec>()?;
            Answer::StreamKind {
                kind: k.kind,
                line: k.line,
                word,
            }
        }
        tag::I_ISSUED => {
            let (i, credential) = rec.pod_tail::<wire::IssuedRec>()?;
            Answer::Issued {
                check: i.check,
                status: i.status,
                expires_at_s: i.expires_at_s,
                credential: IssuedCredential(credential),
            }
        }
        tag::TR_ITEM_STATE => {
            let (s, tail) = rec.pod_tail::<wire::TrustItemState>()?;
            let (name, digests) = split(tail, s.name_len)?;
            Answer::TrustItem {
                verdict: s.verdict,
                flags: s.flags,
                name,
                digests,
            }
        }
        tag::PUSH_TARGET => {
            let (a, reference) = rec.pod_tail::<wire::PushAns>()?;
            Answer::PushTarget {
                check: a.check,
                status: a.status,
                reference,
            }
        }
        _ => Answer::Other,
    })
}

/// The plane's describe items, on the generic `Describe`.
pub trait Items {
    fn root_term(&mut self, term: &str) -> &mut Self;
    fn adopts_root(&mut self, from: &str, into: &str) -> &mut Self;
    fn group_path(&mut self, pointer: &str) -> &mut Self;
    fn checked_kind(&mut self, kind: &str) -> &mut Self;
    fn want_key(&mut self, key: &str) -> &mut Self;
    fn requires_section(&mut self, section: &str) -> &mut Self;
    fn legacy_class(&mut self, from: &str, class: &str) -> &mut Self;
    fn session_ceiling_s(&mut self, seconds: u64) -> &mut Self;
    fn metric_label(&mut self, slot: &str, word: &str) -> &mut Self;
    /// D_FACT_KEY: fact `key` (FK_* flags) named `name`.
    fn fact_key(&mut self, key: u32, flags: u32, name: &str) -> &mut Self;
    fn project_key(&mut self, key: &str) -> &mut Self;
    /// D_ROUTE with its D_ROUTE_CALLER class (ROUTE_* flags, a methods mask).
    fn route(&mut self, route: u32, methods: u32, flags: u32, path: &str, caller: u32)
    -> &mut Self;
    /// D_ROUTE_ADMISSION (SCOPE_*, MONEY_*, CALLERS_*; `kind` when the scope walks).
    fn route_admission(
        &mut self,
        route: u32,
        scope: u32,
        money: u32,
        callers: u32,
        kind: &str,
    ) -> &mut Self;
    fn route_span(&mut self, route: u32, span: &str) -> &mut Self;
    /// D_ROUTE_CHARGES: the money units `route` may charge. A name too long to state (over 255 bytes) fails the
    /// describe.
    fn route_charges(&mut self, route: u32, names: &[&str]) -> &mut Self;
    fn refusal_envelope(&mut self, route: u32) -> &mut Self;
    /// D_HEAD_SPAN: head `field` (with its `prefix` and `span`) read on `routes` (route, own).
    fn head_span(
        &mut self,
        field: &str,
        prefix: Option<&str>,
        span: Option<&str>,
        routes: &mut dyn Iterator<Item = (u32, u32)>,
    ) -> &mut Self;
    fn provider_protocol(&mut self, word: &str) -> &mut Self;
    fn provider_schema(&mut self, schema: &str) -> &mut Self;
    fn admin_openapi(&mut self, document: &str) -> &mut Self;
    fn output_content_type(&mut self, content_type: &str) -> &mut Self;
    fn mount(&mut self, path: &str) -> &mut Self;
    fn tick_s(&mut self, seconds: u64) -> &mut Self;
    fn retain_max(&mut self, records: u64) -> &mut Self;
    fn ending(&mut self) -> &mut Self;
    /// D_SINGLE_ASK: opt into single-ask request (`RQ_INLINE_TARGET`) and coalesced response (`P_HEAD | P_BODY | P_END`).
    fn single_ask(&mut self) -> &mut Self;
    /// D_ANSWER_SLAB: opt into core 2.3 `ANSWER_SLAB` (`0x0063`) answers.
    #[cfg(feature = "answer-slab")]
    fn answer_slab(&mut self) -> &mut Self;
    fn registration_default_protocol(&mut self, word: &str) -> &mut Self;
    /// D_FORMATS: the settings and data formats written and the oldest converted, and whether `check` settles and
    /// the plugin narrates. One item.
    fn stated_formats(
        &mut self,
        settings: [u32; 2],
        data: [u32; 2],
        check_settles: bool,
        narrates: bool,
    ) -> &mut Self;
    /// D_PROTOCOL_AUTH: the default outbound binding (`style`, `settings_json`) of a keyed member speaking `word`.
    fn protocol_auth(&mut self, word: &str, style: &str, settings_json: &str) -> &mut Self;
    /// D_UPSTREAM_PATH: where the plane's members sit in its block (an RFC 6901 pointer ending in `*`).
    fn upstream_path(&mut self, pointer: &'static str) -> &mut Self;
    /// D_PUBLIC_URL_PATH.
    fn public_url_path(&mut self, pointer: &'static str) -> &mut Self;
    /// D_CALLER_UPSTREAMS_PATH.
    fn caller_upstreams_path(&mut self, pointer: &'static str) -> &mut Self;
    /// D_ROUTE_AUTH_PATH.
    fn route_auth_path(&mut self, pointer: &'static str) -> &mut Self;
    /// D_ROUTE alone (`auth` 0), for a plane that states its callers apart (`route_caller`).
    fn route_decl(&mut self, route: u32, methods: u32, flags: u32, path: &str) -> &mut Self;
    /// D_ROUTE_CALLER alone.
    fn route_caller(&mut self, route: u32, class: u32) -> &mut Self;
    /// D_ROUTE_ISSUES: `route` issues credentials for its resources.
    fn route_issues(&mut self, route: u32) -> &mut Self;
    /// D_ROUTE_EMPTY_WALK: `route` serves with no configured member.
    fn route_empty_walk(&mut self, route: u32) -> &mut Self;
    /// D_ROUTE_MEDIA: `route` opens media sessions (`accepts` RV_ACCEPTs at most, MS_* flags).
    fn route_media(&mut self, route: u32, accepts: u32, flags: u32) -> &mut Self;
}

impl Items for Describe<'_> {
    fn root_term(&mut self, term: &str) -> &mut Self {
        self.item_text(tag::D_ROOT_TERM, term)
    }
    fn adopts_root(&mut self, from: &str, into: &str) -> &mut Self {
        self.item_nested(tag::D_ADOPTS_ROOT, |w| {
            w.put_text(tag::AR_FROM, from)?;
            w.put_text(tag::AR_INTO, into)
        })
    }
    fn group_path(&mut self, pointer: &str) -> &mut Self {
        self.item_text(tag::D_GROUP_PATH, pointer)
    }
    fn checked_kind(&mut self, kind: &str) -> &mut Self {
        self.item_text(tag::D_CHECKED_KIND, kind)
    }
    fn want_key(&mut self, key: &str) -> &mut Self {
        self.item_text(tag::D_WANT_KEY, key)
    }
    fn requires_section(&mut self, section: &str) -> &mut Self {
        self.item_text(tag::D_REQUIRES_SECTION, section)
    }
    fn legacy_class(&mut self, from: &str, class: &str) -> &mut Self {
        self.item_nested(tag::D_LEGACY_CLASS, |w| {
            w.put_text(tag::LG_FROM, from)?;
            w.put_text(tag::LG_CLASS, class)
        })
    }
    fn session_ceiling_s(&mut self, seconds: u64) -> &mut Self {
        self.item(tag::D_SESSION_CEILING_S, &seconds.to_le_bytes())
    }
    fn metric_label(&mut self, slot: &str, word: &str) -> &mut Self {
        self.item_nested(tag::D_METRIC_LABEL, |w| {
            w.put_text(tag::ML_SLOT, slot)?;
            w.put_text(tag::ML_WORD, word)
        })
    }
    fn fact_key(&mut self, key: u32, flags: u32, name: &str) -> &mut Self {
        let rec = wire::KeyDeclRec { key, flags };
        self.item_parts(tag::D_FACT_KEY, &[rec.as_bytes(), name.as_bytes()])
    }
    fn project_key(&mut self, key: &str) -> &mut Self {
        self.item_text(tag::D_PROJECT_KEY, key)
    }
    fn route(
        &mut self,
        route: u32,
        methods: u32,
        flags: u32,
        path: &str,
        caller: u32,
    ) -> &mut Self {
        let rec = wire::RouteRec {
            route,
            methods,
            flags,
            auth: 0,
        };
        self.item_parts(tag::D_ROUTE, &[rec.as_bytes(), path.as_bytes()]);
        let class = wire::RouteCallerRec {
            route,
            class: caller,
        };
        self.item(tag::D_ROUTE_CALLER, class.as_bytes())
    }
    fn route_admission(
        &mut self,
        route: u32,
        scope: u32,
        money: u32,
        callers: u32,
        kind: &str,
    ) -> &mut Self {
        let rec = wire::RouteAdmissionRec {
            route,
            scope,
            money,
            callers,
        };
        self.item_parts(tag::D_ROUTE_ADMISSION, &[rec.as_bytes(), kind.as_bytes()])
    }
    fn route_span(&mut self, route: u32, span: &str) -> &mut Self {
        let rec = wire::RouteHeaderRec { route, _r: 0 };
        self.item_parts(tag::D_ROUTE_SPAN, &[rec.as_bytes(), span.as_bytes()])
    }
    fn route_charges(&mut self, route: u32, names: &[&str]) -> &mut Self {
        // A name no body can state fails the describe, as one that does not fit would: dropped, the route would
        // charge every class.
        match crate::vocab::route1::charges_body(route, names) {
            Some(body) => self.item(tag::D_ROUTE_CHARGES, &body),
            None => self.refuse(),
        }
    }
    fn refusal_envelope(&mut self, route: u32) -> &mut Self {
        self.item(
            tag::D_REFUSAL_ENVELOPE,
            wire::RouteHeaderRec { route, _r: 0 }.as_bytes(),
        )
    }
    fn head_span(
        &mut self,
        field: &str,
        prefix: Option<&str>,
        span: Option<&str>,
        routes: &mut dyn Iterator<Item = (u32, u32)>,
    ) -> &mut Self {
        self.item_nested(tag::D_HEAD_SPAN, |w| {
            w.put_text(tag::HS_FIELD, field)?;
            if let Some(prefix) = prefix {
                w.put_text(tag::HS_PREFIX, prefix)?;
            }
            if let Some(span) = span {
                w.put_text(tag::HS_SPAN, span)?;
            }
            // A loop, not `try_for_each`: that method needs `Self: Sized`, and `routes` is a trait object.
            for (route, own) in &mut *routes {
                w.put_pod(tag::HS_ROUTE, &wire::HeadRouteRec { route, own })?;
            }
            Ok(())
        })
    }
    fn provider_protocol(&mut self, word: &str) -> &mut Self {
        self.item_text(tag::D_PROVIDER_PROTOCOL, word)
    }
    fn provider_schema(&mut self, schema: &str) -> &mut Self {
        self.item_text(tag::D_PROVIDER_SCHEMA, schema)
    }
    fn admin_openapi(&mut self, document: &str) -> &mut Self {
        self.item_text(tag::D_ADMIN_OPENAPI, document)
    }
    fn output_content_type(&mut self, content_type: &str) -> &mut Self {
        self.item_text(tag::D_OUTPUT_CONTENT_TYPE, content_type)
    }
    fn mount(&mut self, path: &str) -> &mut Self {
        self.item_text(tag::D_MOUNT, path)
    }
    fn tick_s(&mut self, seconds: u64) -> &mut Self {
        self.item(tag::D_TICK_S, &seconds.to_le_bytes())
    }
    fn retain_max(&mut self, records: u64) -> &mut Self {
        self.item(tag::D_RETAIN_MAX, &records.to_le_bytes())
    }
    fn ending(&mut self) -> &mut Self {
        self.item(tag::D_ENDING, &[])
    }
    fn single_ask(&mut self) -> &mut Self {
        self.item(tag::D_SINGLE_ASK, &[])
    }
    #[cfg(feature = "answer-slab")]
    fn answer_slab(&mut self) -> &mut Self {
        self.item(tag::D_ANSWER_SLAB, &[])
    }
    fn registration_default_protocol(&mut self, word: &str) -> &mut Self {
        self.item_text(tag::D_REGISTRATION_DEFAULT_PROTOCOL, word)
    }
    fn protocol_auth(&mut self, word: &str, style: &str, settings_json: &str) -> &mut Self {
        wire::DescribeExt::protocol_auth(self, word, style, settings_json)
    }
    fn upstream_path(&mut self, pointer: &'static str) -> &mut Self {
        wire::DescribeExt::upstream_path(self, pointer)
    }
    fn public_url_path(&mut self, pointer: &'static str) -> &mut Self {
        wire::DescribeExt::public_url_path(self, pointer)
    }
    fn caller_upstreams_path(&mut self, pointer: &'static str) -> &mut Self {
        wire::DescribeExt::caller_upstreams_path(self, pointer)
    }
    fn route_auth_path(&mut self, pointer: &'static str) -> &mut Self {
        wire::DescribeExt::route_auth_path(self, pointer)
    }
    fn route_decl(&mut self, route: u32, methods: u32, flags: u32, path: &str) -> &mut Self {
        let rec = wire::RouteRec {
            route,
            methods,
            flags,
            auth: 0,
        };
        self.item_parts(tag::D_ROUTE, &[rec.as_bytes(), path.as_bytes()])
    }
    fn route_empty_walk(&mut self, route: u32) -> &mut Self {
        self.item(
            tag::D_ROUTE_EMPTY_WALK,
            records::U32Rec {
                value: route,
                _r: 0,
            }
            .as_bytes(),
        )
    }
    fn route_issues(&mut self, route: u32) -> &mut Self {
        wire::route_issues(self, route);
        self
    }
    fn route_media(&mut self, route: u32, accepts: u32, flags: u32) -> &mut Self {
        let rec = wire::RouteMediaRec {
            route,
            accepts,
            flags,
            _r: 0,
        };
        self.item_pod_nested(tag::D_ROUTE_MEDIA, &rec, |_| Ok(()))
    }
    fn route_caller(&mut self, route: u32, class: u32) -> &mut Self {
        self.item(
            tag::D_ROUTE_CALLER,
            wire::RouteCallerRec { route, class }.as_bytes(),
        )
    }
    fn stated_formats(
        &mut self,
        settings: [u32; 2],
        data: [u32; 2],
        check_settles: bool,
        narrates: bool,
    ) -> &mut Self {
        let mut flags = 0;
        if check_settles {
            flags |= records::FMT_CHECK_SETTLES;
        }
        if narrates {
            flags |= records::FMT_NARRATES;
        }
        Describe::formats(
            self,
            records::FormatsRec {
                settings: settings[0],
                settings_oldest: settings[1],
                data: data[0],
                data_oldest: data[1],
                flags,
                _r: 0,
            },
        )
    }
}

/// The legacy entries of a typed plane: each wraps the call's views and the answer buffer (no copy) and calls the
/// typed method.
#[doc(hidden)]
pub mod entry {
    use super::*;

    fn out<'w, 'o>(w: &'w mut records::Out<'o>) -> Out<'w, 'o> {
        Out { w }
    }

    pub fn request<T: Plane>(
        p: &T,
        h: &Host,
        req: &wire::PlaneReq<'_>,
        body: Bytes<'_>,
        w: &mut records::Out<'_>,
    ) -> Result<T::Session, Fail> {
        let body = Body {
            bytes: body,
            flags: req.flags,
            host: w.host(),
        };
        p.request(Ctx::new(h), &Req { r: req }, body, &mut out(w))
    }
    pub fn upstream<T: Plane>(
        p: &T,
        h: &Host,
        s: &mut T::Session,
        t: &wire::Target<'_>,
        w: &mut records::Out<'_>,
    ) -> Result<(), Fail> {
        p.upstream(Ctx::new(h), s, &Target { t }, &mut out(w))
    }
    #[allow(clippy::too_many_arguments)]
    pub fn piece<T: Plane>(
        p: &T,
        h: &Host,
        s: &mut T::Session,
        from: u32,
        exchange: u32,
        flags: u32,
        bytes: Bytes<'_>,
        w: &mut records::Out<'_>,
    ) -> Result<(), Fail> {
        let piece = Piece {
            from,
            exchange,
            flags,
            bytes: bytes.get(),
        };
        p.piece(Ctx::new(h), s, piece, &mut out(w))
    }
    pub fn end<T: Plane>(
        p: &T,
        h: &Host,
        s: T::Session,
        w: &mut records::Out<'_>,
    ) -> Result<(), Fail> {
        p.end(Ctx::new(h), s, &mut out(w))
    }
    pub fn rewrite<T: Plane>(
        p: &T,
        h: &Host,
        s: &mut T::Session,
        conversation: Bytes<'_>,
        w: &mut records::Out<'_>,
    ) -> Result<(), Fail> {
        p.rewrite(Ctx::new(h), s, conversation.get(), &mut out(w))
    }
    pub fn render<T: Plane>(
        p: &T,
        h: &Host,
        req: &wire::PlaneReq<'_>,
        what: u32,
        arg: Bytes<'_>,
        w: &mut records::Out<'_>,
    ) -> Result<(), Fail> {
        p.render(Ctx::new(h), &Req { r: req }, what, arg.get(), &mut out(w))
    }
    pub async fn admin<T: Plane>(
        p: &T,
        h: &'static Host,
        op: u32,
        arg: ChainBytes,
    ) -> Result<Reply, Fail> {
        let mut staged = Staged::new();
        p.admin(Ctx::new(h), op, Arg(arg), &mut staged).await?;
        Ok(staged.0)
    }
    pub fn probe<T: Plane>(
        p: &T,
        h: &Host,
        t: &wire::Target<'_>,
        w: &mut records::Out<'_>,
    ) -> Result<T::Session, Fail> {
        p.probe(Ctx::new(h), &Target { t }, &mut out(w))
    }
    pub fn demux<T: Plane>(
        p: &T,
        h: &Host,
        key: &str,
        message: Bytes<'_>,
        w: &mut records::Out<'_>,
    ) -> Result<(), Fail> {
        p.demux(Ctx::new(h), key, message.get(), &mut out(w))
    }
    pub fn select_resources<T: Plane>(
        p: &T,
        h: &Host,
        mode: u32,
        req: &wire::PlaneReq<'_>,
        body: Bytes<'_>,
        w: &mut records::Out<'_>,
    ) -> Result<(), Fail> {
        p.select_resources(Ctx::new(h), mode, &Req { r: req }, body.get(), &mut out(w))
    }
    pub fn channel<T: Plane>(
        p: &T,
        h: &Host,
        s: &mut T::Session,
        t: &wire::Target<'_>,
        w: &mut records::Out<'_>,
    ) -> Result<(), Fail> {
        p.channel(Ctx::new(h), s, &Target { t }, &mut out(w))
    }
}

/// `Open::describe` of a plane: the schema, then the plugin's own items (`Items` on `Describe`), as the legacy planes
/// wrote them.
pub fn describe<T: Plane>(d: &mut Describe<'_>) {
    if T::SCHEMA_IN_DESCRIBE {
        T::describe(d);
        return;
    }
    if T::METHODS != 0 {
        d.methods(T::METHODS);
    }
    super::adapter::describe_head::<T>(d);
}

/// Builder for a rev 6 `SIGHT` record carrying raw JSON manifests (`TR_MANIFEST_DOC` / `TR_MANIFEST_ITEM`)
/// or stale markers (`SIGHT_STALE`).
pub struct SightWriter {
    flags: u32,
    tail: Staged,
}

impl SightWriter {
    /// Start a sighting record for `party`.
    pub fn new(party: &str) -> Result<Self, Full> {
        let mut tail = Staged::new();
        tail.tr_party(party)?;
        Ok(Self { flags: 0, tail })
    }

    /// Emit the raw JSON manifest document (`TR_MANIFEST_DOC`) for core RFC 8785 JCS + SHA-256 hashing. At most once,
    /// and before any [`SightWriter::manifest_item_json`]: core refuses the record otherwise.
    pub fn manifest_json(&mut self, raw_json: &[u8]) -> Result<&mut Self, Full> {
        self.flags |= wire::SIGHT_RAW_JSON;
        self.tail.tr_manifest_doc(raw_json)?;
        Ok(self)
    }

    /// Emit a named raw JSON manifest item (`TR_MANIFEST_ITEM`) for core RFC 8785 JCS + SHA-256 hashing.
    pub fn manifest_item_json(&mut self, name: &str, raw_json: &[u8]) -> Result<&mut Self, Full> {
        self.flags |= wire::SIGHT_RAW_JSON;
        self.tail.tr_manifest_item(name, raw_json)?;
        Ok(self)
    }

    /// Mark the sighting as stale/unreachable (`SIGHT_STALE`).
    pub fn mark_stale(&mut self) -> &mut Self {
        self.flags |= wire::SIGHT_STALE;
        self
    }

    /// Emit the completed `SIGHT` record into `out`.
    pub fn finish<S: Sink>(self, out: &mut S) -> Result<(), Full> {
        out.sight(self.flags, &self.tail)
    }
}

/// What `typed::plane` re-exports: the views, sinks, reader, describe items and commit words a plane names.
pub mod surface {
    pub use super::Screened;
    pub use super::{
        APPLIED, Answer, AnswerErr, Answers, Arg, Body, CONFLICT, Held, IssuedCredential, Items,
        Out, PRED_ABSENT, PRED_EQUALS, PRED_PRESENT, Piece, REC_CALLER, Req, SightWriter, Sink,
        Staged, Target,
    };
    pub use crate::fail::Fail;
    pub use crate::plane::{CandidateParams, CandidateTarget};
    /// The most operations one COMMIT carries.
    pub use crate::records::commit::MAX_OPS;
    /// The ledger words: millionths per unit, and why a count is unread (`Sink::ledger_unread`).
    pub use crate::records::ledger::{LU_TRUNCATED, LU_UNREADABLE, MICROS};
    /// The metric words: kinds (MX_COUNTER, MX_GAUGE, MX_SUMMARY) and ops (MX_ADD, MX_SET, MX_OBSERVE).
    pub use crate::records::metric::{
        MX_ADD, MX_COUNTER, MX_GAUGE, MX_OBSERVE, MX_SET, MX_SUMMARY,
    };
    /// A plane method's result.
    pub type Res<T = ()> = Result<T, Fail>;
    /// The answer of a cold method a plane does not implement.
    pub fn unsupported<T>() -> Res<T> {
        Err(Fail::unsupported())
    }
}

/// `typed_plugin!(Plane, T, ..)`'s kind arm: the legacy plane trait over the typed one.
#[doc(hidden)]
#[macro_export]
macro_rules! __typed_plane {
    ($T:ty) => {
        impl $crate::Plane for $T {
            type Session = <$T as $crate::typed::plane::Plane>::Session;
            fn request(
                &self,
                h: &$crate::__wire::host::Host,
                req: &$crate::plane::PlaneReq<'_>,
                body: $crate::__wire::types::Bytes<'_>,
                out: &mut $crate::__wire::records::Out<'_>,
            ) -> ::core::result::Result<Self::Session, $crate::__wire::fail::Fail> {
                $crate::typed::plane_adapter::entry::request(self, h, req, body, out)
            }
            fn upstream(
                &self,
                h: &$crate::__wire::host::Host,
                s: &mut Self::Session,
                target: &$crate::plane::Target<'_>,
                out: &mut $crate::__wire::records::Out<'_>,
            ) -> ::core::result::Result<(), $crate::__wire::fail::Fail> {
                $crate::typed::plane_adapter::entry::upstream(self, h, s, target, out)
            }
            fn piece(
                &self,
                h: &$crate::__wire::host::Host,
                s: &mut Self::Session,
                from: u32,
                exchange: u32,
                flags: u32,
                bytes: $crate::__wire::types::Bytes<'_>,
                out: &mut $crate::__wire::records::Out<'_>,
            ) -> ::core::result::Result<(), $crate::__wire::fail::Fail> {
                $crate::typed::plane_adapter::entry::piece(
                    self, h, s, from, exchange, flags, bytes, out,
                )
            }
            fn end(
                &self,
                h: &$crate::__wire::host::Host,
                s: Self::Session,
                out: &mut $crate::__wire::records::Out<'_>,
            ) -> ::core::result::Result<(), $crate::__wire::fail::Fail> {
                $crate::typed::plane_adapter::entry::end(self, h, s, out)
            }
            fn rewrite(
                &self,
                h: &$crate::__wire::host::Host,
                s: &mut Self::Session,
                conversation: $crate::__wire::types::Bytes<'_>,
                out: &mut $crate::__wire::records::Out<'_>,
            ) -> ::core::result::Result<(), $crate::__wire::fail::Fail> {
                $crate::typed::plane_adapter::entry::rewrite(self, h, s, conversation, out)
            }
            fn render(
                &self,
                h: &$crate::__wire::host::Host,
                req: &$crate::plane::PlaneReq<'_>,
                what: u32,
                arg: $crate::__wire::types::Bytes<'_>,
                out: &mut $crate::__wire::records::Out<'_>,
            ) -> ::core::result::Result<(), $crate::__wire::fail::Fail> {
                $crate::typed::plane_adapter::entry::render(self, h, req, what, arg, out)
            }
            fn admin(
                &self,
                h: &'static $crate::__wire::host::Host,
                op: u32,
                arg: $crate::__wire::need::ChainBytes,
            ) -> impl ::core::future::Future<
                Output = ::core::result::Result<
                    $crate::__wire::records::Reply,
                    $crate::__wire::fail::Fail,
                >,
            > + Send {
                $crate::typed::plane_adapter::entry::admin(self, h, op, arg)
            }
            fn probe(
                &self,
                h: &$crate::__wire::host::Host,
                target: &$crate::plane::Target<'_>,
                out: &mut $crate::__wire::records::Out<'_>,
            ) -> ::core::result::Result<Self::Session, $crate::__wire::fail::Fail> {
                $crate::typed::plane_adapter::entry::probe(self, h, target, out)
            }
            fn demux(
                &self,
                h: &$crate::__wire::host::Host,
                key: $crate::__wire::types::Str<'_>,
                message: $crate::__wire::types::Bytes<'_>,
                out: &mut $crate::__wire::records::Out<'_>,
            ) -> ::core::result::Result<(), $crate::__wire::fail::Fail> {
                $crate::typed::plane_adapter::entry::demux(self, h, key.get(), message, out)
            }
            fn select_resources(
                &self,
                h: &$crate::__wire::host::Host,
                mode: u32,
                req: &$crate::plane::PlaneReq<'_>,
                body: $crate::__wire::types::Bytes<'_>,
                out: &mut $crate::__wire::records::Out<'_>,
            ) -> ::core::result::Result<(), $crate::__wire::fail::Fail> {
                $crate::typed::plane_adapter::entry::select_resources(self, h, mode, req, body, out)
            }
            fn channel(
                &self,
                h: &$crate::__wire::host::Host,
                s: &mut Self::Session,
                target: &$crate::plane::Target<'_>,
                out: &mut $crate::__wire::records::Out<'_>,
            ) -> ::core::result::Result<(), $crate::__wire::fail::Fail> {
                $crate::typed::plane_adapter::entry::channel(self, h, s, target, out)
            }
        }
    };
}

#[cfg(test)]
mod chain_state_tests {
    use super::*;

    /// A malformed CHAIN_STATE (the wrong size, or a nonzero reserved field) is an error naming the LOOKUP slot it
    /// answers, never dropped, so a plane marks that slot unread. A record too short to name a slot is a record
    /// error; the valid state after them still reads.
    #[test]
    fn a_malformed_chain_state_is_an_error_carrying_its_lookup() {
        let state = |lookup, _r| wire::ChainState {
            lookup,
            _r,
            len: 5,
            broken_at: 0,
        };
        let mut ans = Reply::new();
        ans.put(tag::CHAIN_STATE, &4u32.to_le_bytes())
            .expect("fits");
        ans.put_pod(tag::CHAIN_STATE, &state(7, 1)).expect("fits");
        ans.put(tag::CHAIN_STATE, &[1, 2]).expect("fits");
        ans.put_pod(tag::CHAIN_STATE, &state(2, 0)).expect("fits");
        let got: Vec<_> = Answers::new(ans.as_bytes()).collect();
        assert_eq!(got.len(), 4);
        assert!(matches!(got[0], Err(AnswerErr { lookup: Some(4) })));
        assert!(matches!(got[1], Err(AnswerErr { lookup: Some(7) })));
        assert!(matches!(got[2], Err(AnswerErr { lookup: None })));
        assert!(matches!(
            got[3],
            Ok(Answer::ChainState {
                lookup: 2,
                len: 5,
                broken_at: 0
            })
        ));
        let fail = Fail::from(AnswerErr { lookup: Some(4) });
        assert_eq!(fail.code(), crate::fail::refused::R_INVALID);
    }

    /// The records of an answer can hold an issued credential, so their `Debug` states the length alone.
    #[test]
    fn fix1_answers_debug_shows_no_record_bytes() {
        let issued = wire::IssuedRec {
            check: 1,
            status: 0,
            expires_at_s: 9,
        };
        let mut ans = Reply::new();
        ans.put_pod_tail(tag::I_ISSUED, &issued, b"s3cr3t")
            .expect("fits");
        let shown = format!("{:?}", Answers::new(ans.as_bytes()));
        assert_eq!(shown, format!("Answers({} bytes)", ans.as_bytes().len()));
        assert!(!shown.contains("115, 51, 99"), "{shown}");
    }

    #[test]
    fn screened_into_counts_cl_body_unchanged_as_payload() {
        let mut staged = Staged::new();
        staged.respond(200, 0).expect("respond");
        staged.body_unchanged().expect("body_unchanged");
        staged.end().expect("end");
        let mut dst = Staged::new();
        let seen = staged.screened_into(&mut dst).expect("screened_into");
        assert!(
            seen.payload,
            "CL_BODY_UNCHANGED must set Screened::payload so output screening sees it"
        );
        assert!(seen.ended);
    }
}
