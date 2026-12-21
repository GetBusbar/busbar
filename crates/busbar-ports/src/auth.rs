// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Host-side auth port and `Identity` record-backed view.

use std::sync::Arc;

use busbar_contract::secure::SecureVec;
#[cfg(test)]
use busbar_plugin_sdk::auth::{self as abi, tag as t};
use busbar_plugin_sdk::host_side::caller::BoxFut;
use busbar_plugin_sdk::host_side::codec::auth::{self as codec, VerifiedIdentity, VerifyRead};
#[cfg(test)]
use busbar_plugin_sdk::records::{tag, Writer};
use busbar_plugin_sdk::records::{Fixed, Full, RecErr, Records};

use crate::{CallCx, PortError};

pub use busbar_plugin_sdk::host_side::codec::auth::{
    AuthIn, CarrierPlace, DeclaredCarrier, FrameIn, FrameOut, Head, IssuedShape, Lines, LoginIn,
    OutboundAnswer, Responded, ServeIn, ServeOut, UpstreamIn,
};

/// Verified identity backed by its raw record bytes in a wiped `SecureVec`.
#[derive(Clone)]
pub struct Identity {
    recs: Arc<SecureVec>,
    id_len: u32,
    cache_s: Option<u32>,
    expires_at_s: Option<u64>,
    replay: Option<(Arc<SecureVec>, u64)>,
    bound: bool,
    live_until_s: Option<u64>,
}

impl core::fmt::Debug for Identity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Identity")
            .field("identity_bytes", &self.id_len)
            .field("has_replay", &self.replay.is_some())
            .finish_non_exhaustive()
    }
}

impl Identity {
    /// Contiguous `ID_SUBJECT`, `ID_GROUP*`, `ID_CLAIM*` prefix validated at decode.
    pub fn identity_records(&self) -> &[u8] {
        self.recs.get(..self.id_len as usize).unwrap_or_default()
    }

    pub fn subject(&self) -> &str {
        codec::identity_subject(self.identity_records())
    }

    pub fn groups(&self) -> impl Iterator<Item = &str> {
        codec::identity_groups(self.identity_records())
    }

    pub fn claims(&self) -> impl Iterator<Item = (&str, &[u8])> {
        codec::identity_claims(self.identity_records())
    }

    pub fn strip(&self) -> impl Iterator<Item = &str> {
        codec::answer_strip(self.recs.get(self.id_len as usize..).unwrap_or_default())
    }

    /// Returns `None` when the answer carried `REPLAY` (never verdict-cached), else `F_CACHE_S`.
    pub fn cache_s(&self) -> Option<u32> {
        if self.replay.is_some() {
            return None;
        }
        self.cache_s
    }

    pub fn expires_at_s(&self) -> Option<u64> {
        self.expires_at_s
    }

    /// Opaque `VF_AUDIENCE` binding, if stated.
    pub fn audience(&self) -> Option<&str> {
        codec::answer_audience(self.recs.get(self.id_len as usize..).unwrap_or_default())
    }

    /// Whether the credential was verified as sender-constrained (`VF_BOUND`).
    pub fn bound(&self) -> bool {
        self.bound
    }

    /// Epoch seconds until which the verdict stands (`VF_LIVE_UNTIL`); cache never serves past this.
    pub fn live_until_s(&self) -> Option<u64> {
        self.live_until_s
    }

    /// Raw `REPLAY` claim `(key, ttl_s)`.
    pub fn replay(&self) -> Option<(&[u8], u64)> {
        self.replay.as_ref().map(|(key, ttl_s)| (&key[..], *ttl_s))
    }

    /// Builds an identity for a core-verified ticket (`ID_SUBJECT` + `scope` claim).
    pub fn from_ticket(subject: &str, scope: &str) -> Identity {
        Self::written(codec::ticket_identity_size(subject, scope), |w| {
            codec::write_ticket_identity(w, subject, scope)
        })
    }

    /// Builds a subject-only identity for a core-verified principal.
    pub fn of_subject(subject: &str) -> Identity {
        Self::written(16 + subject.len(), |w| {
            codec::write_subject_identity(w, subject)
        })
    }

    fn written(room: usize, write: impl FnOnce(&mut Fixed<'_>) -> Result<(), Full>) -> Identity {
        let mut recs = SecureVec::zeroed(room);
        let mut w = Fixed::new(&mut recs[..]);
        let fits = write(&mut w);
        debug_assert!(fits.is_ok(), "an identity fits its room");
        let len = w.len();
        recs.truncate(len);
        Identity {
            recs: Arc::new(recs),
            id_len: u32::try_from(len).unwrap_or(0),
            cache_s: None,
            expires_at_s: None,
            replay: None,
            bound: false,
            live_until_s: None,
        }
    }
}

/// Decoded `OK` payload from `verify` / `verify_io`.
#[derive(Debug)]
pub enum VerifyOk {
    Identity(Identity),
    IssuedWanted(Box<str>),
}

impl From<VerifiedIdentity> for Identity {
    fn from(v: VerifiedIdentity) -> Self {
        Identity {
            recs: Arc::new(v.recs),
            id_len: v.id_len,
            cache_s: v.cache_s,
            expires_at_s: v.expires_at_s,
            replay: v.replay.map(|(key, ttl_s)| (Arc::new(key), ttl_s)),
            bound: v.bound,
            live_until_s: v.live_until_s,
        }
    }
}

/// Decodes an `OK` `verify` / `verify_io` answer; malformed records map to adapter faults.
pub fn decode_verify_ok(records: Records<'_>) -> Result<VerifyOk, RecErr> {
    Ok(match codec::decode_verify_ok(records)? {
        VerifyRead::Identity(id) => VerifyOk::Identity(Identity::from(id)),
        VerifyRead::IssuedWanted(id) => VerifyOk::IssuedWanted(id),
    })
}

/// Decodes an `OK` login identity (`ID_*` and ordinary metrics only; no `STRIP`, `FACT`, or `REPLAY`).
pub fn decode_login_identity(records: Records<'_>) -> Result<Identity, RecErr> {
    codec::decode_login_identity(records).map(Identity::from)
}

/// Decodes an `OK` verify answer from a `D_RESPONDER` image.
pub fn decode_respond_ok(records: Records<'_>, status_allowed: bool) -> Result<Responded, RecErr> {
    codec::decode_respond_ok(records, status_allowed)
}

/// Raw outcome of a single plugin `verify` invocation; host policy decides subsequent steps.
#[derive(Clone, Debug)]
pub enum VerifyAnswer {
    Identity(Identity),
    /// Responder image answer (`D_RESPONDER`).
    Responded(Responded),
    NotMine,
    Refused {
        code: u32,
        text: Box<str>,
    },
    IssuedWanted(Box<str>),
    KeysStale,
}

/// Sync verification returns inline; `Io` drives one async `verify_io` invocation.
pub enum Verify<'a> {
    Done(Result<VerifyAnswer, PortError>),
    Io(BoxFut<'a, Result<VerifyAnswer, PortError>>),
}

pub enum LoginAnswer {
    Redirect {
        url: Box<str>,
        state: SecureVec,
    },
    Identity(Identity),
    /// Completed caller-connection grant blob (`L_CONNECT`).
    Grant(SecureVec),
}

pub trait AuthPort: Send + Sync + 'static {
    fn facts(&self) -> u64;
    fn cred_headers(&self) -> &[Box<str>];
    /// Declared `WWW-Authenticate` challenge template (`D_CHALLENGE`), if any.
    fn challenge(&self) -> Option<&str> {
        None
    }
    /// Declared credential carriers (`D_CARRIER*`).
    fn carriers(&self) -> &[DeclaredCarrier] {
        &[]
    }
    /// Method bitmask for a `D_RESPONDER` image (runs before verifiers, never cached); `None` for verifiers.
    fn responder(&self) -> Option<u32> {
        None
    }
    /// Declared `D_BODY_MAX` limit for `FB_NEEDS_BODY` images; `None` fails closed on signed-body routes.
    fn body_max(&self) -> Option<u64> {
        None
    }
    fn issued_kind(&self) -> Option<&str>;
    fn verify<'a>(&'a self, cx: CallCx, req: &AuthIn<'_>, issued: Option<&[u8]>) -> Verify<'a>;
    fn login<'a>(
        &'a self,
        cx: CallCx,
        step: LoginIn<'a>,
    ) -> BoxFut<'a, Result<LoginAnswer, PortError>>;
    fn outbound<'a>(
        &'a self,
        cx: CallCx,
        req: &'a UpstreamIn<'a>,
    ) -> BoxFut<'a, Result<OutboundAnswer, PortError>>;
    fn refresh<'a>(&'a self, cx: CallCx) -> BoxFut<'a, Result<Option<u32>, PortError>>;
    /// Handles `/provision/<instance>/*` for `FB_PROVISION` images; otherwise refuses without a call.
    fn serve<'a>(
        &'a self,
        cx: CallCx,
        req: &'a ServeIn<'a>,
    ) -> BoxFut<'a, Result<ServeOut, PortError>>;
    /// Wraps one message of a held stream for `STYLE_FRAME` bindings (`M_FRAME`).
    fn frame<'a>(
        &'a self,
        cx: CallCx,
        req: &'a FrameIn<'a>,
    ) -> BoxFut<'a, Result<FrameOut, PortError>> {
        let _ = (cx, req);
        Box::pin(core::future::ready(Err(PortError::Call(
            busbar_plugin_sdk::fail::CallError::NotDeclared,
        ))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use busbar_plugin_sdk::host_side::codec::auth::{REPLAY_KEY_MAX, VF_AUDIENCE_MAX};
    use busbar_plugin_sdk::records::{Reply, U64Rec};

    fn replay_identity() -> Identity {
        let mut reply = Reply::new();
        reply
            .put_text(tag::ID_SUBJECT, "identity-private-canary")
            .unwrap();
        reply
            .put_pair(tag::ID_CLAIM, "claim", b"claim-private-canary")
            .unwrap();
        reply
            .put_pod_tail(t::REPLAY, &U64Rec { value: 10 }, b"replay-private-canary")
            .unwrap();
        identity(&reply)
    }

    #[test]
    fn native_identity_nested_debug_redacts_records_and_replay() {
        let answer = VerifyOk::Identity(replay_identity());
        let debug = format!("{answer:?}");
        for canary in [
            "identity-private-canary",
            "claim-private-canary",
            "replay-private-canary",
        ] {
            assert!(!debug.contains(canary));
            let bytes = canary
                .bytes()
                .map(|byte| byte.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            assert!(
                !debug.contains(&bytes),
                "Debug exposed credential-bearing record bytes"
            );
        }
    }

    #[test]
    fn native_identity_shares_secure_backing_until_last_owner_drops() {
        let first = replay_identity();
        let follower = first.clone();
        assert!(Arc::ptr_eq(&first.recs, &follower.recs));
        assert_eq!(
            first.replay().unwrap().0.as_ptr(),
            follower.replay().unwrap().0.as_ptr()
        );
        let before = busbar_contract::secure::wipe_counts().1;
        drop(first);
        assert_eq!(busbar_contract::secure::wipe_counts().1, before);
        assert_eq!(follower.subject(), "identity-private-canary");
        assert_eq!(follower.replay().unwrap().0, b"replay-private-canary");
        drop(follower);
        assert_eq!(busbar_contract::secure::wipe_counts().1, before + 2);
    }

    #[test]
    fn native_identity_decode_failure_releases_replay_custody() {
        let mut reply = Reply::new();
        reply.put_text(tag::ID_SUBJECT, "subject").unwrap();
        reply
            .put_pod_tail(t::REPLAY, &U64Rec { value: 10 }, b"failed-replay-canary")
            .unwrap();
        reply
            .put_text(tag::ID_GROUP, "invalid-after-replay")
            .unwrap();
        let before = busbar_contract::secure::wipe_counts().1;
        assert!(decode_verify_ok(Records::new(reply.as_bytes())).is_err());
        // The replay key and the identity block it was decoded beside: both wiped as they drop.
        assert_eq!(busbar_contract::secure::wipe_counts().1, before + 2);
    }

    #[test]
    fn native_ticket_identity_releases_secure_records() {
        let identity = Identity::from_ticket("private-ticket-subject", "scope");
        let before = busbar_contract::secure::wipe_counts().1;
        drop(identity);
        assert_eq!(busbar_contract::secure::wipe_counts().1, before + 1);
    }

    fn identity(w: &Reply) -> Identity {
        match decode_verify_ok(Records::new(w.as_bytes())).unwrap() {
            VerifyOk::Identity(id) => id,
            VerifyOk::IssuedWanted(id) => panic!("wanted {id}"),
        }
    }

    fn err(w: &Reply) -> RecErr {
        decode_verify_ok(Records::new(w.as_bytes())).unwrap_err()
    }

    #[test]
    fn an_identity_answer_reads_lazily_from_its_record_bytes() {
        let mut w = Reply::new();
        w.put_text(tag::ID_SUBJECT, "ada@example.com").unwrap();
        w.put_text(tag::ID_GROUP, "eng").unwrap();
        w.put_pair(tag::ID_CLAIM, "tenant", b"t1").unwrap();
        w.put_text(tag::ID_GROUP, "ops").unwrap();
        w.put_text(t::STRIP, "authorization").unwrap();
        w.put_fact(abi::F_CACHE_S, 120).unwrap();
        w.put_fact(abi::F_EXPIRES_AT_S, 1_700_000_600).unwrap();
        w.put_text(t::STRIP, "x-api-key").unwrap();
        w.put_metric(1, 1, 1.0, &[]).unwrap();
        let id = identity(&w);
        assert_eq!(id.subject(), "ada@example.com");
        assert_eq!(id.groups().collect::<Vec<_>>(), ["eng", "ops"]);
        assert_eq!(id.claims().collect::<Vec<_>>(), [("tenant", &b"t1"[..])]);
        assert_eq!(
            id.strip().collect::<Vec<_>>(),
            ["authorization", "x-api-key"]
        );
        assert_eq!(id.cache_s(), Some(120));
        assert_eq!(id.expires_at_s(), Some(1_700_000_600));
        assert_eq!(id.replay(), None);

        // identity_records() is exactly the ID_* prefix, passed unchanged to planes and hooks.
        let tags: Vec<u16> = Records::new(id.identity_records())
            .map(|r| r.unwrap().tag)
            .collect();
        assert_eq!(
            tags,
            [tag::ID_SUBJECT, tag::ID_GROUP, tag::ID_CLAIM, tag::ID_GROUP]
        );
    }

    #[test]
    fn the_identity_prefix_is_first_and_contiguous() {
        // ID_GROUP before ID_SUBJECT.
        let mut w = Reply::new();
        w.put_text(tag::ID_GROUP, "eng").unwrap();
        w.put_text(tag::ID_SUBJECT, "ada").unwrap();
        assert_eq!(err(&w), RecErr::Unknown(tag::ID_GROUP));
        // An ID_* record after STRIP.
        let mut w = Reply::new();
        w.put_text(tag::ID_SUBJECT, "ada").unwrap();
        w.put_text(t::STRIP, "authorization").unwrap();
        w.put_text(tag::ID_GROUP, "eng").unwrap();
        assert_eq!(err(&w), RecErr::Unknown(tag::ID_GROUP));
        // Two subjects.
        let mut w = Reply::new();
        w.put_text(tag::ID_SUBJECT, "ada").unwrap();
        w.put_text(tag::ID_SUBJECT, "eve").unwrap();
        assert_eq!(err(&w), RecErr::Unknown(tag::ID_SUBJECT));
        // No subject at all.
        assert_eq!(err(&Reply::new()), RecErr::Truncated);
        // A fact key the verify answer does not carry.
        let mut w = Reply::new();
        w.put_text(tag::ID_SUBJECT, "ada").unwrap();
        w.put_fact(abi::F_NEXT_REFRESH_S, 1).unwrap();
        assert_eq!(err(&w), RecErr::Size);
    }

    #[test]
    fn the_verdict_facts_of_a_verify_answer_are_accepted_and_read() {
        let mut w = Reply::new();
        w.put_text(tag::ID_SUBJECT, "ada").unwrap();
        w.put_text(t::STRIP, "authorization").unwrap();
        w.put_fact_text(abi::VF_AUDIENCE, "https://api.example.com/tools")
            .unwrap();
        w.put_fact(abi::VF_BOUND, 1).unwrap();
        w.put_fact(abi::VF_LIVE_UNTIL, 1_700_000_900).unwrap();
        w.put_fact(abi::F_CACHE_S, 60).unwrap();
        let id = identity(&w);
        assert_eq!(id.audience(), Some("https://api.example.com/tools"));
        assert!(id.bound());
        assert_eq!(id.live_until_s(), Some(1_700_000_900));
        assert_eq!(id.strip().collect::<Vec<_>>(), ["authorization"]);
        assert_eq!(id.cache_s(), Some(60));
        // The facts stay out of the identity prefix planes and hooks receive.
        let tags: Vec<u16> = Records::new(id.identity_records())
            .map(|r| r.unwrap().tag)
            .collect();
        assert_eq!(tags, [tag::ID_SUBJECT]);

        // An answer stating none is bound to no audience, not sender-constrained, with no stated standing.
        let mut w = Reply::new();
        w.put_text(tag::ID_SUBJECT, "ada").unwrap();
        let id = identity(&w);
        assert_eq!(id.audience(), None);
        assert!(!id.bound());
        assert_eq!(id.live_until_s(), None);
        assert_eq!(
            Identity::of_subject("ada").audience(),
            None,
            "a core-built identity states no audience"
        );
    }

    #[test]
    fn a_malformed_verdict_fact_is_a_fault() {
        let subject = || {
            let mut w = Reply::new();
            w.put_text(tag::ID_SUBJECT, "ada").unwrap();
            w
        };
        // VF_BOUND is FACT 1, nothing else.
        let mut w = subject();
        w.put_fact(abi::VF_BOUND, 0).unwrap();
        assert_eq!(err(&w), RecErr::Size);
        // Each fact at most once.
        let mut w = subject();
        w.put_fact(abi::VF_LIVE_UNTIL, 1).unwrap();
        w.put_fact(abi::VF_LIVE_UNTIL, 2).unwrap();
        assert_eq!(err(&w), RecErr::Size);
        let mut w = subject();
        w.put_fact_text(abi::VF_AUDIENCE, "a").unwrap();
        w.put_fact_text(abi::VF_AUDIENCE, "b").unwrap();
        assert_eq!(err(&w), RecErr::Size);
        // The audience is 1..=512 bytes of text.
        let mut w = subject();
        w.put_fact_text(abi::VF_AUDIENCE, "").unwrap();
        assert_eq!(err(&w), RecErr::Size);
        let mut w = subject();
        w.put_fact_text(abi::VF_AUDIENCE, &"a".repeat(VF_AUDIENCE_MAX + 1))
            .unwrap();
        assert_eq!(err(&w), RecErr::Size);
        // A text fact key the verify answer does not carry.
        let mut w = subject();
        w.put_fact_text(abi::F_CACHE_S, "60").unwrap();
        assert_eq!(err(&w), RecErr::Size);
        // Facts follow the subject.
        let mut w = Reply::new();
        w.put_fact_text(abi::VF_AUDIENCE, "a").unwrap();
        w.put_text(tag::ID_SUBJECT, "ada").unwrap();
        assert_eq!(err(&w), RecErr::Unknown(tag::FACT_TEXT));
    }

    #[test]
    fn a_replay_answer_is_never_cached_and_its_claim_is_bounded() {
        let mut w = Reply::new();
        w.put_text(tag::ID_SUBJECT, "hook").unwrap();
        w.put_fact(abi::F_CACHE_S, 300).unwrap();
        w.put_pod_tail(t::REPLAY, &U64Rec { value: 0 }, b"standard-webhooks/1/abc")
            .unwrap();
        let id = identity(&w);
        assert_eq!(id.cache_s(), None);
        assert_eq!(id.replay(), Some((&b"standard-webhooks/1/abc"[..], 1)));

        let mut w = Reply::new();
        w.put_text(tag::ID_SUBJECT, "hook").unwrap();
        w.put_pod_tail(t::REPLAY, &U64Rec { value: u64::MAX }, b"k")
            .unwrap();
        assert_eq!(identity(&w).replay(), Some((&b"k"[..], 86_400)));

        let mut w = Reply::new();
        w.put_text(tag::ID_SUBJECT, "hook").unwrap();
        w.put_pod_tail(
            t::REPLAY,
            &U64Rec { value: 10 },
            &[b'k'; REPLAY_KEY_MAX + 1],
        )
        .unwrap();
        assert_eq!(err(&w), RecErr::Size);
        let mut w = Reply::new();
        w.put_text(tag::ID_SUBJECT, "hook").unwrap();
        w.put_pod_tail(t::REPLAY, &U64Rec { value: 10 }, b"")
            .unwrap();
        assert_eq!(err(&w), RecErr::Size);
    }

    #[test]
    fn issued_wanted_stands_alone() {
        let mut w = Reply::new();
        w.put_text(t::ISSUED_WANTED, "AKIAEXAMPLE").unwrap();
        match decode_verify_ok(Records::new(w.as_bytes())).unwrap() {
            VerifyOk::IssuedWanted(id) => assert_eq!(&*id, "AKIAEXAMPLE"),
            VerifyOk::Identity(_) => panic!("not ISSUED_WANTED"),
        }
        w.put_text(tag::ID_SUBJECT, "ada").unwrap();
        assert_eq!(err(&w), RecErr::Unknown(tag::ID_SUBJECT));
        let mut w = Reply::new();
        w.put_text(tag::ID_SUBJECT, "ada").unwrap();
        w.put_text(t::ISSUED_WANTED, "AKIAEXAMPLE").unwrap();
        assert_eq!(err(&w), RecErr::Unknown(t::ISSUED_WANTED));
    }

    #[test]
    fn a_ticket_identity_is_its_subject_and_scope() {
        let id = Identity::from_ticket("svc-browser", "realtime");
        assert_eq!(id.subject(), "svc-browser");
        assert_eq!(
            id.claims().collect::<Vec<_>>(),
            [("scope", &b"realtime"[..])]
        );
        assert_eq!(id.groups().count(), 0);
        assert_eq!(id.strip().count(), 0);
        assert_eq!(
            (id.cache_s(), id.expires_at_s(), id.replay()),
            (None, None, None)
        );
        assert_eq!(id.identity_records().len(), {
            let mut w = Reply::new();
            w.put_text(tag::ID_SUBJECT, "svc-browser").unwrap();
            w.put_pair(tag::ID_CLAIM, "scope", b"realtime").unwrap();
            w.len()
        });
    }

    #[test]
    fn a_login_identity_carries_no_strip_and_no_replay() {
        let mut w = Reply::new();
        w.put_text(tag::ID_SUBJECT, "ada").unwrap();
        assert_eq!(
            decode_login_identity(Records::new(w.as_bytes()))
                .unwrap()
                .subject(),
            "ada"
        );
        w.put_text(t::STRIP, "authorization").unwrap();
        assert!(decode_login_identity(Records::new(w.as_bytes())).is_err());
        let mut w = Reply::new();
        w.put_text(tag::ID_SUBJECT, "ada").unwrap();
        w.put_pod_tail(t::REPLAY, &U64Rec { value: 5 }, b"k")
            .unwrap();
        assert!(decode_login_identity(Records::new(w.as_bytes())).is_err());
        let mut w = Reply::new();
        w.put_text(t::ISSUED_WANTED, "id").unwrap();
        assert!(decode_login_identity(Records::new(w.as_bytes())).is_err());
    }

    #[test]
    fn login_identity_accepts_identity_records_and_ordinary_metrics() {
        let mut reply = Reply::new();
        reply.put_metric(1, 1, 1.0, &[]).unwrap();
        reply.put_text(tag::ID_SUBJECT, "ada").unwrap();
        reply.put_text(tag::ID_GROUP, "eng").unwrap();
        reply.put_metric(1, 1, 2.0, &[]).unwrap();
        reply.put_pair(tag::ID_CLAIM, "tenant", b"t1").unwrap();
        let id = decode_login_identity(Records::new(reply.as_bytes())).unwrap();
        assert_eq!(id.subject(), "ada");
        assert_eq!(id.groups().collect::<Vec<_>>(), ["eng"]);
        assert_eq!(id.claims().collect::<Vec<_>>(), [("tenant", &b"t1"[..])]);
        assert_eq!(id.cache_s(), None);
        assert_eq!(id.expires_at_s(), None);
    }

    #[test]
    fn login_identity_classifies_verify_numeric_facts_before_distillation() {
        for (key, value) in [
            (abi::F_CACHE_S, 60),
            (abi::F_EXPIRES_AT_S, 1_700_000_600),
            (abi::VF_BOUND, 1),
            (abi::VF_LIVE_UNTIL, 1_700_000_600),
        ] {
            let mut reply = Reply::new();
            reply.put_text(tag::ID_SUBJECT, "ada").unwrap();
            reply.put_fact(key, value).unwrap();
            assert_eq!(
                decode_login_identity(Records::new(reply.as_bytes())).unwrap_err(),
                RecErr::Unknown(tag::FACT),
            );
        }
    }

    #[test]
    fn identity_storage_depends_on_retained_frames_for_verify_and_login() {
        let mut reply = Reply::new();
        reply.put_text(tag::ID_SUBJECT, "ada").unwrap();
        let retained = reply.len();
        for _ in 0..32 {
            reply.put_metric(1, 1, 1.0, &[]).unwrap();
        }
        let verified = identity(&reply);
        let logged_in = decode_login_identity(Records::new(reply.as_bytes())).unwrap();
        for id in [verified, logged_in] {
            assert_eq!(id.subject(), "ada");
            assert_eq!(id.recs.len(), retained);
            assert!(id.recs.capacity() < reply.len());
        }
    }

    /// What the base commit built for a ticket and for a subject: a growing `Reply`, then its bytes.
    fn replied(subject: &str, scope: Option<&str>) -> Vec<u8> {
        let mut w = Reply::with_capacity(32 + subject.len());
        w.put_text(tag::ID_SUBJECT, subject).unwrap();
        if let Some(scope) = scope {
            w.put_pair(tag::ID_CLAIM, "scope", scope.as_bytes())
                .unwrap();
        }
        w.as_bytes().to_vec()
    }

    #[test]
    fn an_identity_written_in_place_has_the_bytes_the_reply_built() {
        let long = "s".repeat(300);
        for subject in ["", "alice", long.as_str()] {
            assert_eq!(
                Identity::of_subject(subject).identity_records(),
                replied(subject, None).as_slice(),
                "subject of {} bytes",
                subject.len()
            );
            assert_eq!(Identity::of_subject(subject).subject(), subject);
        }
        for (subject, scope) in [
            ("svc-browser", "realtime"),
            ("s", ""),
            (long.as_str(), "a-longer-scope-1"),
        ] {
            let id = Identity::from_ticket(subject, scope);
            assert_eq!(
                id.identity_records(),
                replied(subject, Some(scope)).as_slice(),
                "ticket {} bytes, scope {scope:?}",
                subject.len()
            );
        }
    }
}
