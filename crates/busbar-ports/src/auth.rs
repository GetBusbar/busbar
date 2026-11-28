// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The auth port (IF §11.3) and `IssuedShape` (IF §12.8: it lives in plugin-loader and the kernel re-exports
//! it). `Identity` keeps the verified answer as record bytes and reads them lazily.

use std::sync::Arc;

use busbar_contract::secure::SecureVec;
use busbar_plugin_sdk::auth::{self as abi, tag as t};
use busbar_plugin_sdk::host_side::caller::BoxFut;
use busbar_plugin_sdk::host_side::codec::auth::{self as codec, VerifiedIdentity, VerifyRead};
use busbar_plugin_sdk::records::{
    record_size, tag, FactTextRec, Fixed, Full, PairRec, Rec, RecErr, Records, Writer,
};

use crate::{CallCx, PortError};

pub use busbar_plugin_sdk::host_side::codec::auth::{
    AuthIn, CarrierPlace, DeclaredCarrier, FrameIn, FrameOut, Head, IssuedShape, Lines, LoginIn,
    OutboundAnswer, Responded, ServeIn, ServeOut, UpstreamIn,
};

// W0-ABI: the IF types the secret bytes of `LoginAnswer` and `OutboundAnswer` as `zeroize::Zeroizing<Vec<u8>>`;
// the workspace bans `Zeroizing` crate-wide (clippy-crate-wide/clippy.toml, owner 2026-11-14), so the stub uses
// its named replacement `busbar_contract::secure::SecureVec`.

/// The verified answer, kept as its record bytes: two allocations per uncached verify (the record block, sized
/// by the answer and wiped on drop, and the Arc that shares it; C-ALLOC counts them), none on a
/// verdict-cache hit (this is the cache value; round 23: the kernel `VerdictCache`, §12.28, rules 1-6). `identity_records()` is passed unchanged as
/// `PlaneIn::identity` and into hook views (generic ID_* tags, so no re-encode).
#[derive(Clone)]
pub struct Identity {
    recs: Arc<SecureVec>,
    id_len: u32,
    cache_s: Option<u32>,
    expires_at_s: Option<u64>,
    replay: Option<(Arc<SecureVec>, u64)>,
    /// VF_BOUND: the instance stated the credential sender-constrained with its proof verified.
    bound: bool,
    /// VF_LIVE_UNTIL: seconds since the epoch until which the verdict stands.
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
    /// The contiguous ID_SUBJECT, ID_GROUP*, ID_CLAIM* prefix (the adapter validates it is first and contiguous).
    pub fn identity_records(&self) -> &[u8] {
        // `id_len` is the length of the prefix the decoder wrote, so it is always inside `recs`.
        self.recs.get(..self.id_len as usize).unwrap_or_default()
    }

    /// Lazy typed accessors over the same bytes (policy, audit). No allocation.
    pub fn subject(&self) -> &str {
        self.prefix()
            .find(|r| r.tag == tag::ID_SUBJECT)
            .and_then(|r| r.text().ok())
            .unwrap_or_default()
    }

    pub fn groups(&self) -> impl Iterator<Item = &str> {
        self.prefix()
            .filter(|r| r.tag == tag::ID_GROUP)
            .filter_map(|r| r.text().ok())
    }

    pub fn claims(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.prefix()
            .filter(|r| r.tag == tag::ID_CLAIM)
            .filter_map(|r| r.pair().ok())
    }

    pub fn strip(&self) -> impl Iterator<Item = &str> {
        let tail = self.recs.get(self.id_len as usize..).unwrap_or_default();
        Records::new(tail)
            .map_while(Result::ok)
            .filter(|r| r.tag == t::STRIP)
            .filter_map(|r| r.text().ok())
    }

    /// None when the answer carried REPLAY (never verdict-cached), else F_CACHE_S.
    pub fn cache_s(&self) -> Option<u32> {
        if self.replay.is_some() {
            return None;
        }
        self.cache_s
    }

    pub fn expires_at_s(&self) -> Option<u64> {
        self.expires_at_s
    }

    /// VF_AUDIENCE: the opaque audience the verifying instance stated the credential is bound to (`None` = bound
    /// to none). Read lazily from the kept FACT_TEXT frame; core compares it as text, never parses it.
    pub fn audience(&self) -> Option<&str> {
        let tail = self.recs.get(self.id_len as usize..).unwrap_or_default();
        Records::new(tail)
            .map_while(Result::ok)
            .filter(|r| r.tag == tag::FACT_TEXT)
            .find_map(|r| {
                let (head, value) = r.pod_tail::<FactTextRec>().ok()?;
                (head.key == abi::VF_AUDIENCE)
                    .then(|| core::str::from_utf8(value).ok())
                    .flatten()
            })
    }

    /// VF_BOUND: the instance stated the credential sender-constrained and its proof verified.
    pub fn bound(&self) -> bool {
        self.bound
    }

    /// VF_LIVE_UNTIL: the instant (seconds since the epoch) until which the verdict stands; `None` = no limit
    /// stated. The verdict cache never serves this identity at or past it.
    pub fn live_until_s(&self) -> Option<u64> {
        self.live_until_s
    }

    /// The raw REPLAY claim (key, ttl_s); kernel policy runs before its atomic claim.
    pub fn replay(&self) -> Option<(&[u8], u64)> {
        self.replay.as_ref().map(|(key, ttl_s)| (&key[..], *ttl_s))
    }

    /// Built by core for a verified ticket (§12.11): ID_SUBJECT = the ticket subject, ID_CLAIM `scope`. The two
    /// records are written once, into the buffer they live in, sized exactly.
    pub fn from_ticket(subject: &str, scope: &str) -> Identity {
        let room = record_size(subject.len())
            .zip(record_size(
                size_of::<PairRec>() + "scope".len() + scope.len(),
            ))
            .and_then(|(a, b)| a.checked_add(b))
            .unwrap_or(0);
        Self::written(room, |w| {
            w.put_text(tag::ID_SUBJECT, subject)
                .and_then(|()| w.put_pair(tag::ID_CLAIM, "scope", scope.as_bytes()))
        })
    }

    /// Built by core for a principal it verified outside the auth chain (a key, the chain's principal, a carrier's,
    /// recovery work): one ID_SUBJECT record, written once into the buffer it lives in. Called once per request
    /// that is served as that principal; shared by count from there.
    pub fn of_subject(subject: &str) -> Identity {
        Self::written(16 + subject.len(), |w| w.put_text(tag::ID_SUBJECT, subject))
    }

    /// An identity whose records `write` puts into `room` zeroed bytes (the image interface's `Fixed` writer:
    /// nothing grows, nothing is copied); the unwritten rest is wiped and dropped.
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

    /// The identity prefix as records.
    fn prefix(&self) -> impl Iterator<Item = Rec<'_>> {
        Records::new(self.identity_records()).map_while(Result::ok)
    }
}

/// What one OK verify / verify_io answer said (§8.3): an identity (with or without a REPLAY claim the adapter
/// still has to win), or ISSUED_WANTED with the credential id core is asked to look up.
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

/// Decodes an OK verify / verify_io answer (§8.3): the sdk reader's answer, with the identity kept as core's
/// `Identity` (see `busbar_plugin_sdk::host_side::codec::auth::decode_verify_ok` for the grammar). Every other
/// shape is RecErr, which the adapter turns into a FAULT (BadRecords / UnknownTag).
pub fn decode_verify_ok(records: Records<'_>) -> Result<VerifyOk, RecErr> {
    Ok(match codec::decode_verify_ok(records)? {
        VerifyRead::Identity(id) => VerifyOk::Identity(Identity::from(id)),
        VerifyRead::IssuedWanted(id) => VerifyOk::IssuedWanted(id),
    })
}

/// Decodes the identity of an OK login answer (ID_* and ordinary METRIC records; no STRIP, FACT or REPLAY, §8.3).
pub fn decode_login_identity(records: Records<'_>) -> Result<Identity, RecErr> {
    codec::decode_login_identity(records).map(Identity::from)
}

/// Decodes the OK verify answer of a responder image (A4 design 3): see
/// `busbar_plugin_sdk::host_side::codec::auth::decode_respond_ok`.
pub fn decode_respond_ok(records: Records<'_>, status_allowed: bool) -> Result<Responded, RecErr> {
    codec::decode_respond_ok(records, status_allowed)
}

/// The raw answer of exactly one plugin verify invocation. Host policy decides subsequent steps.
#[derive(Clone, Debug)]
pub enum VerifyAnswer {
    Identity(Identity),
    /// A4: a responder image's OK answer (only ever from an image that states D_RESPONDER).
    Responded(Responded),
    NotMine,
    Refused {
        code: u32,
        text: Box<str>,
    },
    IssuedWanted(Box<str>),
    KeysStale,
}

/// Sync verification returns inline; verify_io drives exactly one plugin invocation.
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
    /// COMPLETE of a caller connection (L_CONNECT): the grant blob core keeps (§12.12).
    Grant(SecureVec),
}

pub trait AuthPort: Send + Sync + 'static {
    fn facts(&self) -> u64;
    fn cred_headers(&self) -> &[Box<str>];
    /// 1.6 growth (E01): D_CHALLENGE, the `WWW-Authenticate` text core sends on a 401 for a route this instance is
    /// bound to (`{public_url}` and `{mount}` are substituted by core at mount). `None` = the image states none.
    fn challenge(&self) -> Option<&str> {
        None
    }
    /// 1.6 growth (E01): D_CARRIER*, the credential carriers this instance reads. Empty = the image states none
    /// (`cred_headers` lists the field names of these carriers; there is no other source).
    fn carriers(&self) -> &[DeclaredCarrier] {
        &[]
    }
    /// 1.6 growth (A4): D_RESPONDER, the method bits (route vocabulary) on which this responder image may answer
    /// RSP_STATUS. `Some` marks the instance a responder: it runs before every verifier, never identifies and is
    /// never verdict-cached; its OK verify answer is `VerifyAnswer::Responded`. `None` = a verifier.
    fn responder(&self) -> Option<u32> {
        None
    }
    /// D_BODY_MAX, if declared: the most body bytes this image's credential covers (auth 3.0; only
    /// an image that declares FB_NEEDS_BODY may state one). `None` = the image states no bound: it
    /// verifies no route whose body must be read before its caller is judged, so a signed route
    /// it would judge is left unmounted. A port that does not answer states none.
    fn body_max(&self) -> Option<u64> {
        None
    }
    /// D_ISSUED_KIND, if declared.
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
    /// Round 29 (FB_PROVISION only; otherwise `Err(Refused { code: R_UNSUPPORTED, .. })` without a call). `req` is the request
    /// K8 routed from `/provision/<instance>/*` after its own client check (§12.29); headers already stripped.
    fn serve<'a>(
        &'a self,
        cx: CallCx,
        req: &'a ServeIn<'a>,
    ) -> BoxFut<'a, Result<ServeOut, PortError>>;
    /// 1.6 growth (A1, `M_FRAME`, a STYLE_FRAME binding only): wrap one message of a held stream. A port that
    /// does not declare the method answers `NotDeclared` without a call. A malformed answer (an unknown tag, a
    /// missing or out-of-bounds FR_OUT or FR_CHAIN_NEXT) is a FAULT (`codec::auth::decode_frame`).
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
        // E01 (NEEDS ARCH-E02 309): a plugin stating VF_AUDIENCE / VF_BOUND / VF_LIVE_UNTIL is not a FAULT.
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
