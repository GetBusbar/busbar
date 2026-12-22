// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Host-side auth port and `Identity` record-backed view.

use std::sync::Arc;

use busbar_contract::secure::SecureVec;
use busbar_plugin_sdk::host_side::caller::BoxFut;
use busbar_plugin_sdk::host_side::codec::auth::{self as codec, VerifiedIdentity, VerifyRead};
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
