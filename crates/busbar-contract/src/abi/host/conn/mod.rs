// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE CONNECTION TABLE, lowered: [`crate::conn::Conns`] as a `#[repr(C)]` table of host slots.

use crate::abi::shared::{DeclStr, WireField};

/// Why a connection operation did not answer with what was asked. The refusals carry the text an
/// operator reads.
///
/// Not exhaustive: a new cause is a new variant, and a plugin's match on it keeps a wildcard arm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ConnError {
    /// Nothing is ready yet. Interest is registered for the caller's [`Ticket`](crate::conn::Ticket); the host wakes the
    /// ticket when something is, and the caller asks again then. Never a block.
    Pending,
    /// The operation's deadline CLASS passed, as the host enforces it.
    Timeout,
    /// The connection is closed, or was never opened.
    Closed,
    /// The connection belongs to another plugin instance.
    NotOwner,
    /// The caller never declared this need.
    UndeclaredNeed,
    /// The open was refused (the target, the egress rules, or the far end said no).
    Refused,
    /// The host failed the call.
    Fault,
    /// The plugin was handed no connection table: its host's open/refresh tables gave THIS instance
    /// none. Decided per instance, never per image.
    Unarmed,
    /// The credential the request is sent with, re-resolved for this request, is unavailable:
    /// nothing was presented and nothing was sent. A cause of its own so the plugin can tell a
    /// vanished secret from a refusal by the target, the egress rules or the far end.
    CredentialUnavailable,
    /// The request's auth REFUSED it: the bound auth answered stop, so nothing was sent. An auth
    /// outcome, never the destination failing: nothing is recorded against the destination, and
    /// the walk moves on as it does for an auth that answers nothing.
    AuthRefused,
    /// The request's auth FAILED: the auth call itself could not complete (the auth plugin
    /// faulted, refused the call or ran out of time), so nothing was sent. An auth outcome, never
    /// the destination failing, as [`ConnError::AuthRefused`].
    AuthFailed,
}

impl ConnError {
    /// The refusal's text, as an operator reads it.
    #[must_use]
    pub const fn text(self) -> &'static str {
        match self {
            Self::Pending => "nothing is ready on the connection yet",
            Self::Timeout => "the connection's deadline passed",
            Self::Closed => "the connection is closed",
            Self::NotOwner => "the connection belongs to another plugin instance",
            Self::UndeclaredNeed => "the plugin did not declare this need",
            Self::Refused => "the connection was refused",
            Self::Fault => "the host failed the connection call",
            Self::Unarmed => "this plugin was handed no connection table",
            Self::CredentialUnavailable => {
                "the request's credential is unavailable; nothing was sent"
            }
            Self::AuthRefused => "the request's auth refused it; nothing was sent",
            Self::AuthFailed => "the request's auth call failed; nothing was sent",
        }
    }

    /// Whether this is an AUTH outcome ([`ConnError::AuthRefused`], [`ConnError::AuthFailed`]):
    #[must_use]
    pub const fn is_auth(self) -> bool {
        matches!(self, Self::AuthRefused | Self::AuthFailed)
    }
}

impl std::fmt::Display for ConnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.text())
    }
}

impl std::error::Error for ConnError {}

pub mod connector;

/// The outcome byte every connection slot answers ([`ConnOutcome`]); an unknown byte reads as
/// [`ConnOutcome::Fault`].
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawConnOutcome(pub u8);

/// What a connection slot answered.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnOutcome {
    /// Answered.
    Ok = 0,
    /// [`ConnError::Pending`].
    Pending = 1,
    /// [`ConnError::Timeout`].
    Timeout = 2,
    /// [`ConnError::Closed`].
    Closed = 3,
    /// [`ConnError::NotOwner`].
    NotOwner = 4,
    /// [`ConnError::UndeclaredNeed`].
    UndeclaredNeed = 5,
    /// [`ConnError::Refused`].
    Refused = 6,
    /// [`ConnError::Fault`].
    Fault = 7,
    /// [`ConnError::Unarmed`].
    Unarmed = 8,
    /// [`ConnError::CredentialUnavailable`].
    CredentialUnavailable = 9,
    /// [`ConnError::AuthRefused`].
    AuthRefused = 10,
    /// [`ConnError::AuthFailed`].
    AuthFailed = 11,
}

impl RawConnOutcome {
    /// The outcome of a result.
    #[must_use]
    pub const fn of(r: Result<(), ConnError>) -> Self {
        Self(match r {
            Ok(()) => ConnOutcome::Ok,
            Err(ConnError::Pending) => ConnOutcome::Pending,
            Err(ConnError::Timeout) => ConnOutcome::Timeout,
            Err(ConnError::Closed) => ConnOutcome::Closed,
            Err(ConnError::NotOwner) => ConnOutcome::NotOwner,
            Err(ConnError::UndeclaredNeed) => ConnOutcome::UndeclaredNeed,
            Err(ConnError::Refused) => ConnOutcome::Refused,
            Err(ConnError::Fault) => ConnOutcome::Fault,
            Err(ConnError::Unarmed) => ConnOutcome::Unarmed,
            Err(ConnError::CredentialUnavailable) => ConnOutcome::CredentialUnavailable,
            Err(ConnError::AuthRefused) => ConnOutcome::AuthRefused,
            Err(ConnError::AuthFailed) => ConnOutcome::AuthFailed,
        } as u8)
    }

    /// The result the byte states.
    pub const fn result(self) -> Result<(), ConnError> {
        match self.0 {
            0 => Ok(()),
            1 => Err(ConnError::Pending),
            2 => Err(ConnError::Timeout),
            3 => Err(ConnError::Closed),
            4 => Err(ConnError::NotOwner),
            5 => Err(ConnError::UndeclaredNeed),
            6 => Err(ConnError::Refused),
            8 => Err(ConnError::Unarmed),
            9 => Err(ConnError::CredentialUnavailable),
            10 => Err(ConnError::AuthRefused),
            11 => Err(ConnError::AuthFailed),
            _ => Err(ConnError::Fault),
        }
    }
}

/// [`OpenDesc`], borrowed for the call.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct WireOpenDesc {
    /// `size_of::<WireOpenDesc>()` at construction.
    pub size: u32,
    /// Alignment padding.
    pub _reserved: u32,
    /// The target (UTF-8).
    pub target: DeclStr,
    /// The head fields.
    pub fields: *const WireField,
    /// How many.
    pub fields_len: usize,
    /// The body.
    pub body: *const u8,
    /// Its length.
    pub body_len: usize,
    /// Milliseconds the open may take; `0` = the host's default.
    pub timeout_ms: u64,
    /// [`OpenDesc::method`], appended: a descriptor whose `size` ends before it states none.
    pub method: DeclStr,
    /// [`OpenDesc::head_target`], appended: a descriptor whose `size` ends before it states none.
    pub head_target: DeclStr,
}

/// A [`WireOpenDesc`] as a descriptor without the appended head words states it: read from a
/// plugin whose `size` ends at [`OPEN_DESC_HEADLESS`], never past it.
#[repr(C)]
#[derive(Clone, Copy)]
struct Headless {
    size: u32,
    _reserved: u32,
    target: DeclStr,
    fields: *const WireField,
    fields_len: usize,
    body: *const u8,
    body_len: usize,
    timeout_ms: u64,
}

impl Headless {}

const _: () = assert!(core::mem::size_of::<Headless>() == OPEN_DESC_HEADLESS);

/// How much of a [`WireOpenDesc`] a sized descriptor must state: everything before the appended `method` and `head_target` words.
pub const OPEN_DESC_HEADLESS: usize = core::mem::offset_of!(WireOpenDesc, method);

/// [`WirePiece::flags`]: the status number is present.
pub const PIECE_HAS_CODE: u8 = 1;
/// [`WirePiece::flags`]: the retry-after is present.
pub const PIECE_HAS_RETRY_AFTER: u8 = 2;
/// [`WirePiece::flags`]: the declared body length is present.
pub const PIECE_HAS_DECLARED_LEN: u8 = 4;
