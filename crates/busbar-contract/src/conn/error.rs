// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! [`ConnError`], why a connection operation did not answer: moved out of the old plugin interface
//! folder `abi/` (`abi::host::conn`).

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
