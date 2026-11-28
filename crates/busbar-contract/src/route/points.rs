// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE AUTH POINTS: the one vocabulary a transport and an auth meet on (THE DESIGN, "Auth

/// One auth point. Its value is its [`AuthPoints`] bit, so the order is the design's:
/// `Peer` < `Head` < `HeadBody`.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AuthPoint {
    /// Once per connection, at connect or spawn: the peer facts (the TLS peer certificate from the
    /// connector, a spawn environment).
    Peer = POINT_PEER,
    /// Once per request, when the head is final: method, target, authority and field lines.
    Head = POINT_HEAD,
    /// Once per request, with the whole body held (bounded by the size gate): the head and the
    /// body.
    HeadBody = POINT_HEAD_BODY,
    /// Reserved: named, not built until a style needs it.
    Frame = POINT_FRAME,
}

impl AuthPoint {
    /// The point's [`AuthPoints`] bit.
    #[must_use]
    pub const fn bit(self) -> u32 {
        self as u32
    }
}

/// A set of auth points, as a style or a transport declares it: [`POINT_PEER`] |
/// [`POINT_HEAD`] | [`POINT_HEAD_BODY`].
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct AuthPoints(pub u32);

impl AuthPoints {
    /// No point.
    pub const EMPTY: Self = Self(0);
    /// `{Peer}`.
    pub const PEER: Self = Self(POINT_PEER);
    /// `{Head}`.
    pub const HEAD: Self = Self(POINT_HEAD);
    /// `{HeadBody}`.
    pub const HEAD_BODY: Self = Self(POINT_HEAD_BODY);

    /// The bits.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Whether the set holds `point`.
    #[must_use]
    pub const fn has(self, point: AuthPoint) -> bool {
        self.0 & point.bit() != 0
    }

    /// Whether the set is empty.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// The numbers that cross the plugin boundary live once, in the sdk (`busbar_plugin_sdk::codes`).
pub use busbar_plugin_sdk::codes::route::{POINT_FRAME, POINT_HEAD, POINT_HEAD_BODY, POINT_PEER};
