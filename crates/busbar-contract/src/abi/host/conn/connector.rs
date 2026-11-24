// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE HOST CONNECTOR, mechanism-shaped (`BUSBAR-1.6.0.md` THE DESIGN, the connections section):

use crate::abi::mechanism::call::{AbiStr, Blob};

/// [`Need::egress_class`]: the connector's default class.
pub const EGRESS_DEFAULT: u32 = 0;
/// [`Need::egress_class`] `provider`: upstreams a plane reaches — the allow-list, and cloud
pub const EGRESS_PROVIDER: u32 = 1;
/// [`Need::egress_class`] `operator-infrastructure`: databases, secret services, directories —
///
/// The class is a property of a CONFIG-DECLARED target, never a plugin's choice: `dest.judge`
/// refuses it (BUSBAR-6014), and a need over a FRAMED transport in this class must
/// name its target from config (`target_from`) or it is refused at declaration (BUSBAR-6017). A
/// CARRIER need (`tcp`, `unix`) in this class without `target_from` is DEPRECATED: honoured in
/// 1.6.x, refused from 1.7.0.
pub const EGRESS_OPERATOR_INFRASTRUCTURE: u32 = 2;
/// [`Need::egress_class`] `open-web`: public destinations over a secure connection only.
pub const EGRESS_OPEN_WEB: u32 = 3;
/// [`Need::egress_class`] `loopback-allowed`: a secure connection, or plaintext to loopback; the
pub const EGRESS_LOOPBACK_ALLOWED: u32 = 4;

/// ONE NEED, declared once per direction: which transport claim carries it and which auth style
/// guards it. Its `details` are reserved and always zero.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Need {
    /// [`DIRECTION_INBOUND`] | [`DIRECTION_OUTBOUND`].
    pub direction: u32,
    /// The egress class the need's destinations are governed under (`EGRESS_*`); `0` = the
    /// connector's default.
    pub egress_class: u32,
    /// The transport claim (a scheme some transport entry claims).
    pub transport: AbiStr,
    /// The auth style (an open string resolved against the styles auth plugins declare); absent =
    /// none.
    pub auth: AbiStr,
    /// Where the target comes from (a config path the host reads); absent = the plugin names it.
    /// A plane's inbound `ingress` need uses its optional `ingress` settings block. When absent,
    /// the host's data listener is inherited; when present, `ingress.listen` selects its socket
    /// and the host validates the full listener block. A malformed block never inherits.
    pub target_from: AbiStr,
    /// Where the trust anchors come from; absent = the host's default. On a member-target need
    /// (`target_from` = `settings.*.<key>`), a member path (`settings.*.<key>`) names, per
    /// registration, the object holding busbar's client identity for it (`{cert, key}`, secret
    /// references); the host seals it, with the registration's far-end key pin (its plane's pin
    /// key, under a mechanism flagged `abi::plane::MECHANISM_PEER_KEY`), into the member's route,
    /// and the connector enforces both on every connection to the member.
    ///
    /// A settings-path `trust_from` holding a CA PEM is DEPRECATED (refused from 1.7.0): the core
    /// trust store replaces it. The client-identity shape `{cert, key}` (the key a sealed secret
    /// reference) and a far-end key pin are RESERVED for every outbound need.
    pub trust_from: AbiStr,
    /// RESERVED: always the zero blob ([`Blob::ABSENT`], what every constructor
    /// holds). No transport reads it; a plugin whose Statement states details (bytes, a format or
    /// flags) on any need is refused when its needs are admitted. The field keeps its place so
    /// the layout does not move.
    pub details: Blob,
    /// Under [`KEEP_NAMED`]: the far end's RESPONSE head fields the plugin reads (lower-case
    /// names), for an outbound need: the kernel copies ONLY these into the answer's head it hands
    /// the plugin; no other response header ever crosses. Validated at boot: at most
    /// 32 names, each a lower-case token, none hop-by-hop or
    /// credential-bearing ([`NEVER_KEPT`]). Empty under [`KEEP_ALL_EXCEPT_DENIED`].
    pub keep_response_headers: *const AbiStr,
    /// How many.
    pub keep_response_headers_len: usize,
    /// How long establishing a stream, and each wait for a reply on it, may take, milliseconds;
    /// `0` = the host's default. The host clamps a larger value to the deadline class.
    pub timeout_ms: u64,
    /// How the far end's response head reaches the plugin: [`KEEP_NAMED`] (`0`, the named list
    /// above) or [`KEEP_ALL_EXCEPT_DENIED`] (every field but the kernel's [`ALWAYS_DENIED`] and
    /// the plugin's own [`Need::deny_response_headers`]).
    pub keep_mode: u32,
    /// Alignment padding; `0`.
    pub _reserved: u32,
    /// Under [`KEEP_ALL_EXCEPT_DENIED`]: the response head fields the plugin never reads beyond
    /// [`ALWAYS_DENIED`] (lower-case names, e.g. a far end's echo of the operator's tenant):
    /// at most 32. Empty under [`KEEP_NAMED`].
    pub deny_response_headers: *const AbiStr,
    /// How many.
    pub deny_response_headers_len: usize,
}

/// HOW THE NEED ROW IS MADE: its plain fields set directly
impl Need {
    abi_lists! {
        keep_response_headers, keep_response_headers_len: AbiStr
            => keep_response_headers_ptr, with_keep_response_headers, with_raw_keep_response_headers;
        deny_response_headers, deny_response_headers_len: AbiStr
            => deny_response_headers_ptr, with_deny_response_headers, with_raw_deny_response_headers;
    }
}
