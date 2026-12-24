// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Host-side plane port; `PlaneSession` is `Send`, `!Sync`, and cancels on drop without `end`.

use busbar_plugin_sdk::host_side::caller::BoxFut;
use busbar_plugin_sdk::types::Pair;

use crate::{CallCx, PortError};

pub type PlaneSession = crate::KindSession<busbar_plugin_sdk::host_side::boundary::kind::Plane>;

/// Core-internal route admission bits derived from caller class; plugin `RouteRec.auth` must be 0.
pub mod route_who {
    pub const PRINCIPAL: u32 = busbar_plugin_sdk::vocab::route1::WHO_PRINCIPAL;
    pub const OPTIONAL: u32 = busbar_plugin_sdk::vocab::route1::WHO_OPTIONAL;
    pub const PUBLIC: u32 = busbar_plugin_sdk::vocab::route1::WHO_PUBLIC;
    pub const TICKET: u32 = busbar_plugin_sdk::vocab::route1::WHO_TICKET;
    pub const SIGNED_INGRESS: u32 = busbar_plugin_sdk::vocab::route1::WHO_SIGNED_INGRESS;
    pub const OPERATOR: u32 = busbar_plugin_sdk::vocab::route1::WHO_OPERATOR;
}

pub use busbar_plugin_sdk::host_side::codec::plane::{core_carrier, wants};

/// Derives core [`route_who`] admission bits from caller class, route flags, and `(scope, money, callers)`.
/// Returns `None` for an unknown caller class.
pub const fn route_who_of(
    class: u32,
    flags: u32,
    admission: Option<(u32, u32, u32)>,
) -> Option<u32> {
    use busbar_plugin_sdk::plane::{
        CALLERS_SHARED, CALLER_ANYONE, CALLER_HOLDER, CALLER_PUBLIC, CALLER_SIGNED, MONEY_NONE,
        ROUTE_ADMIN, SCOPE_NONE,
    };
    Some(match class {
        CALLER_HOLDER if flags & ROUTE_ADMIN != 0 => route_who::OPERATOR,
        CALLER_HOLDER => route_who::PRINCIPAL,
        CALLER_ANYONE => route_who::OPTIONAL,
        CALLER_PUBLIC => route_who::PUBLIC,
        CALLER_SIGNED => {
            let judges_nothing = match admission {
                Some((scope, money, callers)) => {
                    scope == SCOPE_NONE && money == MONEY_NONE && callers == CALLERS_SHARED
                }
                None => false,
            };
            if flags == 0 && judges_nothing {
                route_who::SIGNED_INGRESS
            } else {
                route_who::PRINCIPAL
            }
        }
        _ => return None,
    })
}

pub use busbar_plugin_sdk::host_side::codec::plane::out::{PlaneOut, UsageClass};
pub struct PlaneIn<'a> {
    pub route: u32,
    pub flags: u32,
    pub auth: u32,
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub headers: &'a [Pair<'a>],
    pub identity: &'a [u8],
    pub request_id: u64,
    pub carrier: u64,
    pub work: &'a str,
    pub ticket_record: &'a [u8],
}

pub struct TargetIn<'a> {
    pub attempt: u32,
    pub flags: u32,
    pub protocol: &'a str,
    pub member: &'a str,
    pub base_path: &'a str,
    pub upstream: &'a str,
    pub provider: &'a str,
    pub params: &'a [Pair<'a>],
    /// Opaque host-prepared records. Empty carries no resource authority.
    pub admission: &'a [u8],
}

pub use busbar_plugin_sdk::host_side::codec::plane::{
    MemberSetAnswer, RunUsage, TrustAnswer, TrustItem, WorkAnswer,
};

/// Validated `D_ROUTE_MEDIA` limits fixed for a mounted generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouteMedia {
    pub accepts: u32,
    pub flags: u32,
}

/// Declared route metadata with core-derived [`route_who`] admission bits in `auth`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteInfo {
    pub route: u32,
    pub methods: u32,
    pub flags: u32,
    pub auth: u32,
    pub pattern: Box<str>,
    /// Retired; always `None` (carriers come from bound auth instances' `D_CARRIER`).
    pub cred_header: Option<Box<str>>,
    pub resource_kinds: std::sync::Arc<[Box<str>]>,
}

/// `D_HEAD_SPAN` entry-span selection rule evaluated in describe order on matching routes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeadSpan {
    pub field: Box<str>,
    pub prefix: Option<Box<str>>,
    pub span: Option<Box<str>>,
    pub routes: Box<[(u32, bool)]>,
}

/// Merges operator `expected_units` into a plane's declared `classes`.
///
/// # Errors
/// Fails if `expected` names an undeclared usage class or a non-finite/negative count.
pub fn with_expected(
    classes: &[UsageClass],
    expected: &std::collections::BTreeMap<String, f64>,
) -> Result<std::sync::Arc<[UsageClass]>, String> {
    if let Some(thing) = expected
        .keys()
        .find(|thing| !classes.iter().any(|class| *class.class == ***thing))
    {
        return Err(format!(
            "expected_units.{thing}: the plane ledgers no `{thing}` (its D_LEDGER things are the only names)"
        ));
    }
    if let Some((thing, value)) = expected
        .iter()
        .find(|(_, value)| !value.is_finite() || **value < 0.0)
    {
        return Err(format!(
            "expected_units.{thing}: {value} is not a count (a finite number at or above zero)"
        ));
    }
    Ok(classes
        .iter()
        .map(|class| UsageClass {
            class: class.class.clone(),
            expected_units: expected.get(&*class.class).copied(),
        })
        .collect())
}

/// Declared per-protocol caller credential carrier (`D_PROTOCOL_CALLER_CARRIER`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtocolCallerCarrier {
    pub protocol: Box<str>,
    pub carrier: crate::auth::DeclaredCarrier,
}

/// Validates a `D_PROTOCOL_CALLER_CARRIER`: header without proof, `Bearer` scheme on `authorization`,
/// and no scheme on any other header. Shared by loader validation and assembly.
#[must_use]
pub fn caller_carrier_readable(carrier: &crate::auth::DeclaredCarrier) -> bool {
    let bearer_field = carrier.field.eq_ignore_ascii_case("authorization");
    carrier.place == crate::auth::CarrierPlace::Header
        && !carrier.proof
        && match carrier.scheme.as_deref() {
            Some(scheme) => bearer_field && scheme == "Bearer",
            None => !bearer_field,
        }
}

pub trait PlanePort: Send + Sync + 'static {
    fn routes(&self) -> &[RouteInfo];
    /// Declared `D_ROUTE_ADMISSION` `(scope, money, callers, walk_kind)`; `None` is refused at mount.
    fn route_admission(&self, route: u32) -> Option<(u32, u32, u32, &str)> {
        let _ = route;
        None
    }
    /// Declared `D_ROUTE_CALLER` class (`CALLER_HOLDER`, `CALLER_ANYONE`, or `CALLER_SIGNED`).
    fn route_caller(&self, route: u32) -> Option<u32> {
        let _ = route;
        None
    }
    /// Declared `D_ROUTE_CHARGES` subset; `None` fails closed and charges every declared usage class.
    fn route_charges(&self, route: u32) -> Option<&[Box<str>]> {
        let _ = route;
        None
    }
    /// Declared `D_ROUTE_MEDIA` limits; `None` disables `RENDEZVOUS` (fail-closed).
    fn route_media(&self, route: u32) -> Option<RouteMedia> {
        let _ = route;
        None
    }
    /// `D_ROUTE_EMPTY_WALK`: mounts Walk route without configured members; auth/admission still apply.
    fn route_serves_empty_walk(&self, route: u32) -> bool {
        let _ = route;
        false
    }
    /// `D_ROUTE_ISSUES`: route may issue credentials (`I_ISSUE_FOR_RESOURCE`); defaults to `false`.
    fn route_issues(&self, route: u32) -> bool {
        let _ = route;
        false
    }
    /// Retired; always `None` (401 challenges come from bound auth instances' `D_CHALLENGE`).
    fn route_challenge(&self, route: u32) -> Option<&str> {
        let _ = route;
        None
    }
    fn route_span(&self, route: u32) -> Option<&str> {
        let _ = route;
        None
    }
    fn head_spans(&self) -> &[HeadSpan] {
        &[]
    }
    fn fact_keys(&self) -> &[(u32, u32, Box<str>)] {
        &[]
    }
    fn resource_kinds(&self, route: u32) -> &[Box<str>] {
        self.routes()
            .iter()
            .find(|r| r.route == route)
            .map_or(&[], |r| &r.resource_kinds[..])
    }
    /// Pure inventory/selection records, validated before return; callers must not fall back on failure.
    fn resource_facts(
        &self,
        _mode: u32,
        _req: &PlaneIn<'_>,
        _body: &[u8],
        _byte_limit: usize,
    ) -> Result<Vec<u8>, PortError> {
        Err(PortError::Refused {
            code: busbar_plugin_sdk::fail::refused::R_UNSUPPORTED,
            text: "resource admission is unavailable".into(),
            error: None,
        })
    }

    fn protocols(&self) -> &[Box<str>];
    fn provider_schema(&self) -> Option<&str> {
        None
    }
    fn usage_classes(&self) -> &[UsageClass];
    /// Shared backing slice for [`Self::usage_classes`] to avoid per-request copies.
    fn usage_shared(&self) -> std::sync::Arc<[UsageClass]>;
    fn facts(&self) -> u64;
    fn tick_s(&self) -> Option<u64>;
    fn session_ceiling_s(&self) -> Option<u64> {
        None
    }
    fn retain_max(&self) -> Option<u64> {
        None
    }
    fn checked_kinds(&self) -> &[Box<str>] {
        &[]
    }
    fn mount(&self) -> Option<&str> {
        None
    }
    /// `D_HEAD_READ` allowlist (lowercase exact or `*` prefix); credential carriers are never lent.
    fn head_read(&self) -> &[Box<str>] {
        &[]
    }
    /// `D_REWRITE_KEY` allowlist (max 16 top-level JSON keys); empty refuses all rewrites.
    fn rewrite_keys(&self) -> &[Box<str>] {
        &[]
    }
    fn caller_carriers(&self) -> &[ProtocolCallerCarrier] {
        &[]
    }
    fn refusal_envelope(&self, _route: u32) -> bool {
        false
    }
    fn output_content_type(&self) -> Option<&str> {
        None
    }
    fn ending(&self) -> bool {
        false
    }
    fn held_push(&self) -> bool {
        false
    }
    /// Whether this plane declared `FB_VERIFY_MANIFEST` (rev 6 verify-on-call manifest sighting).
    fn verify_manifest(&self) -> bool {
        false
    }
    fn admin_openapi(&self) -> Option<&str>;
    /// Quarantines the image and audits `plugin_fault` when core detects a protocol contract violation.
    fn charge(&self, reason: busbar_plugin_sdk::fail::FaultReason);
    /// Returns `Ok(session)` even for local responses (caller then calls `end`); `Err` creates no session.
    fn request(
        &self,
        req: &PlaneIn<'_>,
        body: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<PlaneSession, PortError>;
    fn upstream(
        &self,
        s: &mut PlaneSession,
        t: &TargetIn<'_>,
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError>;
    /// Prepares a single channel and non-effectful facts after admission and hooks; carries no authority.
    fn channel(
        &self,
        _s: &mut PlaneSession,
        _target: &TargetIn<'_>,
        _sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Err(PortError::Refused {
            code: busbar_plugin_sdk::fail::refused::R_UNSUPPORTED,
            text: "selected channel preparation is unavailable".into(),
            error: None,
        })
    }
    /// Delivers a session piece; deferred `Forward`/`Want`/`Expect` are valid only in `FROM_CORE`
    /// answers (session task enforces single-forward via `charge`).
    fn piece(
        &self,
        s: &mut PlaneSession,
        from: u32,
        exchange: u32,
        flags: u32,
        bytes: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError>;
    /// Calls `piece` into caller-owned output without invoking a sink; default never falls back to pooled `piece`.
    fn piece_fixed(
        &self,
        s: &mut PlaneSession,
        from: u32,
        exchange: u32,
        flags: u32,
        bytes: &[u8],
        out: &mut [u8],
    ) -> Result<usize, PortError> {
        let _ = (s, from, exchange, flags, bytes, out);
        Err(PortError::Refused {
            code: busbar_plugin_sdk::fail::refused::R_UNSUPPORTED,
            text: "".into(),
            error: None,
        })
    }

    /// Decodes bytes returned by `piece_fixed` without invoking the plugin.
    fn decode_fixed_piece(
        &self,
        _from: u32,
        _exchange: u32,
        _bytes: &[u8],
        _sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Err(PortError::Refused {
            code: busbar_plugin_sdk::fail::refused::R_UNSUPPORTED,
            text: "fixed piece decoding is unavailable".into(),
            error: None,
        })
    }
    fn rewrite(
        &self,
        s: &mut PlaneSession,
        conversation: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError>;
    /// Consumes the session without triggering cancel on drop.
    fn end(&self, s: PlaneSession, sink: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), PortError>;
    /// Renders `RENDER_REFUSAL` or `RENDER_CATALOG`; sink receives `Respond, Header*, Body?, (Trailers, Header*)?, End`.
    fn render(
        &self,
        req: &PlaneIn<'_>,
        what: u32,
        arg: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError>;
    fn probe(
        &self,
        t: &TargetIn<'_>,
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<PlaneSession, PortError>;
    /// Sessionless demux returning the attachment slot for one framed inbound channel message.
    fn demux(
        &self,
        key: &str,
        message: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError>;
    fn admin<'a>(
        &'a self,
        cx: CallCx,
        op: u32,
        arg: &'a [u8],
    ) -> BoxFut<'a, Result<Vec<u8>, PortError>>;
}
