// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE NUMBERS THAT CROSS THE PLUGIN BOUNDARY AND ARE NOT YET IN A KIND SECTION: style flags, error kinds, status
//! and fault classes, the auth points and route match words, scrape kinds, cancel/claim/chain words, connection
//! directions and keep modes, and the host-service answer codes. One alphabet: core and every plugin name them
//! from here (core's contract modules re-export them under their old paths). These are plain items, outside the
//! `kind!` sections and the pinned vocabularies, so they are in no fingerprint; moving them into a kind section or
//! a vocabulary is a fingerprint change that belongs to the FP re-basis.

/// The wire refusal codes core hands a plane.
pub mod refusal;

/// The auth numbers.
pub mod auth {
    /// An outbound style's flags: `fields` needs `FieldsIn::headers`, the exact envelope, for this style.
    pub const STYLE_NEEDS_HEADERS: u32 = 2;
    /// An outbound style's flags: the style sends the credential to the provider entry's token endpoint.
    pub const STYLE_ENDPOINT_TOKEN_URL: u32 = 32;
    /// An outbound style's flags: the style takes its token endpoint from the credential itself.
    pub const STYLE_ENDPOINT_FROM_CREDENTIAL: u32 = 64;
    /// `fields`' EXTENSIONS KEY (`crate::extensions`, carried in
    pub const EXT_SCOPE: &str = "scope";
}

/// The secret numbers.
pub mod secret {
    /// A FAILED `resolve`'s error kind: the named secret does not exist.
    pub const ERROR_KIND_NOT_FOUND: u32 = 1;
    /// A FAILED `resolve`'s error kind: the caller is not entitled to it.
    pub const ERROR_KIND_DENIED: u32 = 3;
    /// A FAILED `resolve`'s error kind: the settings blob is malformed or the value has an invalid representation.
    pub const ERROR_KIND_INVALID: u32 = 4;
    /// A FAILED `resolve`'s error kind: an internal fault in the plugin, not classified above.
    pub const ERROR_KIND_INTERNAL: u32 = 5;
}

/// The transport numbers.
pub mod transport {
    /// Status class: success.
    pub const STATUS_SUCCESS: u8 = 1;
    /// Status class: the caller's fault.
    pub const STATUS_CALLER_FAULT: u8 = 2;
    /// Status class: the far end's fault.
    pub const STATUS_FAR_END_FAULT: u8 = 3;
    /// Status class: other.
    pub const STATUS_OTHER: u8 = 4;
    /// Fault reading: none stated — no reading, the status table decides. On a frame piece that table
    pub const FAULT_NONE: u8 = 0;
    /// Fault reading: the caller's own fault. The destination is healthy and nothing is recorded.
    pub const FAULT_CALLER: u8 = 1;
    /// Fault reading: a transient fault of the destination. Its cell counts it toward a trip, and the
    pub const FAULT_TRANSIENT: u8 = 2;
    /// Fault reading: the destination itself is down for every caller (its credential or its account
    pub const FAULT_HARD: u8 = 3;
    /// Fault reading: the destination is HEALTHY. It answered; the breaker records a SUCCESS against
    pub const FAULT_HEALTHY: u8 = 4;
    /// The destination throttled the request: transient health, rate-limit retry policy.
    pub const FAULT_RATE_LIMIT: u8 = 5;
    /// THE OFFERED-POINTS RECORD: the key under which a transport's Statement `extensions` states
    /// the auth points it offers (moved out of `abi::transport`).
    pub const EXT_OFFERED_POINTS: &str = "offered-points";
}

/// The route numbers.
pub mod route {
    /// `AuthPoints` bit of `AuthPoint::Peer`.
    pub const POINT_PEER: u32 = 1;
    /// `AuthPoints` bit of `AuthPoint::Head`.
    pub const POINT_HEAD: u32 = 2;
    /// `AuthPoints` bit of `AuthPoint::HeadBody`.
    pub const POINT_HEAD_BODY: u32 = 4;
    /// Per-message auth on a held stream is built as the auth kind's STYLE_FRAME style and its `frame` method
    /// (busbar-plugin-sdk `kinds/auth.rs`, M_FRAME), not as this point: this vestigial bit stays refused.
    /// `AuthPoints` bit of `AuthPoint::Frame`: RESERVED. No set may hold it yet
    pub const POINT_FRAME: u32 = 8;
    /// `GET`.
    pub const METHOD_GET: u32 = 1;
    /// `HEAD`.
    pub const METHOD_HEAD: u32 = 1 << 1;
    /// `POST`.
    pub const METHOD_POST: u32 = 1 << 2;
    /// `PUT`.
    pub const METHOD_PUT: u32 = 1 << 3;
    /// `PATCH`.
    pub const METHOD_PATCH: u32 = 1 << 4;
    /// `DELETE`.
    pub const METHOD_DELETE: u32 = 1 << 5;
    /// `OPTIONS`.
    pub const METHOD_OPTIONS: u32 = 1 << 6;
    /// `CONNECT`.
    pub const METHOD_CONNECT: u32 = 1 << 7;
    /// `TRACE`.
    pub const METHOD_TRACE: u32 = 1 << 8;
    /// Every method.
    pub const METHOD_ANY: u32 = (1 << 9) - 1;
    /// The whole path equals the route's path.
    pub const PATH_EXACT: u32 = 1;
    /// A `/`-separated pattern. Matching skips empty segments in both the pattern and the path.
    /// Literals match exactly. `{name}` matches one segment, a terminal `{*name}` matches all
    /// remaining segments (including zero), and `{name+}` matches one or more segments.
    /// At most one `{name+}` is allowed per pattern.
    pub const PATH_PATTERN: u32 = 2;
    /// Exactly one segment under the route's path (`/a` admits `/a/b`, never `/a`, `/ab` or `/a/b/c`).
    pub const PATH_PREFIX: u32 = 3;
    /// The path ends with the route's path.
    pub const PATH_SUFFIX: u32 = 4;
    /// The path contains the route's path.
    pub const PATH_CONTAINS: u32 = 5;
    /// The field line is present, whatever its value.
    pub const FIELD_PRESENT: u32 = 1;
    /// The field line is present and its value starts with the predicate's value.
    pub const FIELD_VALUE_PREFIX: u32 = 2;
}

/// The export numbers.
pub mod export {
    /// `ScrapeFamily::kind`: a counter.
    pub const SCRAPE_KIND_COUNTER: u8 = 0;
    /// `ScrapeFamily::kind`: a gauge.
    pub const SCRAPE_KIND_GAUGE: u8 = 1;
    /// `ScrapeFamily::kind`: a histogram (`_bucket`/`_sum`/`_count` legs as separate
    pub const SCRAPE_KIND_HISTOGRAM: u8 = 2;
    /// `ScrapeFamily::kind`: a summary (`quantile` legs as separate `ScrapeSample`s).
    pub const SCRAPE_KIND_SUMMARY: u8 = 3;
    /// `ScrapeFamily::kind`: untyped.
    pub const SCRAPE_KIND_UNTYPED: u8 = 4;
    /// `check`'s phase: among the operational limits' checks (a bound this sink's instances
    pub const CHECK_PHASE_LIMITS: u32 = 0;
    /// `check`'s phase: after the limits, each instance's own settings — the OLD
    pub const CHECK_PHASE_INSTANCES: u32 = 1;
}

/// The plane numbers.
pub mod plane {
    /// `CancelOut::disposition`: the unit was cut after the far end
    pub const CANCEL_OK_PARTIAL: u32 = 1;
    /// The unit failed; nothing is billed.
    pub const CANCEL_FAILED: u32 = 2;
    /// The plane aborted the unit before the far end answered (a translate-abort); nothing is billed.
    pub const CANCEL_ABORTED: u32 = 3;
    /// `Claim::flags`: the target matches exactly. Without it (and without `CLAIM_PATTERN`), the
    pub const CLAIM_EXACT: u32 = 1 << 1;
    /// `Claim::flags`: the target is a path pattern. Each `/`-separated segment is a literal, or a
    pub const CLAIM_PATTERN: u32 = 1 << 2;
    /// `RecordChain::framing`: each field of the record's digest is length-prefixed.
    pub const CHAIN_LENGTH_PREFIXED: u32 = 1;
    /// `RecordChain::framing`: the fields of the record's digest are joined by `|`.
    pub const CHAIN_PIPE_SEPARATED: u32 = 2;
    /// `RecordChain::flags`: the record's scope enters its digest.
    pub const CHAIN_DIGESTS_SCOPE: u32 = 1;
}

/// The conn numbers.
pub mod conn {
    /// A need's `direction`: the plugin is reached (it listens).
    pub const DIRECTION_INBOUND: u32 = 1;
    /// A need's `direction`: the plugin reaches out (it dials).
    pub const DIRECTION_OUTBOUND: u32 = 2;
    /// A need's `keep_mode`: only the fields its `keep_response_headers` names cross.
    pub const KEEP_NAMED: u32 = 0;
    /// A need's `keep_mode`: every response head field crosses but the kernel's `ALWAYS_DENIED` and
    pub const KEEP_ALL_EXCEPT_DENIED: u32 = 1;
}

/// The service numbers.
pub mod service {
    /// No retained work in the calling instance's namespace; never settlement proof.
    pub const WORK_STATUS_ABSENT: u64 = 0;
    /// The owned work is live.
    pub const WORK_STATUS_LIVE: u64 = 1;
    /// The owned work has a confirmed durable settlement.
    pub const WORK_STATUS_SETTLED: u64 = 2;
    /// A settlement write is in flight and not yet confirmed.
    pub const WORK_STATUS_SETTLING: u64 = 3;
    /// `value` of `records.get`: no such record.
    pub const ABSENT: u64 = 0;
    /// `value` of `records.get`: the record is in span `0`.
    pub const FOUND: u64 = 1;
    /// `value` of ANY service's REFUSED answer: the host backs the service for no caller here, so it is
    /// read as UNSERVED, exactly as an absent slot (the `records.*` services on a deployment with no
    /// store bound). Every other REFUSED `value` is a refusal, and an older host's REFUSED (`0`) stays
    /// one: the reading only ever narrows to "unserved" on the host's word, never by default. A host
    /// answers it only once the caller's own standing (admission, declared kind, a well-formed `in`) is
    /// judged, so a misconfigured caller is REFUSED, never UNSERVED.
    pub const REFUSED_UNSERVED: u64 = u64::MAX;
    /// The length of a work handle's reference, in hex digits: 128 bits.
    pub const WORK_REFERENCE_LEN: usize = 32;
    /// `trust.sight` verdict: never seen before.
    pub const TRUST_NEW: u64 = 1;
    /// `trust.sight` verdict: the pinned catalogue.
    pub const TRUST_SAME: u64 = 2;
    /// `trust.sight` verdict: the catalogue moved from its pin.
    pub const TRUST_DRIFTED: u64 = 3;
    /// `trust.sight` verdict: the counterparty is quarantined.
    pub const TRUST_QUARANTINED: u64 = 4;
    /// A REFUSED `ticket.mint`'s code: no ticket is minted, for a reason the reason text gives.
    pub const TICKET_REFUSED_OTHER: u32 = 0;
    /// A REFUSED `ticket.mint`'s code: the principal's key holds its maximum of unredeemed tickets.
    pub const KEY_SATURATED: u32 = 1;
    /// A REFUSED `ticket.mint`'s code: this node holds its maximum of unredeemed tickets.
    pub const NODE_SATURATED: u32 = 2;
    /// `value` of `records.claim`: this call made the claim.
    pub const CLAIM_WON: u64 = 1;
    /// `value` of `records.claim`: the key was already claimed.
    pub const CLAIM_TAKEN: u64 = 2;
    /// A REFUSED `ticket.mint`'s `ServiceOut::value`: its refusal `code` (`TICKET_REFUSED_OTHER`,
    /// `KEY_SATURATED`, `NODE_SATURATED`) in the high 32 bits, and the seconds after which a retry
    /// may find a free slot (`0` = none stated) in the low 32. `TicketRefused::of` reads it back.
    #[must_use]
    pub const fn ticket_refused(code: u32, retry_after_secs: u32) -> u64 {
        ((code as u64) << 32) | retry_after_secs as u64
    }

    /// A REFUSED `ticket.mint`'s value, read back (`ticket_refused`'s inverse).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct TicketRefused {
        /// The refusal code: `TICKET_REFUSED_OTHER`, `KEY_SATURATED` or `NODE_SATURATED`.
        pub code: u32,
        /// The seconds after which a retry may find a free slot; `0` = none stated.
        pub retry_after_secs: u32,
    }

    impl TicketRefused {
        /// The refusal `value` carries.
        #[must_use]
        pub const fn of(value: u64) -> Self {
            Self {
                code: (value >> 32) as u32,
                retry_after_secs: value as u32,
            }
        }
    }
}
