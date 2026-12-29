// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Shared numeric constants crossing the plugin boundary outside fingerprinted kind sections.

/// Wire refusal codes passed from core to a plane.
pub mod refusal;

/// Auth style flags and extension keys.
pub mod auth {
    /// Style requires exact envelope headers in `FieldsIn::headers`.
    pub const STYLE_NEEDS_HEADERS: u32 = 2;
    /// Style sends the credential to the provider entry's token endpoint.
    pub const STYLE_ENDPOINT_TOKEN_URL: u32 = 32;
    /// Style takes its token endpoint from the credential itself.
    pub const STYLE_ENDPOINT_FROM_CREDENTIAL: u32 = 64;
    /// Extension key for `fields` scope (`crate::extensions`).
    pub const EXT_SCOPE: &str = "scope";
}

/// Secret resolution error kinds.
pub mod secret {
    pub const ERROR_KIND_NOT_FOUND: u32 = 1;
    pub const ERROR_KIND_DENIED: u32 = 3;
    pub const ERROR_KIND_INVALID: u32 = 4;
    pub const ERROR_KIND_INTERNAL: u32 = 5;
}

/// Transport status classes, fault readings, and extension keys.
pub mod transport {
    pub const STATUS_SUCCESS: u8 = 1;
    pub const STATUS_CALLER_FAULT: u8 = 2;
    pub const STATUS_FAR_END_FAULT: u8 = 3;
    pub const STATUS_OTHER: u8 = 4;
    /// No explicit fault reading; fall back to the status table.
    pub const FAULT_NONE: u8 = 0;
    /// Caller fault; destination remains healthy and no failure is recorded.
    pub const FAULT_CALLER: u8 = 1;
    /// Transient destination fault; counts toward breaker trip.
    pub const FAULT_TRANSIENT: u8 = 2;
    /// Hard destination fault affecting all callers (e.g. rejected key or exhausted account).
    pub const FAULT_HARD: u8 = 3;
    /// Destination answered cleanly; breaker records success.
    pub const FAULT_HEALTHY: u8 = 4;
    /// Destination throttled the request: transient health with rate-limit retry policy.
    pub const FAULT_RATE_LIMIT: u8 = 5;
    /// Statement extension key listing the auth points offered by a transport.
    pub const EXT_OFFERED_POINTS: &str = "offered-points";
}

/// Route auth-point bitflags, HTTP method masks, and path/field match modes.
pub mod route {
    pub const POINT_PEER: u32 = 1;
    pub const POINT_HEAD: u32 = 2;
    pub const POINT_HEAD_BODY: u32 = 4;
    /// Reserved and rejected: per-message auth uses the auth kind's `STYLE_FRAME` and `frame` method.
    pub const POINT_FRAME: u32 = 8;
    pub const METHOD_GET: u32 = 1;
    pub const METHOD_HEAD: u32 = 1 << 1;
    pub const METHOD_POST: u32 = 1 << 2;
    pub const METHOD_PUT: u32 = 1 << 3;
    pub const METHOD_PATCH: u32 = 1 << 4;
    pub const METHOD_DELETE: u32 = 1 << 5;
    pub const METHOD_OPTIONS: u32 = 1 << 6;
    pub const METHOD_CONNECT: u32 = 1 << 7;
    pub const METHOD_TRACE: u32 = 1 << 8;
    pub const METHOD_ANY: u32 = (1 << 9) - 1;
    /// Exact full-path match.
    pub const PATH_EXACT: u32 = 1;
    /// `/`-separated pattern: `{name}` matches one segment, terminal `{*name}` matches zero or more,
    /// and `{name+}` (at most one per pattern) matches one or more; empty segments are skipped.
    pub const PATH_PATTERN: u32 = 2;
    /// Exactly one segment under the route path (`/a` matches `/a/b`, not `/a`, `/ab`, or `/a/b/c`).
    pub const PATH_PREFIX: u32 = 3;
    pub const PATH_SUFFIX: u32 = 4;
    pub const PATH_CONTAINS: u32 = 5;
    pub const FIELD_PRESENT: u32 = 1;
    pub const FIELD_VALUE_PREFIX: u32 = 2;
}

/// Export scrape family kinds and check phases.
pub mod export {
    pub const SCRAPE_KIND_COUNTER: u8 = 0;
    pub const SCRAPE_KIND_GAUGE: u8 = 1;
    /// Histogram (`_bucket`/`_sum`/`_count` legs as separate samples).
    pub const SCRAPE_KIND_HISTOGRAM: u8 = 2;
    /// Summary (`quantile` legs as separate `ScrapeSample`s).
    pub const SCRAPE_KIND_SUMMARY: u8 = 3;
    pub const SCRAPE_KIND_UNTYPED: u8 = 4;
    /// Check operational limits.
    pub const CHECK_PHASE_LIMITS: u32 = 0;
    /// Check per-instance settings after limits.
    pub const CHECK_PHASE_INSTANCES: u32 = 1;
}

/// Plane cancel dispositions, claim flags, and record-chain framing constants.
pub mod plane {
    /// Unit cut after the far end started responding.
    pub const CANCEL_OK_PARTIAL: u32 = 1;
    /// Unit failed; nothing billed.
    pub const CANCEL_FAILED: u32 = 2;
    /// Plane aborted before the far end answered; nothing billed.
    pub const CANCEL_ABORTED: u32 = 3;
    /// Exact claim target match.
    pub const CLAIM_EXACT: u32 = 1 << 1;
    /// Pattern claim target match (`/`-separated literal or parameter segments).
    pub const CLAIM_PATTERN: u32 = 1 << 2;
    /// Digest fields are length-prefixed.
    pub const CHAIN_LENGTH_PREFIXED: u32 = 1;
    /// Digest fields are joined by `|`.
    pub const CHAIN_PIPE_SEPARATED: u32 = 2;
    /// Include the record's scope in its digest.
    pub const CHAIN_DIGESTS_SCOPE: u32 = 1;
}

/// Connection need direction and response-header retention modes.
pub mod conn {
    pub const DIRECTION_INBOUND: u32 = 1;
    pub const DIRECTION_OUTBOUND: u32 = 2;
    /// Forward only headers listed in `keep_response_headers`.
    pub const KEEP_NAMED: u32 = 0;
    /// Forward all response headers except kernel-denied headers.
    pub const KEEP_ALL_EXCEPT_DENIED: u32 = 1;
}

/// Host service response and status codes.
pub mod service {
    /// No retained work in the calling instance's namespace; never settlement proof.
    pub const WORK_STATUS_ABSENT: u64 = 0;
    pub const WORK_STATUS_LIVE: u64 = 1;
    pub const WORK_STATUS_SETTLED: u64 = 2;
    pub const WORK_STATUS_SETTLING: u64 = 3;
    pub const ABSENT: u64 = 0;
    /// Record payload is in span `0`.
    pub const FOUND: u64 = 1;
    /// `ServiceOut::value` on REFUSED indicating the service is unserved (e.g. no store bound).
    /// Distinct from refusal `0` so older hosts stay refused; emitted only after validating caller standing.
    pub const REFUSED_UNSERVED: u64 = u64::MAX;
    /// Work reference length in hex digits (128 bits).
    pub const WORK_REFERENCE_LEN: usize = 32;
    pub const TRUST_NEW: u64 = 1;
    pub const TRUST_SAME: u64 = 2;
    pub const TRUST_DRIFTED: u64 = 3;
    pub const TRUST_QUARANTINED: u64 = 4;
    pub const TICKET_REFUSED_OTHER: u32 = 0;
    pub const KEY_SATURATED: u32 = 1;
    pub const NODE_SATURATED: u32 = 2;
    pub const CLAIM_WON: u64 = 1;
    pub const CLAIM_TAKEN: u64 = 2;
    /// Pack a `ticket.mint` refusal `code` (high 32 bits) and `retry_after_secs` (low 32 bits; `0` = none).
    #[must_use]
    pub const fn ticket_refused(code: u32, retry_after_secs: u32) -> u64 {
        ((code as u64) << 32) | retry_after_secs as u64
    }

    /// Decoded `ticket.mint` refusal payload (inverse of [`ticket_refused`]).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct TicketRefused {
        pub code: u32,
        /// Seconds before retry (`0` if unspecified).
        pub retry_after_secs: u32,
    }

    impl TicketRefused {
        #[must_use]
        pub const fn of(value: u64) -> Self {
            Self {
                code: (value >> 32) as u32,
                retry_after_secs: value as u32,
            }
        }
    }
}
