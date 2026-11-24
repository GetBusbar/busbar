// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Opt-in, read-only host facts through the existing main-call extensions. These are Rust

/// An inspection refusal or an invalid local/wire exchange. Unknown is never unlimited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InspectionError {
    /// This host does not serve the negotiated inspection feature.
    Unsupported,
    /// The admitted caller has no such current work-book entry.
    NotFound,
    /// The host refused the caller's authority for the requested fact.
    Refused,
    /// The request, value, or byte budget is invalid.
    Invalid,
    /// A receipt did not name the current full request and result epoch.
    Correlation,
    /// A negotiated resumed crossing carried no receipt.
    MissingReceipt,
    /// Another query already owns this crossing or inspection state.
    Busy,
    /// Inspection requires a real ticket and nonzero result epoch.
    Unticketed,
}

impl std::fmt::Display for InspectionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unsupported => "host inspection unsupported",
            Self::NotFound => "host inspection work not found",
            Self::Refused => "host inspection refused",
            Self::Invalid => "invalid host inspection",
            Self::Correlation => "host inspection correlation mismatch",
            Self::MissingReceipt => "host inspection receipt missing",
            Self::Busy => "host inspection already pending",
            Self::Unticketed => "host inspection requires a ticket",
        })
    }
}
impl std::error::Error for InspectionError {}

/// The only two generic host facts negotiated by version one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InspectionQuery {
    /// Current admitted work already present in the host's work book. Does not import storage.
    Work { reference: Vec<u8> },
    /// Liveness of known opaque carrier IDs, in order; IDs are nonzero and unique.
    CarrierSessions { sessions: Vec<u64> },
}

/// Host work lifetime facts at one observation, all in integer milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkObservation {
    /// Host wall clock when these facts were read.
    pub observed_ms: u64,
    /// The host's actual work creation time.
    pub opened_ms: u64,
    /// The current instance policy's terminal retention duration.
    pub retain_ms: u64,
    /// Actual terminal settlement time. None means live: an expiry is not established.
    pub settled_ms: Option<u64>,
}

/// One known carrier's liveness, scoped to the admitted calling instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionObservation {
    /// The opaque ID supplied in the query.
    pub session: u64,
    /// Whether that caller still owns a live carrier with this ID.
    pub live: bool,
}

/// A copied observation; no borrowed plugin or host memory escapes the crossing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InspectionObservation {
    Work(WorkObservation),
    CarrierSessions(Vec<SessionObservation>),
}

/// The optional host provider's synchronous read-only answer.
pub type InspectionResult = Result<InspectionObservation, InspectionError>;
