// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin-visible contract, and nothing else: the traits a plugin implements, the closed
//!
//! THE SEAM SURFACE: every module below states its side. `PLUGIN INTERFACE` modules (with `abi/`)
//! are the seam a plugin builds against. `HOST-SIDE` modules (`auth`, `auth_calls`, `conn`,
//! `host_records`, `observation`, `services`) are core's own: a plugin-facing module never names
//! one, so their types may change without touching the seam. `HOST-SIDE RE-EXPORTS` modules
//! (`extensions`, `measurement`, `observe`, `rendering`) are core's names for definitions in
//! `abi/` and hold none of their own. `HOST-SIDE HOME` modules (`digest`, `route`) are core's
//! names whose definitions have moved out of `abi/` into them; `abi/` re-exports them at the old
//! path until it is deleted. The source rule `seam_surface` holds this.

#![deny(unsafe_code)]
#![deny(missing_docs)]
#![deny(missing_debug_implementations)]

#[allow(missing_docs)]
/// HOST-SIDE: core's own, not part of the plugin interface; a plugin-facing module never names it.
pub mod auth;
/// HOST-SIDE HOME: core's own, moved out of `abi/`; not part of the plugin interface.
pub mod digest;
/// HOST-SIDE RE-EXPORTS: core's names for definitions in `abi/`; holds no definition of its own.
pub mod extensions;
/// HOST-SIDE RE-EXPORTS: core's names for definitions in `abi/`; holds no definition of its own.
pub mod measurement;
/// HOST-SIDE: core's own, not part of the plugin interface; a plugin-facing module never names it.
pub mod observation;
/// HOST-SIDE RE-EXPORTS: core's names for definitions in `abi/`; holds no definition of its own.
pub mod observe;
/// HOST-SIDE RE-EXPORTS: core's names for definitions in `abi/`; holds no definition of its own.
pub mod rendering;
/// HOST-SIDE HOME: core's own, moved out of `abi/`; not part of the plugin interface.
pub mod route;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod versions;
/// The one crypto API (CRYPTO-SEAM): every hash, MAC, key, signature, random draw and TLS config.
pub use busbar_crypto as crypto;
/// HOST-SIDE: core's own, not part of the plugin interface; a plugin-facing module never names it.
pub mod auth_calls;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod authz;

#[allow(unsafe_code, missing_docs, missing_debug_implementations)]
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod abi;

#[cfg(any(test, feature = "test-support"))]
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod abi_scan;

/// The Q24 wipe proof (`WipeProof`): the one home of the scan this crate's own wipe tests and the
/// plugin test facade (`busbar_plugin_test::canary_scan`) both use. Test-only: it rides
/// `test-support`.
#[cfg(any(test, feature = "test-support"))]
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod canary_scan;

/// The metrics fixtures shared by core and exporter conformance witnesses. Test-only: it rides
/// `test-support`.
#[cfg(any(test, feature = "test-support"))]
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod test_support;

#[cfg(test)]
#[path = "tests/allocation_observer.rs"]
mod alloc_counter;

#[cfg(test)]
#[path = "tests/wipe_support.rs"]
mod support;

#[allow(missing_docs, missing_debug_implementations)]
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod billing;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod bounded;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod caps;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod civil;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod clock;
#[allow(missing_docs, missing_debug_implementations)]
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod codec;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod config;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod config_time;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod confined_path;
/// HOST-SIDE: core's own, not part of the plugin interface; a plugin-facing module never names it.
pub mod conn;
pub use busbar_count::count;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod dest;

/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod diagnostic;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod duration;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod export_calls;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod export_stream;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod grammar;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod header;

#[allow(missing_docs, missing_debug_implementations)]
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod hook_wire;
#[allow(missing_docs)]
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod hooks;
/// HOST-SIDE: core's own, not part of the plugin interface; a plugin-facing module never names it.
pub mod host_records;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod ids;

/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod json;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod jsonrpc;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod kept;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod kinds;

#[allow(missing_docs, missing_debug_implementations)]
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod media;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod member_set;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod mono_instant;

/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod net;
#[allow(missing_docs)]
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod operation;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod persistence;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod plane;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod plane_calls;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod plugin;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod plugin_rows;
#[allow(missing_docs, missing_debug_implementations)]
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod protocol;

/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod provider_keys;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod redacted;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod response_delivery;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod retry;

#[allow(missing_docs)]
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod records;
#[allow(missing_docs)]
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod secret;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod secure;
/// The fixture class names tests meter by. Test-only: it rides `test-support`.
#[cfg(any(test, feature = "test-support"))]
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod test_units;

/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod secret_ref;
/// Settings sensitivity: every plugin setting is sensitive unless its schema declares it public.
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod settings_public;

/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod plugin_settings;

/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod secret_fields;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod section;
/// SemVer 2.0 precedence for plugin version floors (#359 SEC-L11); owned by the artifact metadata
/// crate so the standalone artifact verifier compares floors with the same one comparator.
pub use busbar_artifact_metadata::semver;
/// HOST-SIDE: core's own, not part of the plugin interface; a plugin-facing module never names it.
pub mod services;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod signal;

/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod spans;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod stage_probe;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod storage;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod surface;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod transport;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod unit;
/// The config stamp and the one upgrade line for a refused pre-1.6.0 config (MIGRATE-ON-BOOT).
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod upgrade;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod upstream;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod vocab;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod wire;
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod work_count;
/// YAML: serde-saphyr pinned to 1.5.5's meaning, with ciborium's ordered `Value` as the tree.
/// PLUGIN INTERFACE: part of the seam a plugin builds against.
pub mod yaml;

/// THE HEADER VOCABULARY the protocol-seam shapes name (`HeaderMap`, `HeaderName`, `HeaderValue`,
pub use http;

/// Milliseconds on the kernel's monotonic clock.
pub type Millis = u64;

pub use bounded::{
    BoundedVec, FactValue, Facts, FactsExhausted, Labels, Overflow, PlaneAlloc, PlaneAllocBudget,
    ScratchBytes, SlabBytes, Span, MAX_CURSOR_BYTES, MAX_KEYS, MAX_LEGS, MAX_LEG_REPLIES,
    MAX_NEEDMORE_FRAMES, MAX_RECORD_BYTES, MAX_SESSION_UPSTREAMS, MAX_USAGE_LINES,
    SCRATCH_BASE_BYTES,
};
pub use count::{
    read_count, read_count_bytes, Count, CountError, COUNT_SCALE, MAX_ACROSS_A_64_BIT_COLUMN,
    MIN_ACROSS_A_64_BIT_COLUMN, SCALE_MICRO_UNITS, SCALE_WHOLE_UNITS,
};
pub use dest::{
    ClientMode, DestinationFacts, DestinationId, Leg, RoutePlan, SecretOnce, SecretSlot,
    TransportKeyHandle, UpstreamAddress, VerifiedDestination,
};

pub use grammar::{
    ArrivalLocation, Claim, Idempotency, Location, MaskKind, PathSeg, ReplayMatch, Selector,
    SelectorFamily, SelectorForm, SignedOver,
};
pub use ids::{
    AdminVerbId, BucketRef, BucketScope, ClaimKey, ClassDirection, ClassEstimate, Estimate, LaneId,
    MeterClassId, OpClassId, PrincipalId, RecordSchemaId, SchemeAlt, SchemeKey, SessionId,
    StreamId, TransportId, UnitKey, UpstreamIdx,
};
pub use kinds::{Challenge, ChallengeState, Head, RecordBytes, SecretRef, StoreError};
pub use plugin::{AbiVersion, Kind, KindMarker, Plugin};
pub use redacted::{constant_time_eq, sha256_hex, OwnerSeal, Secret, SharedSecret};
pub use signal::{Signal, SignalBag, SignalValue};
pub use unit::{AuditFacts, FinishClass, RefusalReason, ResourceLocator, ScopeFacts};
pub use wire::{
    ArrivalRecord, CertFacts, CloseReason, Conn, ConnHandle, Decode, Direction, DiscardCode,
    Encode, Frame, FrameCursor, FrameMeta, Framing, Handoff, RawStream, StatusAt, TransportError,
    Unit0Trigger, WireFault, WireStatus, WireStatusClass,
};

/// The default admin-scope CEILING for an identity provider that names none (`read-only`). Relocated
pub const DEFAULT_MAX_ADMIN_SCOPE: &str = "read-only";

/// This crate's own test binary counts its allocations through [`alloc_counter::Counting`], the
#[cfg(test)]
extern crate self as busbar_contract;

#[cfg(test)]
#[global_allocator]
static ALLOC: alloc_counter::Counting = alloc_counter::Counting::new();
