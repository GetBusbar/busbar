// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Provider-owned TLS output provenance, without an async runtime dependency.

pub use rustls::{OutputStorageError, OutputStorageLimits, OutputStoragePlan};
pub use rustls::{WriteProgress, WriteTrackingError, WriteTrackingFault, WriteTrackingLimits};

/// The explicitly adopted server and dialer output shape, charged before TLS construction.
/// These are all-wire record and requested-backing limits, not response/request counts.
pub fn output_plan() -> Result<OutputStoragePlan, OutputStorageError> {
    use std::num::NonZeroUsize;
    OutputStoragePlan::new(OutputStorageLimits {
        pending_records: NonZeroUsize::new(64).ok_or(OutputStorageError::Limit)?,
        ciphertext_bytes: NonZeroUsize::new(64 * 1024).ok_or(OutputStorageError::Limit)?,
        serialization_bytes: NonZeroUsize::new(256 * 1024).ok_or(OutputStorageError::Limit)?,
    })
}

/// Validate an already selected client profile and install its immutable allocation plan.
pub fn configure_client(
    config: &mut rustls::ClientConfig,
    plan: OutputStoragePlan,
) -> Result<(), OutputStorageError> {
    config.output_storage = Some(plan);
    config.validate_output_storage()
}

/// Validate an already selected server profile and install its immutable allocation plan.
pub fn configure_server(
    config: &mut rustls::ServerConfig,
    plan: OutputStoragePlan,
) -> Result<(), OutputStorageError> {
    config.output_storage = Some(plan);
    config.validate_output_storage()
}

/// Refuse an unfunded or incompatible client configuration before handshake construction.
pub fn client_plan(config: &rustls::ClientConfig) -> Result<OutputStoragePlan, OutputStorageError> {
    config.validate_output_storage()?;
    config
        .output_storage
        .ok_or(OutputStorageError::UnsupportedProvider)
}

/// Refuse an unfunded or incompatible server configuration before handshake construction.
pub fn server_plan(config: &rustls::ServerConfig) -> Result<OutputStoragePlan, OutputStorageError> {
    config.validate_output_storage()?;
    config
        .output_storage
        .ok_or(OutputStorageError::UnsupportedProvider)
}

/// Enable finite output tracking after a handshake and before application output.
///
/// This records successful output to rustls's supplied writer. The transport owner must
/// bind that writer to a proven unbuffered carrier before treating it as socket evidence.
pub fn enable<Data>(
    connection: &mut rustls::ConnectionCommon<Data>,
    limits: WriteTrackingLimits,
) -> Result<(), WriteTrackingError> {
    connection.enable_write_tracking(limits)
}

/// The part of a plan's quote that a session allocates only while it builds or holds output:
/// its ciphertext and serialization ceilings. The rest of the quote funds record descriptors and
/// chunk slots, including their reconstruction after empty backing is released at rest.
#[must_use]
pub fn output_backing_bytes(plan: &OutputStoragePlan) -> Option<usize> {
    let limits = plan.limits();
    limits
        .ciphertext_bytes
        .get()
        .checked_add(limits.serialization_bytes.get())
}

/// Whether an established session holds none of its plan's ciphertext or serialization backing.
///
/// Between calls a session holds that backing only in its send queue and in a KeyUpdate answer a
/// read queued for the next write; serialization staging never outlives the call that made it. A
/// zero-length write moves a queued KeyUpdate into the send queue and builds no application record,
/// so an empty send queue after it is no backing held. A failed or handshaking session answers
/// false: its backing stays funded until it is dropped. Empty session input and output backing is
/// released at this resting point; partial records and unread plaintext remain owned.
pub fn output_retired<Data>(connection: &mut rustls::ConnectionCommon<Data>) -> bool {
    use std::io::Write;
    if connection.is_handshaking() {
        return false;
    }
    if connection.writer().write(&[]).is_err() {
        return false;
    }
    if connection.wants_write() {
        return false;
    }
    connection.release_idle_storage();
    true
}

/// Move a KeyUpdate answer a read queued into the send queue, so `wants_write` reports it.
///
/// rustls holds its answer to a peer's KeyUpdate(update_requested) until the next write, and a
/// server waiting for the rest of a request makes none. The peer waits for the answer before it
/// sends more (RFC 8446 section 4.6.3), so both sides wait. A zero-length write moves the answer
/// and builds no application record. A failed write is left for the next call to report.
pub fn queue_key_update_answer<Data>(connection: &mut rustls::ConnectionCommon<Data>) {
    use std::io::Write;
    if !connection.is_handshaking() {
        let _ = connection.writer().write(&[]);
    }
}

/// Read the crypto-owned monotone output frontiers without granting mutation authority.
#[must_use]
pub fn snapshot(connection: &rustls::CommonState) -> Option<WriteProgress> {
    connection.write_progress()
}
