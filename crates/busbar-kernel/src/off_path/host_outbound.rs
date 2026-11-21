// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! [`crate::host_outbound`]'s enrollment verbs: publishing (or re-publishing) a user's outbound
//! credential and recording a revocation tombstone. Each runs once per consent or revocation, never
//! per governed request; the per-request bind only looks the stored row up and copies nothing.

use std::sync::{Arc, Mutex};

use busbar_contract::services::codes::OUTBOUND_PUBLISH_BODY;
use busbar_contract::services::OutboundAuthorization;
use busbar_contract::Secret;

use crate::host_outbound::{
    valid_field, Bound, Entries, Entry, Key, KeyRef, MAX_CONNECTIONS, REFUSED,
};

/// A publication (`OUTBOUND_PUBLISH` or `OUTBOUND_PUBLISH_BODY`) of the authenticated owner's
/// connection `key`: a re-publication of an enrolled row at its `expected_revision`, or a new
/// enrollment at revision 1 (a tombstoned connection can never be re-enrolled).
pub(crate) fn publish(
    entries: &mut Entries,
    key: &KeyRef<'_>,
    ask: &OutboundAuthorization<'_>,
    now: u64,
) -> Result<(u64, Option<Bound>), &'static str> {
    let body = ask.action == OUTBOUND_PUBLISH_BODY;
    let valid = if body {
        ask.field_name.is_empty() && !ask.credential.is_empty() && ask.credential.len() <= 16_384
    } else {
        valid_field(ask.field_name, ask.credential)
    };
    if ask.expires_at_unix <= now || !valid {
        return Err(REFUSED);
    }
    if let Some(cell) = entries.get(key) {
        let mut row = cell
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if row.revision != ask.expected_revision
            || row.credential.is_none()
            || row.body != body
            || row.need != ask.need
            || row.member != ask.member
            || row.resource != ask.resource
        {
            return Err(REFUSED);
        }
        let next = row.revision.checked_add(1).ok_or(REFUSED)?;
        row.revision = next;
        row.expires = ask.expires_at_unix;
        ask.field_name.clone_into(&mut row.field_name);
        row.credential = Some(credential(ask.credential));
        return Ok((next, None));
    }
    if ask.expected_revision != 0 || entries.len() >= MAX_CONNECTIONS {
        return Err(REFUSED);
    }
    let (owned, entry) = enrolled(key, ask, body);
    entries.insert(owned, entry);
    Ok((1, None))
}

/// An `OUTBOUND_REVOKE` of a connection never enrolled here: a tombstone at revision 1, so the
/// connection can never be enrolled afterwards.
pub(crate) fn revoke_unenrolled(
    entries: &mut Entries,
    key: &KeyRef<'_>,
    ask: &OutboundAuthorization<'_>,
) -> Result<(u64, Option<Bound>), &'static str> {
    if entries.len() >= MAX_CONNECTIONS {
        return Err(REFUSED);
    }
    let (owned, entry) = tombstone(key, ask);
    entries.insert(owned, entry);
    Ok((1, None))
}

/// The host's own copy of a published credential, kept until revocation or replacement.
fn credential(credential: &[u8]) -> Secret<Vec<u8>> {
    Secret::new(credential.to_vec())
}

/// The stored identity of a newly enrolled (or tombstoned) connection.
fn key_of(key: &KeyRef<'_>) -> Key {
    Key {
        instance: key.instance.clone(),
        owner: key.owner.to_owned(),
        connection: key.connection.to_owned(),
    }
}

/// A newly enrolled connection's row at revision 1.
fn enrolled(
    key: &KeyRef<'_>,
    ask: &OutboundAuthorization<'_>,
    body: bool,
) -> (Key, Arc<Mutex<Entry>>) {
    (
        key_of(key),
        Arc::new(Mutex::new(Entry {
            body,
            revision: 1,
            expires: ask.expires_at_unix,
            need: ask.need,
            member: ask.member.to_owned(),
            resource: ask.resource.to_owned(),
            field_name: ask.field_name.to_owned(),
            credential: Some(credential(ask.credential)),
        })),
    )
}

/// A revocation tombstone for a connection never enrolled here: it can never be re-enrolled.
fn tombstone(key: &KeyRef<'_>, ask: &OutboundAuthorization<'_>) -> (Key, Arc<Mutex<Entry>>) {
    (
        key_of(key),
        Arc::new(Mutex::new(Entry {
            body: false,
            revision: 1,
            expires: 0,
            need: ask.need,
            member: ask.member.to_owned(),
            resource: ask.resource.to_owned(),
            field_name: String::new(),
            credential: None,
        })),
    )
}
