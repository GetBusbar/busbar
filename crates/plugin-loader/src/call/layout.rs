// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Contract method-table metadata and crossing shape validation for the crossing recorder.

use busbar_plugin_sdk::types::KindCode;

use super::record::Seen;
use busbar_plugin_sdk::{
    auth as a, export as x, hook as h, plane as p, secret as s, store as st, transport as t,
};
use KindCode::{Auth, Export, Hook, Plane, Secret, Store, Transport};
use Role::{Ends, OnSession};

pub use busbar_plugin_sdk::call::Role;

/// Expected wire shape for one kind method table slot.
#[derive(Clone, Copy, Debug)]
pub struct Method {
    pub kind: KindCode,
    pub slot: u8,
    pub name: &'static str,
    pub role: Role,
    pub head: usize,
    pub texts: usize,
    pub blobs: (usize, usize),
}

/// Returns all 36 contract methods derived from the SDK method tables.
pub fn table() -> &'static [Method] {
    static TABLE: std::sync::OnceLock<Vec<Method>> = std::sync::OnceLock::new();
    TABLE.get_or_init(|| {
        let mut rows = Vec::with_capacity(36);
        let mut add =
            |kind: KindCode, names: &[&'static str], shapes: &[busbar_plugin_sdk::call::Shape]| {
                for (slot, (name, shape)) in names.iter().zip(shapes).enumerate() {
                    rows.push(Method {
                        kind,
                        slot: u8::try_from(slot).expect("a kind has fewer than 256 methods"),
                        name,
                        role: shape.role,
                        head: shape.head,
                        texts: shape.texts,
                        blobs: shape.blobs,
                    });
                }
            };
        add(Store, &st::METHODS, &st::shapes());
        add(Secret, &s::METHODS, &s::shapes());
        add(Auth, &a::METHODS, &a::shapes());
        add(Hook, &h::METHODS, &h::shapes());
        add(Export, &x::METHODS, &x::shapes());
        add(Plane, &p::METHODS, &p::shapes());
        add(Transport, &t::METHODS, &t::shapes());
        rows
    })
}

/// Looks up the method table row for `(kind, slot)`.
pub fn method(kind: KindCode, slot: u8) -> Option<&'static Method> {
    table()
        .iter()
        .find(|method| method.kind == kind && method.slot == slot)
}

const SESSION: u64 = 1 << 63;

/// Mismatch between an observed crossing and its method table row.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Drift {
    pub kind: KindCode,
    pub slot: u8,
    pub name: &'static str,
    pub what: String,
}

impl core::fmt::Display for Drift {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "{} {} (slot {}): {}",
            self.kind.word(),
            self.name,
            self.slot,
            self.what
        )
    }
}

/// Validates a crossing's slot, session bit, head length, text count, and blob count against the method table.
pub fn check(kind: KindCode, slot: u8, seen: &Seen<'_>) -> Result<(), Drift> {
    let drift = |name: &'static str, what: String| Drift {
        kind,
        slot,
        name,
        what,
    };
    let Some(row) = method(kind, slot) else {
        return Err(drift(
            "unknown",
            "the engine called a slot the method table does not have".to_string(),
        ));
    };
    let on_session = matches!(row.role, OnSession | Ends);
    if on_session && seen.session & SESSION == 0 {
        return Err(drift(
            row.name,
            "called with no session token; the method runs on a session".to_string(),
        ));
    }
    if !on_session && seen.session != 0 {
        return Err(drift(
            row.name,
            "called with a session token; the method takes none".to_string(),
        ));
    }
    if seen.head.len() != row.head {
        return Err(drift(
            row.name,
            format!(
                "the head is {} bytes; the table says {}",
                seen.head.len(),
                row.head
            ),
        ));
    }
    if seen.texts.len() != row.texts {
        return Err(drift(
            row.name,
            format!("{} texts; the table says {}", seen.texts.len(), row.texts),
        ));
    }
    let (fewest, most) = row.blobs;
    if seen.blobs.len() < fewest || seen.blobs.len() > most {
        return Err(drift(
            row.name,
            if fewest == most {
                format!("{} blobs; the table says {fewest}", seen.blobs.len())
            } else {
                format!(
                    "{} blobs; the table says {fewest} to {most}",
                    seen.blobs.len()
                )
            },
        ));
    }
    Ok(())
}
