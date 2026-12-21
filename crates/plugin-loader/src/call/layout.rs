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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::call::{kinds, Call};
    use busbar_plugin_sdk::types::{Bytes, Slice};

    const SESSION: u64 = 1 << 63;

    #[test]
    fn every_kind_has_its_methods_in_slot_order_with_no_gap() {
        for kind in KindCode::ALL {
            let slots: Vec<u8> = table()
                .iter()
                .filter(|method| method.kind == kind)
                .map(|method| method.slot)
                .collect();
            let want: Vec<u8> = (0..slots.len() as u8).collect();
            assert_eq!(slots, want, "{}", kind.word());
        }
        let count = |kind| table().iter().filter(|method| method.kind == kind).count();
        assert_eq!(
            [
                count(Store),
                count(Secret),
                count(Auth),
                count(Hook),
                count(Export),
                count(Plane),
                count(Transport)
            ],
            [5, 1, 7, 2, 3, 11, 7]
        );
    }

    #[test]
    fn a_call_that_matches_its_row_passes_and_each_drift_is_named() {
        let body = Bytes::new(b"body");
        p::pack::piece(0, 1, 2, 0, body, |call| {
            let on_session = Seen::of(SESSION | 7, call, &[]);
            assert_eq!(check(Plane, kinds::plane::PIECE, &on_session), Ok(()));
            let no_session = Seen::of(0, call, &[]);
            let drift = check(Plane, kinds::plane::PIECE, &no_session).unwrap_err();
            assert_eq!(
                drift.to_string(),
                "plane piece (slot 2): called with no session token; the method runs on a session"
            );
            let blobs = [call.blobs()[0], call.blobs()[0]];
            let two = Call::new(0, call.head(), &[], &blobs);
            let drift = check(
                Plane,
                kinds::plane::PIECE,
                &Seen::of(SESSION | 7, &two, &[]),
            )
            .unwrap_err();
            assert_eq!(drift.what, "2 blobs; the table says 1");
            let short = Call::new(0, &call.head()[..8], &[], call.blobs());
            let drift = check(
                Plane,
                kinds::plane::PIECE,
                &Seen::of(SESSION | 7, &short, &[]),
            )
            .unwrap_err();
            assert_eq!(drift.what, "the head is 8 bytes; the table says 12");
            let drift = check(Secret, 3, &Seen::of(0, &short, &[])).unwrap_err();
            assert_eq!(drift.name, "unknown");
        });
    }

    #[test]
    fn emit_carries_one_blob_per_byte_carrying_piece() {
        let lent = [Bytes::EMPTY; 4];
        for n in 0..=4usize {
            t::pack::emit(0, 1, 0, 0, 0, Slice::new(&lent[..n]), |call| {
                assert_eq!(
                    check(
                        Transport,
                        kinds::transport::EMIT,
                        &Seen::of(SESSION | 1, call, &[])
                    ),
                    Ok(())
                );
            });
        }
    }
}
