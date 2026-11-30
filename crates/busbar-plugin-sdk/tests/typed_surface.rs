// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The typed plugin interface's public surface, held exactly: the trait files (`typed.rs`, `typed/conn.rs`, `typed/secret.rs`, `typed/hook.rs`, `typed/export.rs`) name
//! no ABI type (only the adapters do), and their top-level public items are the list below. A change to what a
//! plugin implements is a deliberate edit here, never a side effect of an ABI change.

const TRAIT_FILES: [&str; 9] = [
    "src/typed.rs",
    "src/typed/auth.rs",
    "src/typed/conn.rs",
    "src/typed/export.rs",
    "src/typed/hook.rs",
    "src/typed/plane.rs",
    "src/typed/secret.rs",
    "src/typed/store.rs",
    "src/typed/transport.rs",
];

/// What only an adapter may name: the rc.2 wire's records, tags, call and out shapes, status and host table.
const WIRE: [&str; 12] = [
    "records::",
    "tag::",
    "Call",
    "RawOut",
    "Status",
    "HostFns",
    "ChainBytes",
    "Reply",
    "ffi::",
    "bridge::",
    "need::need",
    "types::",
];

/// The one re-export from `records` the surface keeps: `Full` (a sink is full) and the endpoint purposes.
const KEPT: &str = "pub use crate::records::{Full, endpoint_purpose};";

/// The file's code lines, comments left out, indentation kept.
fn code(path: &str) -> Vec<String> {
    let text =
        std::fs::read_to_string(format!("{}/{path}", env!("CARGO_MANIFEST_DIR"))).expect(path);
    text.lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .map(str::to_owned)
        .collect()
}

#[test]
fn the_trait_files_name_no_abi_type() {
    for path in TRAIT_FILES {
        for line in code(path).iter().filter(|l| l.as_str() != KEPT) {
            for word in WIRE {
                assert!(
                    !line.contains(word),
                    "{path} names `{word}` (`{line}`): only an adapter may"
                );
            }
        }
    }
}

#[test]
fn the_public_surface_is_exactly_this() {
    let mut items: Vec<String> = TRAIT_FILES
        .iter()
        .flat_map(|path| {
            code(path).into_iter().filter_map(move |line| {
                let rest = line.strip_prefix("pub ")?;
                let item = match rest.strip_prefix("use ") {
                    Some(path) => format!("use {}", path.trim_end_matches(';')),
                    None => rest
                        .split(['<', ':', '{', ';', '('])
                        .next()?
                        .trim()
                        .to_owned(),
                };
                Some(format!("{path}: {item}"))
            })
        })
        .collect();
    items.sort();
    let expected = [
        "src/typed.rs: enum CoreSection",
        "src/typed.rs: mod adapter",
        "src/typed.rs: mod auth",
        "src/typed.rs: mod auth_adapter",
        "src/typed.rs: mod conn",
        "src/typed.rs: mod export",
        "src/typed.rs: mod export_adapter",
        "src/typed.rs: mod hook",
        "src/typed.rs: mod hook_adapter",
        "src/typed.rs: mod plane",
        "src/typed.rs: mod plane_adapter",
        "src/typed.rs: mod secret",
        "src/typed.rs: mod secret_adapter",
        "src/typed.rs: mod store",
        "src/typed.rs: mod store_adapter",
        "src/typed.rs: mod transport",
        "src/typed.rs: mod transport_adapter",
        "src/typed.rs: struct Child",
        "src/typed.rs: struct FetchHead",
        "src/typed.rs: trait Need",
        "src/typed.rs: trait Plugin",
        "src/typed.rs: use adapter::{Ctx, Settled, metric_kind, tls_mode}",
        "src/typed.rs: use crate::fail::{Fail, fact, failed, refused}",
        "src/typed.rs: use crate::need::api::{ChildAnswer, Fetch, Fetched, NeedErr, Record, RecordOut}",
        "src/typed.rs: use crate::need::{SecretHandle, TrustHandle, egress}",
        "src/typed.rs: use crate::plugin::{BootLines, Describe, Endpoints, Health, Lane, Lanes}",
        "src/typed.rs: use crate::records::{Full, endpoint_purpose}",
        "src/typed.rs: use crate::secure::SecureVec",
        "src/typed/auth.rs: trait Auth",
        "src/typed/auth.rs: use crate::need::api::{Dir, DirOut}",
        "src/typed/auth.rs: use super::auth_adapter::{",
        "src/typed/conn.rs: struct Close",
        "src/typed/conn.rs: struct Open",
        "src/typed/conn.rs: struct OpenParts",
        "src/typed/conn.rs: struct Read",
        "src/typed/conn.rs: struct ReadInto",
        "src/typed/conn.rs: struct StartTls",
        "src/typed/conn.rs: struct Write",
        "src/typed/conn.rs: use crate::need::api::{Conn, Opened, Tls}",
        "src/typed/export.rs: struct Confirmed",
        "src/typed/export.rs: struct Delivery",
        "src/typed/export.rs: trait Export",
        "src/typed/export.rs: use super::export_adapter::{",
        "src/typed/hook.rs: trait Hook",
        "src/typed/hook.rs: use super::hook_adapter::{",
        "src/typed/plane.rs: trait Plane",
        "src/typed/plane.rs: use super::plane_adapter::surface::*",
        "src/typed/secret.rs: enum Role",
        "src/typed/secret.rs: struct Sugar",
        "src/typed/secret.rs: trait Secret",
        "src/typed/secret.rs: use super::secret_adapter::{Value, ref_schema}",
        "src/typed/store.rs: trait Store",
        "src/typed/store.rs: use crate::kinds::store::plumbing",
        "src/typed/store.rs: use crate::store::{",
        "src/typed/store.rs: use super::store_adapter::{",
        "src/typed/transport.rs: trait Transport",
        "src/typed/transport.rs: use super::transport_adapter::{",
    ];
    assert_eq!(items, expected);
}
