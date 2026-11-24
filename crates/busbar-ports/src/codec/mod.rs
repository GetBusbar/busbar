// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Request encoders and answer decoders, one file per kind (IF §8.8), plus shared settled-open decoding.

pub mod auth;
/// Every kind (INTERFACE-MOVE row 17): the D_ENDPOINT_PATH describe items.
pub mod endpoint_paths;
pub mod export;
pub mod fallback_usage;
/// The selected-session words the plane interface retired (INTERFACE-MOVE row 1-I): core's own, until
/// DEL-SELECTED deletes them.
pub mod fallback_wire;
pub mod hook;
pub mod plane;
pub mod secret;
/// Every kind (`encode/settled.rs`, owner A5; round 31, was `encode/migrate.rs`): the optional CONFIG +
/// CORE_CFG* after INSTANCE in an `open` answer. Fragments borrow the answer. `None` = no CONFIG. Round 33: it
/// stops before a last `export::tag::CUSTODY` record of an export `open` (the export decoder reads it) and, INTERFACE-MOVE
/// row 26, before an auth `open`'s `auth::tag::AUTHORIZATION_ENDPOINT` statement (`auth::decode_authorization_statement`
/// reads it); any other kind-range record there is RecErr (FAULT UnknownTag), as before.
pub mod settled;
pub mod store;
pub mod transport;
