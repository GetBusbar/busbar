// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-ALPN (ABI-MIN3-INTERFACE §14): ALPN offers per role and per instance setting. Which offer each transport-http
//! setting answers (`http1_only` exactly `http/1.1`, `prior_knowledge` exactly `h2`, the default `h2, http/1.1`) is
//! that image's arm (its repo).
//!
//! The core arms run beside the code that uses each offer (this crate cannot reach a dialled connection):
//!
//! - `alpn_offers_per_role`: busbar-core-connector
//!   `conns::native_dial::tests::driven::a_dial_offers_its_client_role_alpn_and_never_its_server_one` (a TLS dial
//!   offers exactly the instance's ROLE_CLIENT protocols, never its differing ROLE_SERVER ones: `http/1.1` alone
//!   never negotiates h2 with a far end that prefers it, `h2` agrees h2, the default agrees the far end's choice)
//!   and busbar-plugin-loader `adapters::transport::tests::alpn_is_cached_per_declared_side` (each declared side's
//!   offer read once after INSTANCE and cached).
