// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE CONNECTOR'S TEST KIT: the adoption observer and the datagram reservation
//! bound, for this crate's tests and plugin repos' dev-dependencies.

#![cfg(any(test, feature = "test-support"))]

// A small HTTP(S) test client over hyper and tokio-rustls, its TLS config from the crypto seam.
#[path = "test_support_https.rs"]
pub mod https;
