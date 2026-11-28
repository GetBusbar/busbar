// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The upstream-credential mode a plane's section and its registrations spell (`upstream_credentials:`), moved
//! from busbar-contract `config`, which re-exports it.

/// Controls whose credential reaches the provider through `upstream_credentials`.
/// `Own` uses the deployment's configured lane credential, `Passthrough` forwards the caller's
/// credential, and `Connection` requires a host-held connection belonging to that caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamCreds {
    /// Sign the upstream call with this deployment's OWN configured lane credential. The default.
    #[default]
    Own,
    /// Forward the CALLER's credential upstream unchanged.
    Passthrough,
    /// Require a host-held connection belonging to this authenticated caller.
    Connection,
}
