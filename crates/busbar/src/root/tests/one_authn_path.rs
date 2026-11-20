// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! BA-F-9 (ARCH-PLAN E15): one Authenticate implementation. A plane data route is authenticated
//! only by the native chain (`NativeChain`, run by the native listener before the plane sees a
//! byte). The port mount never runs a second chain of its own: a route the data chain does not
//! gate takes the principal the native chain resolved, and a credential nothing resolved is
//! refused, never downgraded to anonymous.

/// The port mount's own source, without its test module.
fn mount_source() -> &'static str {
    let source = include_str!("../port_mount.rs");
    source
        .split("#[cfg(test)]\n#[path = \"tests/port_mount.rs\"]")
        .next()
        .unwrap_or(source)
}

#[test]
fn the_port_mount_runs_no_second_auth_chain() {
    let source = mount_source();
    for runner in [
        "run_chain_on_request_path",
        "judge_chain_on_request_path",
        "AuthMiddleware",
        "resolve_data_plane_identity",
    ] {
        assert!(
            !source.contains(runner),
            "port_mount.rs names `{runner}`: a second Authenticate implementation beside NativeChain"
        );
    }
}
