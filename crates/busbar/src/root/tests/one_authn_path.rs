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

/// The legacy request-path runners and identity projection beside `NativeChain` (BA-F-9).
const LEGACY: [&str; 6] = [
    "run_chain_on_request_path",
    "judge_chain_on_request_path",
    "resolve_data_plane_identity",
    "admitted_context",
    "AuthMiddleware",
    "fn walk(",
];

/// BA-F-9 (kernel): a line session is admitted by the data chain alone, through its head-only
/// judgement (`native_data::judge_head`), never by a second chain runner.
#[test]
fn a_line_session_is_admitted_by_the_native_chain_alone() {
    let source = include_str!("../../../../busbar-kernel/src/auth/admit.rs");
    for runner in LEGACY {
        assert!(
            !source.contains(runner),
            "auth/admit.rs names `{runner}`: a second Authenticate implementation beside NativeChain"
        );
    }
    assert!(
        source.contains("native_data::judge_head"),
        "auth/admit.rs judges the session's head with the data chain"
    );
}

/// BA-F-9 (kernel): the router's auth layer (`auth/mod.rs`) keeps no request-path chain runner of
/// its own: no walk, no request-path judgement, no inline chain run. Every non-admin request is
/// admitted by `NativeChain` before the router sees it.
#[test]
fn the_kernel_router_runs_no_second_auth_chain() {
    let source = include_str!("../../../../busbar-kernel/src/auth/mod.rs");
    for runner in [
        "fn walk(",
        "judge_chain_on_request_path",
        "run_chain_on_request_path",
        "fn run_chain(",
        "fn run_chain_with(",
        "Reach::RequestPath",
        "resolve_data_plane_identity",
    ] {
        assert!(
            !source.contains(runner),
            "auth/mod.rs names `{runner}`: a second Authenticate implementation beside NativeChain"
        );
    }
}

/// BA-F-9 (kernel): the token exchange verifies its caller with the data chain alone, through
/// the same head-only judgement, and the admitted-request projection completes no plane line.
#[test]
fn the_token_exchange_and_the_admitted_projection_run_no_second_auth_chain() {
    for (file, source) in [
        (
            "auth/exchange.rs",
            include_str!("../../../../busbar-kernel/src/auth/exchange.rs"),
        ),
        (
            "auth/admitted.rs",
            include_str!("../../../../busbar-kernel/src/auth/admitted.rs"),
        ),
    ] {
        for runner in LEGACY {
            assert!(
                !source.contains(runner),
                "{file} names `{runner}`: a second Authenticate implementation beside NativeChain"
            );
        }
    }
    assert!(
        include_str!("../../../../busbar-kernel/src/auth/exchange.rs")
            .contains("native_data::judge_head"),
        "auth/exchange.rs judges the exchange's head with the data chain"
    );
}
