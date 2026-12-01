// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! OAUTH-CORE S12/S14 on the real binary, as DESIGN-REFINE R22 settles the settings block: the
//! issuer's settings stay the documented top-level `issuer:` block (optional, judged by the
//! issuer), `auth.issuance` is no key, and the upgrade writes nothing for the block.
//!
//! - A 1.6.0 deployment with an `issuer:` block boots with no rewrite and serves its metadata; the
//!   same settings under `auth.issuance` are refused, naming the key. (1.5.5 had no `issuer:`
//!   block and no MCP plane, so no 1.5.5 document carries one.)
//!
//! Every fact here crossed a socket or the command line of the real binary.

#![cfg(unix)]
#![cfg(linked_section_tools)]

use crate::common;
use crate::e2e_support;

use std::path::Path;

use busbar_contract::json::JsonValueTrait as _;
use e2e_support::{send, Deployment};

const METADATA: &str = "/.well-known/oauth-authorization-server";

/// `busbar --validate` over `config`, as an operator runs it: `(succeeded, stdout + stderr)`.
fn validate(config: &Path) -> (bool, String) {
    let out = std::process::Command::new(common::boot::exe())
        .arg("--validate")
        .env("BUSBAR_CONFIG", config)
        .env_remove("BUSBAR_PROVIDERS")
        .env("BUSBAR_ADMIN_TOKEN", e2e_support::ADMIN_TOKEN)
        .env("MOCK_KEY", "k")
        .output()
        .expect("run busbar --validate");
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

/// The issuer's metadata on the data listener at `port`, naming `public_url` as the issuer.
fn assert_serves_metadata(port: u16, public_url: &str, log: impl Fn() -> String) {
    let reply = send(port, "GET", METADATA, &[], b"");
    assert_eq!(
        reply.status,
        200,
        "the issuer serves its metadata ({}); log:\n{}",
        reply.text(),
        log()
    );
    let document = reply.json();
    assert_eq!(
        document["issuer"].as_str(),
        Some(public_url),
        "the issuer is public_url exactly: {document}"
    );
}

#[test]
fn a_1_6_0_config_with_oauth_as_boots_unchanged_and_auth_issuance_is_refused() {
    let deployment = Deployment::new("issuer-1-6-0").section(
        "tools:\n  format: 2\n  canonical_uri: \"http://127.0.0.1:{data_port}/mcp\"\n  \
         routes:\n    \"2\": { audience: \"http://127.0.0.1:{data_port}/mcp\" }\n\
         issuer: { default_grant: [read] }\n",
    );
    let public_url = deployment.public_url();
    let node = deployment.boot();
    let written = std::fs::read_to_string(node.config_path()).expect("the node's config reads");
    assert!(
        written.contains("issuer: { default_grant: [read] }"),
        "the deployment carries the block: {written}"
    );
    assert_serves_metadata(node.data, &public_url, || node.log());
    assert_eq!(
        std::fs::read_to_string(node.config_path()).expect("the node's config reads"),
        written,
        "a 1.6.0 document with issuer: boots with no rewrite"
    );
    let (valid, out) = validate(&node.config_path());
    assert!(valid, "the served deployment validates: {out}");

    // The same settings under `auth.issuance`: no such key, and the refusal names it.
    let refused = node.config_path().with_file_name("config-issuance.yaml");
    let moved = written
        .replace("issuer: { default_grant: [read] }\n", "")
        .replacen(
            "\nauth:\n",
            "\nauth:\n  issuance: { default_grant: [read] }\n",
            1,
        );
    assert!(moved.contains("  issuance: "), "{moved}");
    std::fs::write(&refused, &moved).expect("write the auth.issuance deployment");
    let (valid, out) = validate(&refused);
    assert!(
        !valid,
        "auth.issuance is not a key; the deployment is refused, not served: {out}"
    );
    assert!(
        out.contains("issuance"),
        "the refusal names the key it refuses: {out}"
    );
}
