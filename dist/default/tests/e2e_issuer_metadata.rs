// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The real binary booted with an `issuer:` block is the issuer of its own credentials: it serves
//! its RFC 8414 metadata at `public_url`'s origin, names `public_url` as the issuer, and publishes
//! the key it signs with (generated once, kept in the core store sealed under core's at-rest key,
//! since the block names no `signing_key`). A block its owner refuses still refuses the
//! configuration, naming the field: accepting the block does not mean accepting any block.
//!
//! Every fact here crossed a socket or the command line of the real binary.

#![cfg(unix)]
#![cfg(linked_section_tools)]

use crate::common;
use crate::e2e_support;

use busbar_contract::json::{JsonContainerTrait as _, JsonValueTrait as _};
use e2e_support::{send, Deployment, Node, ADMIN_TOKEN};

const METADATA: &str = "/.well-known/oauth-authorization-server";

/// The MCP plane's `/mcp` route.
const MCP_ROUTE: u32 = 2;

/// The MCP plane's audience on the data listener (a protected resource the issuer grants for),
/// bound where core reads it (`tools.routes.<id>.audience`; core never reads the plane's own
/// `canonical_uri` word), and the issuer's settings block as written.
fn issuing(block: &str) -> Deployment {
    let audience = "http://127.0.0.1:{data_port}/mcp";
    let tools = format!("tools:\n  format: 2\n  canonical_uri: \"{audience}\"\n");
    let route = format!("  routes:\n    \"{MCP_ROUTE}\": {{ audience: \"{audience}\" }}\n");
    Deployment::new("issuer-metadata").section(&format!("{tools}{route}issuer: {block}\n"))
}

/// `busbar --validate` over `config`, as an operator runs it: `(succeeded, stdout + stderr)`.
fn validate(config: &std::path::Path) -> (bool, String) {
    let out = std::process::Command::new(common::boot::exe())
        .arg("--validate")
        .env("BUSBAR_CONFIG", config)
        .env_remove("BUSBAR_PROVIDERS")
        .env("BUSBAR_ADMIN_TOKEN", ADMIN_TOKEN)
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

/// The path of `url` on the node's own data origin.
fn path_on(node: &Node, url: &str) -> String {
    let origin = format!("http://127.0.0.1:{}", node.data);
    url.strip_prefix(&origin)
        .unwrap_or_else(|| panic!("`{url}` is on the node's own origin `{origin}`"))
        .to_owned()
}

#[test]
fn an_oauth_as_deployment_boots_and_serves_its_issuer_metadata() {
    let deployment = issuing("{}");
    let public_url = deployment.public_url();
    let node = deployment.boot();

    let metadata = send(node.data, "GET", METADATA, &[], b"");
    assert_eq!(
        metadata.status,
        200,
        "the issuer serves its metadata ({}); log:\n{}",
        metadata.text(),
        node.log()
    );
    let document = metadata.json();
    assert_eq!(
        document["issuer"].as_str(),
        Some(public_url.as_str()),
        "the issuer is public_url, exactly: {document}"
    );
    let token_endpoint = document["token_endpoint"]
        .as_str()
        .expect("the metadata names a token endpoint");
    assert_eq!(token_endpoint, format!("{public_url}/token"));

    let jwks_uri = document["jwks_uri"]
        .as_str()
        .expect("the metadata names its key set");
    let jwks = send(node.data, "GET", &path_on(&node, jwks_uri), &[], b"");
    assert_eq!(jwks.status, 200, "the key set is served: {}", jwks.text());
    let keys = jwks.json();
    assert!(
        keys["keys"].as_array().is_some_and(|keys| !keys.is_empty()),
        "the issuer publishes the key it signs with: {keys}"
    );

    // The same deployment validates; with a lifetime its owner refuses, it does not, and the
    // refusal names the field.
    let (valid, out) = validate(&node.config_path());
    assert!(valid, "the served deployment validates: {out}");
    let written = std::fs::read_to_string(node.config_path()).expect("the node's config reads");
    assert!(written.contains("issuer: {}"), "{written}");
    let refused = node.config_path().with_file_name("config-refused.yaml");
    std::fs::write(
        &refused,
        written.replace("issuer: {}", "issuer: { access_token_ttl_secs: 0 }"),
    )
    .expect("write the refused deployment");
    let (valid, out) = validate(&refused);
    assert!(
        !valid,
        "an access token lifetime of 0 is refused, not served: {out}"
    );
    assert!(
        out.contains("access_token_ttl_secs"),
        "the refusal names the field it refuses: {out}"
    );
}
