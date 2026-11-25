// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PUBLIC-URL-ECHO-PERSISTED (R1 W2), on the REAL default binary: the default library with a top-level
//! `public_url` and the agents (a2a, settings `format` 2) and streams sections boots, stops, and boots again on
//! the config.yaml the first boot wrote back, ready both times. The a2a plane answers CONFIG on every open with
//! its bag as received, core's `public_url` included: that value is core's, so the write-back never copies it
//! into the agents section, and an operator who later changes only the top-level `public_url` still boots.

#![cfg(unix)]
#![cfg(all(linked_section_agents, linked_section_streams))]

mod common;
mod e2e_support;

use std::time::Duration;

use e2e_support::{closed_port, realtime, streams_section, Deployment, Node};

const BEFORE: &str = "https://busbar-before.example";
const AFTER: &str = "https://busbar-after.example";

/// Stop `node` gracefully and wait for its process to exit.
fn stop(node: &mut Node) {
    node.terminate();
    node.exited_within(Duration::from_secs(60))
        .expect("the node exits after a graceful stop");
}

#[test]
fn the_default_library_with_public_url_and_agents_boots_twice_on_what_the_first_boot_wrote() {
    let agent_port = closed_port();
    let mut node = realtime(
        Deployment::new("public-url-two-boots").public_url_override(BEFORE),
        &format!("http://127.0.0.1:{}", closed_port()),
    )
    .section(&format!(
        "agents:\n  format: 2\n  agents:\n    echo-agent:\n      \
         url: \"http://127.0.0.1:{agent_port}/a2a\"\n      pin: unpinned\n"
    ))
    .section(&streams_section(
        &["voice-model"],
        "  insecure_transport: { accept: plaintext, reason: \"loopback test upstream\" }\n",
    ))
    .boot();
    stop(&mut node);

    let written = std::fs::read_to_string(node.config_path()).expect("read config.yaml");
    assert_eq!(
        written.matches("busbar-before.example").count(),
        1,
        "core's public_url stays top-level only; no plane section holds a copy:\n{written}"
    );

    // The second boot reads what the first wrote: ready.
    node.reboot();
    stop(&mut node);

    // The operator changes only the top-level public_url: the next boot is still ready.
    let written = std::fs::read_to_string(node.config_path()).expect("read config.yaml");
    assert_eq!(
        written.matches(BEFORE).count(),
        1,
        "the top-level public_url, once:\n{written}"
    );
    std::fs::write(node.config_path(), written.replacen(BEFORE, AFTER, 1))
        .expect("rewrite config.yaml");
    node.reboot();
}
