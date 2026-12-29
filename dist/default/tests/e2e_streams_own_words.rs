// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The streaming plane's members speak the plane's own words (A3 F2), judged by `--validate` on the
//! real binary:
//!
//! 1. a streams-only deployment (no llm plane block, no `pools:`, no outer `models:`) whose one
//!    member is on an `openai_realtime` provider is valid: the plane needs no other plane's block
//!    (I24);
//! 2. a member whose provider speaks `openai` or `gemini` is refused: that word is the llm plane's, and an entry
//!    belongs to the plane declaring its protocol;
//! 3. a member whose provider speaks `twilio_media_streams` is refused: that word names the ingress
//!    a caller speaks, never a provider the plane dials.

#![cfg(unix)]
#![cfg(linked_section_streams)]

use crate::e2e_support;

use e2e_support::{realtime_section, Deployment};

/// A far end the plane would dial; `--validate` never dials it.
const FAR_END: &str = "https://api.openai.com";

#[test]
fn a_streams_only_deployment_on_an_openai_realtime_provider_validates() {
    let (valid, printed) = Deployment::new("streams-only")
        .non_llm_provider("rt", "openai_realtime", FAR_END)
        .section(&realtime_section(""))
        .validate();
    assert!(
        valid,
        "a streams-only deployment whose member is on an openai_realtime provider is valid: {printed}"
    );
}

#[test]
fn a_member_on_a_provider_speaking_another_planes_or_an_ingress_word_is_refused() {
    let mut accepted = Vec::new();
    for word in ["openai", "gemini", "twilio_media_streams"] {
        let (valid, printed) = Deployment::new(&format!("streams-word-{word}"))
            .non_llm_provider("rt", word, FAR_END)
            .section(&realtime_section(""))
            .validate();
        let named = format!("resolves to protocol '{word}'");
        if valid || !printed.contains(&named) {
            accepted.push(format!(
                "protocol `{word}`: valid={valid}, want refused naming \"{named}\": {printed}"
            ));
        }
    }
    assert!(
        accepted.is_empty(),
        "a streams member is refused unless its provider speaks a streaming word:\n{}",
        accepted.join("\n")
    );
}
