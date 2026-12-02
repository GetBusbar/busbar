// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! K-2: a secret the operator wrote into a stored document patch with a JSON escape is decoded by whatever reads
//! the patch. It rides the Store read (the overlay codec), a stage replace (`updated`) and the YAML conversion
//! (`patched_text`), then everything drops; no block freed on the way (a reader's escape scratch included) may
//! still hold the decoded text, and every block the scope allocated is freed in it, so every one was scanned.
//! Its own binary: the allocation watch is its global allocator (Linux and macOS). No `unsafe`.
#![forbid(unsafe_code)]

use busbar_kernel::config::document_patch::DocumentPatch;
use busbar_kernel::config::overlay::{classify_bytes, OverlayReadState};
use busbar_plugin_sdk::ffi::test_watch::Watch;

#[global_allocator]
static WATCH: Watch = Watch::new();

/// The decoded secret: only a decoder's output ever holds it whole.
const CANARY: &[u8] = b"core-patch-escaped-canary-8c41f0e2b97d5a36";
/// [`CANARY`] as the operator wrote it: its first `-` as the JSON escape `\u002d`.
const CANARY_TEXT: &[u8] = br"core\u002dpatch-escaped-canary-8c41f0e2b97d5a36";

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// The Store's overlay bytes holding `patch` (JSON text) as the document patch.
fn overlay(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = br#"{"document_patch":"#.to_vec();
    for part in parts {
        out.extend_from_slice(part);
    }
    out.push(b'}');
    out
}

/// The document patch the Store read of `bytes` holds.
fn stored(bytes: Vec<u8>) -> DocumentPatch {
    match classify_bytes(Some(bytes)) {
        OverlayReadState::Loaded(doc) => doc.document_patch.expect("a document patch"),
        _ => panic!("the overlay reads"),
    }
}

/// One whole pass: read, replace a member of the same stage, convert to YAML, replace the secret, drop.
fn read_replace_convert() {
    let patch = stored(overlay(&[
        br#"{"set":{"/listen":"127.0.0.1:9","/secret_word":""#,
        CANARY_TEXT,
        br#""}}"#,
    ]));
    let listen = stored(overlay(&[br#"{"set":{"/listen":"127.0.0.1:10"}}"#]));
    let replaced = patch.updated(&listen).expect("a stage replace");
    drop(patch);
    let text = replaced
        .patched_text("providers: {}\n", |_| Ok(()))
        .expect("the YAML conversion");
    assert!(
        contains(text.as_bytes(), CANARY),
        "the patched document keeps the operator's decoded text"
    );
    drop(text);
    let gone = stored(overlay(&[br#"{"set":{"/secret_word":"gone"}}"#]));
    let cleared = replaced.updated(&gone).expect("the secret replaced");
    drop(replaced);
    let text = cleared
        .patched_text("providers: {}\n", |_| Ok(()))
        .expect("the YAML conversion");
    assert!(
        !contains(text.as_bytes(), CANARY),
        "the replaced secret is gone from the patch"
    );
}

#[test]
fn an_escaped_secret_in_a_stored_document_patch_leaves_no_decoded_copy_in_a_freed_block() {
    assert!(
        !contains(CANARY_TEXT, CANARY),
        "the input never holds the canary whole"
    );
    // Once outside the watch: what the path sets up once per process or thread is not this scope's.
    read_replace_convert();
    let freed = WATCH.armed_here(CANARY, read_replace_convert);
    assert_eq!(
        freed.blocks_containing_canary, 0,
        "the decoded secret is in a block a document patch freed unwiped: {freed:?}"
    );
    assert_eq!(
        freed.alloc_bytes, freed.bytes,
        "a block the scope allocated was not freed in it (so not scanned): {freed:?}"
    );
}
