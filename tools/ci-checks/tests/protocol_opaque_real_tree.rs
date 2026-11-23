// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! S13 protocol-word-opaque (E01 phase 2, PM 08:50) over the engine tree itself: no core code compares a
//! provider protocol word to a string literal. Gates on its own (the full `core-boundary` scan is still listed
//! red); a finding is fixed in the code, never allowlisted.

use std::process::Command;

#[test]
fn core_tree_compares_no_protocol_word_to_a_literal() {
    let output = Command::new(env!("CARGO_BIN_EXE_busbar-ci-checks"))
        .arg("protocol-opaque")
        .output()
        .expect("run busbar-ci-checks protocol-opaque");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains("protocol-opaque: clean"),
        "protocol-opaque found core branches on a protocol word:\n{stdout}\n{stderr}"
    );
}
