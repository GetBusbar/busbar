// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `config.locked: true`, read off the settled document for the start line.

const BASE: &str = "config_version: 1\nauth: {chain: [anonymous]}\n";

fn settled(extra: &str) -> crate::Settled {
    crate::load::read(&format!("{BASE}{extra}")).expect("settles")
}

#[test]
fn only_a_true_config_locked_is_locked() {
    assert!(settled("config: {locked: true}\n").locked());
    assert!(!settled("config: {locked: false}\n").locked());
    assert!(!settled("").locked());
}
