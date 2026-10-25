// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The application tags documents write are registered for the life of the process, so a read stops adding
//! names at a bound. Alone in its own binary: it fills the registry every read of a process shares.

#![cfg(feature = "config")]

#[test]
fn fix1_a_document_cannot_register_tags_without_bound() {
    use busbar_plugin_sdk::yaml;

    yaml::from_str::<yaml::Value>("!first x").expect("a tag reads");
    let long = format!("!{} x", "t".repeat(1024));
    assert!(
        yaml::from_str::<yaml::Value>(&long).is_err(),
        "a name this long is never registered"
    );
    let many: String = (0..4097).map(|at| format!("- !a{at} x\n")).collect();
    let refusal = yaml::from_str::<yaml::Value>(&many).expect_err("too many distinct tags");
    assert!(refusal.message().contains("application tags"), "{refusal}");
    let again = yaml::from_str::<yaml::Value>("!first y").expect("a registered tag still reads");
    assert_eq!(yaml::tag_of(&again).as_deref(), Some("!first"));
}
