// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Core reserves no hook word: every word comes from an admitted hook image's declaration, and two
//! images declaring the same word collide generically, whatever the word is.

use super::{WordCatalog, WordRefusal};

#[test]
fn core_lists_no_word() {
    let empty = WordCatalog::from_images(std::iter::empty::<(&str, Vec<&str>)>());
    assert_eq!(empty.words().count(), 0, "core lists no word of its own");
    for word in ["cheapest", "fastest", "least_busy", "usage", "tokens"] {
        assert!(!empty.declares(word), "`{word}` is not a core word");
        assert_eq!(
            empty.owner(word),
            Err(WordRefusal::Undeclared {
                word: word.to_owned()
            })
        );
    }
}

#[test]
fn a_word_one_image_declares_resolves_to_that_image() {
    let catalog = WordCatalog::from_images([
        ("hook-a", vec!["cheapest", "cheapest"]),
        ("hook-b", vec!["x-rank"]),
    ]);
    assert_eq!(catalog.words().collect::<Vec<_>>(), ["cheapest", "x-rank"]);
    assert_eq!(catalog.owner("cheapest"), Ok("hook-a"));
    assert_eq!(catalog.owner("x-rank"), Ok("hook-b"));
}

#[test]
fn two_images_declaring_the_same_word_collide_generically() {
    for word in ["cheapest", "x-rank"] {
        let catalog = WordCatalog::from_images([("hook-z", vec![word]), ("hook-a", vec![word])]);
        assert!(catalog.declares(word));
        let refusal = catalog.owner(word).unwrap_err();
        assert_eq!(
            refusal,
            WordRefusal::Several {
                word: word.to_owned(),
                images: vec!["hook-a".to_owned(), "hook-z".to_owned()],
            }
        );
        let text = refusal.to_string();
        assert!(text.contains(word) && text.contains("hook-a") && text.contains("hook-z"));
    }
}

#[test]
fn the_hook_contract_names_no_ranking_word() {
    for (file, source) in [
        ("hook_wire/mod.rs", include_str!("../mod.rs")),
        ("hook_wire/words.rs", include_str!("../words.rs")),
        ("hooks.rs", include_str!("../../hooks.rs")),
    ] {
        for word in ["cheapest", "fastest", "least_busy", "RESERVED_HOOK_NAMES"] {
            assert!(!source.contains(word), "{file} names `{word}`");
        }
    }
}
