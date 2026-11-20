// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ARCH-E13: core reserves no ranking word. A hook name is reserved when it is an `on_error`
//! terminal or a word an admitted hook image declares (`D_WORD`), never because core lists it. The
//! hook facts are process-global: this test owns its binary.

use busbar_kernel::config::{is_reserved_hook_name, RESERVED_HOOK_NAMES};
use busbar_kernel::preflight::{publish_root_rows, HookImageFacts, RootInstall};

static FACTS: HookImageFacts = HookImageFacts::new();

#[test]
fn only_terminals_and_declared_words_are_reserved_hook_names() {
    let mut core = RESERVED_HOOK_NAMES.to_vec();
    core.sort_unstable();
    assert_eq!(core, ["first", "nothing", "reject", "weighted"]);

    for word in [
        "cheapest",
        "fastest",
        "least_busy",
        "usage",
        "tokens",
        "x-rank",
    ] {
        assert!(
            !is_reserved_hook_name(word),
            "with no hook image admitted, `{word}` is an ordinary hook name"
        );
    }

    publish_root_rows(RootInstall {
        hook_facts: Some(&FACTS),
        ..RootInstall::default()
    });
    FACTS.publish(
        [("rank-image".to_owned(), "rank-image".to_owned())].into(),
        std::collections::BTreeSet::new(),
        ["cheapest".to_owned(), "x-rank".to_owned()].into(),
    );
    for word in ["cheapest", "x-rank"] {
        assert!(
            is_reserved_hook_name(word),
            "`{word}` is declared by an admitted image, so no hook may shadow it"
        );
    }
    for word in ["fastest", "least_busy", "usage", "tokens"] {
        assert!(!is_reserved_hook_name(word), "`{word}` is not declared");
    }
    for terminal in RESERVED_HOOK_NAMES {
        assert!(is_reserved_hook_name(terminal));
    }
}
