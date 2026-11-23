// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::abi::host::service::{may_pend, op, SERVICES};
use busbar_contract::abi::mechanism::call::AbiStr;
use busbar_contract::abi::mechanism::check::{check_marks, Fault, Rule};
use busbar_contract::abi::mechanism::door::{
    MarkWord, MARK_WORD_HOOK, MARK_WORD_ISSUED_SECRET_ALPHABET,
};

#[test]
fn retired_host_service_slots_cannot_pend() {
    for slot in 13..=16 {
        assert!(!may_pend(slot), "retired slot {slot}");
    }
    assert!(may_pend(op::TRUST_SIGHT));
    assert!(may_pend(op::RECORDS_SECRET));
    assert!(!may_pend(op::TRUST_DUE));
    assert!(!may_pend(op::RANDOM_FILL));
    assert!(!may_pend(SERVICES));
}

#[test]
fn mark_words_require_a_current_class() {
    let hook = MarkWord {
        class: MARK_WORD_HOOK,
        word: AbiStr::of("rank"),
        ..MarkWord::ZERO
    };
    let alphabet = MarkWord {
        class: MARK_WORD_ISSUED_SECRET_ALPHABET,
        word: AbiStr::of("abc"),
        ..MarkWord::ZERO
    };
    assert_eq!(check_marks(0, &[hook, alphabet]), Ok(()));

    for class in [0, 2, 3, 4, 5, 6, 8, u32::MAX] {
        assert_eq!(
            check_marks(0, &[MarkWord { class, ..hook }]),
            Err(Fault {
                rule: Rule::UnknownCode,
                field: "mark_word.class",
            }),
            "mark class {class}",
        );
    }
}
