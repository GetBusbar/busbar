// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M17: which words of the llm plane's block are core's, as rc1 reads them (busbar-kernel config/prepass.rs
//! `section_core_words`, off_path/plane_request_admission.rs `group_entries`).

#[test]
fn a_member_set_named_work_is_a_member_group() {
    let settled = crate::load::read(
        "pools:\n  tier:\n    members: [{model: test-model, tier: large}]\n  work:\n    \
         members: [{model: test-model}]\n",
    )
    .expect("settles");
    assert_eq!(settled.groups, ["tier", "work"]);
    assert!(
        settled.plane.contains(r#""work":{"members""#),
        "{}",
        settled.plane
    );
}

#[test]
fn only_work_may_name_a_member_set_and_a_group_states_its_members() {
    for word in ["hooks", "rate_card", "fees", "routes", "insecure_transport"] {
        let settled =
            crate::load::read(&format!("pools:\n  {word}: {{members: [a]}}\n")).expect("settles");
        assert!(settled.groups.is_empty(), "{word}: {:?}", settled.groups);
        assert_eq!(settled.plane, "{}", "{word}");
    }
    let setting = crate::load::read("pools:\n  work: {max_concurrent: 2}\n").expect("settles");
    assert!(setting.groups.is_empty(), "{:?}", setting.groups);
    assert_eq!(setting.plane, r#"{"work":{"max_concurrent":2}}"#);
}
