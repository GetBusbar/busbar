// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M17: which words of the llm plane's block are core's, as rc1 reads them (busbar-kernel config/prepass.rs
//! `section_core_words`, off_path/plane_request_admission.rs `group_entries`).

fn legacy_plane() -> crate::Plane {
    crate::Plane {
        term: "pools".into(),
        members: vec!["/models/*".into()],
        legacy: true,
        ..crate::Plane::default()
    }
}

#[test]
fn a_member_set_named_work_is_a_member_group() {
    let settled = crate::load::read(
        "pools:\n  tier:\n    members: [{model: test-model, tier: large}]\n  work:\n    \
         members: [{model: test-model}]\n",
    )
    .expect("settles");
    let plane = legacy_plane();
    let walks = settled.walks(&plane);
    let names: Vec<_> = walks.sets.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["tier", "work"]);
    let bag = settled.bag(&plane);
    assert!(bag.contains(r#""work":{"members""#), "{bag}");
}

#[test]
fn only_work_may_name_a_member_set_and_a_group_states_its_members() {
    let plane = legacy_plane();
    for word in ["hooks", "rate_card", "fees", "routes", "insecure_transport"] {
        let settled =
            crate::load::read(&format!("pools:\n  {word}: {{members: [a]}}\n")).expect("settles");
        assert!(settled.walks(&plane).sets.is_empty(), "{word}");
        assert_eq!(settled.bag(&plane), "{}", "{word}");
    }
    let setting = crate::load::read("pools:\n  work: {max_concurrent: 2}\n").expect("settles");
    assert!(setting.walks(&plane).sets.is_empty());
    assert_eq!(setting.bag(&plane), r#"{"work":{"max_concurrent":2}}"#);
}
