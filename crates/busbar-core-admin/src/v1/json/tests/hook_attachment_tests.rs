// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ADMIN-API-1.6 section 8: the attach point grammar and the list edits behind
//! `PUT|DELETE /hooks/{name}/attachments/{target}`.

use super::hook_attachments::{attach, attachments_in, detach, Point};
use crate::v1::contract::{HookAttachment, HookPosition, HookPositionWord};
use busbar_contract::member_set::MemberSetWords;
use busbar_kernel::test_hooks::member_sets::{bind, Described};

fn list(names: &[&str]) -> Vec<String> {
    names.iter().map(|n| (*n).to_owned()).collect()
}

/// The fallback plane as the llm plane's image declares it (test code may spell its words): its
/// root term `pools`, its member sets directly in its block.
const POOLS_PLANE: Described = Described {
    key: "hook-attach-pools",
    fallback: true,
    root_term: "pools",
    words: MemberSetWords {
        set: "pool",
        sets: "pools",
        member: "model",
        members: "models",
    },
    scope_kinds: &["pool"],
    member_paths: &["/models/*"],
    member_set_paths: &["/*"],
};

/// A second plane with member sets directly in its block: not the fallback, so its bare root term
/// is a plane section, not core's every-walk list.
const FLEET_PLANE: Described = Described {
    key: "hook-attach-fleet",
    fallback: false,
    root_term: "fleet",
    words: MemberSetWords {
        set: "convoy",
        sets: "convoys",
        member: "truck",
        members: "trucks",
    },
    scope_kinds: &["convoy"],
    member_paths: &["/trucks/*"],
    member_set_paths: &["/*"],
};

/// A plane whose member sets sit one level down: `<root>.<name>` stays a registration's target.
const NESTED_PLANE: Described = Described {
    key: "hook-attach-nested",
    fallback: false,
    root_term: "depot",
    words: MemberSetWords {
        set: "bay",
        sets: "bays",
        member: "lift",
        members: "lifts",
    },
    scope_kinds: &["bay"],
    member_paths: &["/lifts/*"],
    member_set_paths: &["/bays/*"],
};

/// Run `test` (this module's test of that name) in a child test process, so the plane list it
/// publishes (process-global) never reaches, nor is replaced by, another test in this binary.
/// Returns `true` in the child, where the caller runs its body; `false` in the parent, after the
/// child passed.
fn in_own_process(test: &str) -> bool {
    const CHILD: &str = "BUSBAR_HOOK_ATTACH_PLANES";
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    let full = format!("{}::{test}", module_path!());
    let (_, name) = full.split_once("::").unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture", "--test-threads=1"])
        .env(CHILD, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    false
}

fn def(root: &str, name: &str) -> Point {
    Point::Definition {
        root: root.into(),
        name: name.into(),
    }
}

const LAST: HookPosition = HookPosition::Word(HookPositionWord::Last);

#[test]
fn attach_is_idempotent() {
    let once = attach(&list(&["a"]), "h", LAST).unwrap().unwrap();
    assert_eq!(once, list(&["a", "h"]));
    assert_eq!(
        attach(&once, "h", LAST).unwrap(),
        None,
        "a repeat changes nothing"
    );
    assert_eq!(
        attach(&once, "h", HookPosition::Index(1)).unwrap(),
        None,
        "the same place changes nothing"
    );
    assert_eq!(
        attach(&once, "h", HookPosition::Index(0)).unwrap(),
        Some(list(&["h", "a"])),
        "a different place moves the hook, never duplicates it"
    );
}

#[test]
fn attach_refuses_a_place_past_the_end() {
    let refused = attach(&list(&["a"]), "h", HookPosition::Index(2));
    assert!(matches!(
        refused,
        Err(crate::v1::contract::AdminError::Validation(_))
    ));
    assert_eq!(
        attach(&list(&["a"]), "h", HookPosition::Index(1)).unwrap(),
        Some(list(&["a", "h"]))
    );
}

#[test]
fn detach_observable() {
    let attached = list(&["a", "h", "b"]);
    let after = detach(&attached, "h").unwrap();
    assert_eq!(after, list(&["a", "b"]));
    let global = Point::Global("pools".into());
    assert!(attachments_in(vec![(global, after.clone())], "h").is_empty());
    assert_eq!(
        detach(&after, "h"),
        None,
        "a hook that is not attached has nothing to detach"
    );
}

#[test]
fn attachments_cover_all_points() {
    if !in_own_process("attachments_cover_all_points") {
        return;
    }
    // The fallback plane alone: the refusal reads exactly as it always has.
    bind(&[POOLS_PLANE]);
    match Point::parse("pools.") {
        Err(crate::v1::contract::AdminError::Validation(message)) => assert_eq!(
            message,
            "invalid attach target `pools.`: expected `pools`, `pools.<pool>`, `<section>` or \
             `<section>.<instance>`"
        ),
        other => panic!("`pools.` is not an attach point: {other:?}"),
    }
    bind(&[POOLS_PLANE, FLEET_PLANE, NESTED_PLANE]);
    for (target, point, pointer) in [
        ("pools", Point::Global("pools".into()), "/pools/hooks"),
        ("pools.fast", def("pools", "fast"), "/pools/fast/hooks"),
        // Not the fallback plane: its root term is its section, not core's every-walk list.
        ("fleet", Point::Section("fleet".into()), "/fleet/hooks"),
        ("fleet.c1", def("fleet", "c1"), "/fleet/c1/hooks"),
        // Its sets sit one level down: `depot.x` stays a registration's target.
        (
            "depot.x",
            Point::Instance("depot".into(), "x".into()),
            "/depot/x/hooks",
        ),
        ("tools", Point::Section("tools".into()), "/tools/hooks"),
        (
            "tools.search",
            Point::Instance("tools".into(), "search".into()),
            "/tools/search/hooks",
        ),
    ] {
        assert_eq!(Point::parse(target).unwrap(), point, "{target}");
        assert_eq!(point.pointer(), pointer, "{target}");
    }
    assert_eq!(
        Point::parse("pools.a/b~c").unwrap().pointer(),
        "/pools/a~1b~0c/hooks"
    );
    for bad in ["", "pools.", "fleet.", ".x", "x."] {
        assert!(Point::parse(bad).is_err(), "`{bad}` is not an attach point");
    }
    match Point::parse("fleet.") {
        Err(crate::v1::contract::AdminError::Validation(message)) => assert_eq!(
            message,
            "invalid attach target `fleet.`: expected `pools`, `pools.<pool>`, \
             `fleet.<convoy>`, `<section>` or `<section>.<instance>`"
        ),
        other => panic!("`fleet.` is not an attach point: {other:?}"),
    }

    let views = attachments_in(
        vec![
            (Point::Global("pools".into()), list(&["x", "h"])),
            (def("pools", "fast"), list(&["h"])),
            (Point::Section("tools".into()), list(&["h", "y"])),
            (
                Point::Instance("tools".into(), "search".into()),
                list(&["y", "h"]),
            ),
            (def("pools", "slow"), list(&["y"])),
        ],
        "h",
    );
    assert_eq!(
        views,
        vec![
            HookAttachment {
                target: "pools".into(),
                instance: None,
                position: 1
            },
            HookAttachment {
                target: "pools.fast".into(),
                instance: None,
                position: 0
            },
            HookAttachment {
                target: "tools".into(),
                instance: None,
                position: 0
            },
            HookAttachment {
                target: "tools.search".into(),
                instance: Some("search".into()),
                position: 1
            },
        ]
    );
}

#[test]
fn position_wire_forms() {
    use crate::v1::contract::HookAttachRequest;
    let last: HookAttachRequest = serde_json::from_str(r#"{"position":"last"}"#).unwrap();
    assert_eq!(last.position, LAST);
    let third: HookAttachRequest = serde_json::from_str(r#"{"position":2}"#).unwrap();
    assert_eq!(third.position, HookPosition::Index(2));
    for bad in [
        r#"{"position":"first"}"#,
        r#"{"position":-1}"#,
        r#"{"position":1.5}"#,
        r#"{}"#,
        r#"{"position":0,"extra":1}"#,
    ] {
        assert!(
            serde_json::from_str::<HookAttachRequest>(bad).is_err(),
            "{bad}"
        );
    }
}
