// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A REGISTRATION'S OWN `hooks:` IS CORE'S (DESIGN-REVIEW M4; docs/configuration.md "Reserved at the
//! top of every plane section": section hooks run "in addition to each registration's own `hooks:`").
//! Core consumes it at each `D_UPSTREAM_PATH` member before the plane's schema, `check` and `open`, and
//! hands it to the hook attachment table keyed `<term>/<member>`. The plane never sees the word, so a
//! plane whose registrations are `deny_unknown_fields` loads a registration that attaches hooks.

use super::lift_registration_hooks;
use busbar_contract::json::{self, JsonContainerTrait as _, JsonValueTrait as _};

/// A plane's registration as a strict plane reads it: no `hooks` field of its own.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct StubRegistration {
    target: String,
}

const SECTIONS: &[&str] = &["xyz", "other"];

fn bag(text: &str) -> json::Value {
    json::parse_str(text).expect("test json")
}

#[test]
fn a_registrations_hooks_are_lifted_and_attached_to_term_member() {
    let mut visible = bag(
        r#"{"servers":{"a":{"target":"https://a.example","hooks":["h"]},"b":{"target":"https://b.example"}},"greeting":"hi"}"#,
    );
    let attached = lift_registration_hooks("xyz", &mut visible, &["/servers/*"], SECTIONS)
        .expect("a registration's hooks are core's to take");
    assert_eq!(
        attached,
        std::collections::BTreeMap::from([("xyz/a".to_owned(), vec!["h".to_owned()])]),
        "`h` is attached to `xyz/a`, and `b` attaches nothing"
    );
    let a = visible
        .get("servers")
        .and_then(|s| s.get("a"))
        .expect("the registration stays in the plane's bag");
    assert!(a.get("hooks").is_none(), "the plane's bag has no `hooks`");
    for name in ["a", "b"] {
        let entry = visible.get("servers").and_then(|s| s.get(name)).unwrap();
        let loaded = json::from_value::<StubRegistration>(entry)
            .unwrap_or_else(|e| panic!("a strict plane loads `{name}`: {e}"));
        assert!(loaded.target.starts_with("https://"));
    }
    assert_eq!(visible.get("greeting").and_then(|g| g.as_str()), Some("hi"));
}

#[test]
fn a_registrations_hooks_must_be_bare_names_in_a_list() {
    for (hooks, why) in [
        (r#""h""#, "a list"),
        (r#"[""]"#, "empty"),
        (r#"["other.h"]"#, "other"),
        (r#"["a.b"]"#, "bare"),
        (r#"[3]"#, "a list"),
    ] {
        let mut visible = bag(&format!(
            r#"{{"servers":{{"a":{{"target":"https://a.example","hooks":{hooks}}}}}}}"#
        ));
        let refused = lift_registration_hooks("xyz", &mut visible, &["/servers/*"], SECTIONS)
            .expect_err("a malformed registration `hooks` is refused, never dropped");
        assert!(
            refused
                .iter()
                .any(|r| r.contains("xyz/servers/a") && r.contains(why)),
            "{hooks}: {refused:?}"
        );
    }
}

#[test]
fn an_absent_path_or_a_registration_without_hooks_attaches_nothing() {
    let mut visible = bag(r#"{"greeting":"hi"}"#);
    let attached = lift_registration_hooks("xyz", &mut visible, &["/servers/*"], SECTIONS)
        .expect("no registrations");
    assert!(attached.is_empty());
    assert_eq!(visible, bag(r#"{"greeting":"hi"}"#));
}
