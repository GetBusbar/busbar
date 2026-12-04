// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-LIFT, C-STORE-BAGS and the core arm of C-MIGRATE (IF §14, §12.10, MIGRATE-ON-BOOT r42 §4): what
//! an instance's `open` settled (its canonical bag, the core config its old bag held) is filed into
//! core's own sections by `config::file_core_cfg`, uninterpreted, before step 5 writes. The fixtures
//! name sections, never plugins.

use std::path::Path;

use busbar_contract::yaml::{self, Value, ValueExt};

use crate::scratch::{no_env, Scratch};
use crate::settle::{section, CoreCfg, Settled};
use crate::{apply_settled, Applied, Refusal};

const STAMPED: &str = "config_version: 1\nstore: {module: m, settings: {url: old}}\nauth:\n  ldap: {module: l, settings: {bind_service_password: hunter2}}\n";

fn json(text: &str) -> Value {
    yaml::from_str(text).expect("a JSON value")
}

fn cfg(section: u32, name: &str, value: &str) -> CoreCfg {
    CoreCfg {
        section,
        name: name.to_owned(),
        value: json(value).into(),
    }
}

fn store(index: u32, settings: Option<&str>, core_cfg: Vec<CoreCfg>) -> Settled {
    Settled {
        index,
        path: vec!["store".to_owned()],
        settings: settings.map(busbar_contract::secure::SecureString::from),
        core_cfg,
        placement: crate::settle::BagPlacement::Settings,
        allowed_lifts: Default::default(),
        known_secrets: Vec::new(),
        registrations: Vec::new(),
    }
}

fn apply(text: &str, settled: &[Settled], stamped: bool) -> Result<Applied, Refusal> {
    let scratch = Scratch::new();
    let path = scratch.config(text);
    apply_settled(text, &path, settled, stamped, no_env)
}

fn tree(applied: &Applied) -> Value {
    yaml::from_str(applied.text()).expect("the written document parses")
}

#[test]
fn the_settled_bag_replaces_the_bag_and_nothing_else_moves() {
    let applied = apply(
        STAMPED,
        &[store(0, Some(r#"{"url": "new", "extra": 1}"#), vec![])],
        true,
    )
    .unwrap();
    let tree = tree(&applied);
    assert_eq!(
        tree.at("store").at("settings").at("url").as_str(),
        Some("new")
    );
    assert_eq!(tree.at("store").at("module").as_str(), Some("m"));
    assert_eq!(
        tree.at("auth")
            .at("ldap")
            .at("settings")
            .at("bind_service_password")
            .as_str(),
        Some("hunter2")
    );
    assert!(applied.text().starts_with("config_version: 1\n"));
}

#[test]
fn an_answer_that_changes_nothing_writes_the_same_bytes() {
    let applied = apply(
        STAMPED,
        &[store(0, Some(r#"{"url": "old"}"#), vec![])],
        true,
    )
    .unwrap();
    assert_eq!(applied.text(), STAMPED, "equal bytes: nothing to write");
    let absent = apply(STAMPED, &[store(0, None, vec![])], true).unwrap();
    assert_eq!(absent.text(), STAMPED, "absent = the bag as written");
}

#[test]
fn limits_carry_an_empty_name_once_and_a_plaintext_key_is_not_a_mapping_target() {
    let named = cfg(section::LIMITS, "x", r#"{"timeout_ms": 1}"#);
    assert_eq!(
        apply(STAMPED, &[store(3, None, vec![named])], false)
            .unwrap_err()
            .word(),
        "CONFIG"
    );
    let twice = vec![
        cfg(section::LIMITS, "", r#"{"timeout_ms": 1}"#),
        cfg(section::LIMITS, "", r#"{"timeout_ms": 2}"#),
    ];
    let refused = apply(STAMPED, &[store(3, None, twice)], false).unwrap_err();
    assert!(refused.to_string().contains("instance 3"), "{refused}");
    let not_a_map = cfg(section::LIMITS, "", "7");
    assert_eq!(
        apply(STAMPED, &[store(0, None, vec![not_a_map])], false)
            .unwrap_err()
            .word(),
        "CONFIG"
    );
}

#[test]
fn an_unknown_or_retired_section_is_refused_naming_the_instance_index() {
    for retired in [0, 5, 6, 8, 99] {
        let refused = apply(
            STAMPED,
            &[store(4, None, vec![cfg(retired, "", "{}")])],
            false,
        )
        .unwrap_err();
        assert_eq!(refused.word(), "CONFIG", "section {retired}");
        assert!(refused.to_string().contains("instance 4"), "{refused}");
    }
}

#[test]
fn a_current_config_moves_nothing() {
    let frag = cfg(section::LIMITS, "", r#"{"timeout_ms": 1}"#);
    let refused = apply(STAMPED, &[store(0, None, vec![frag])], true).unwrap_err();
    assert_eq!(refused.word(), "CONFIG");
    assert!(refused.to_string().contains("instance 0"), "{refused}");
}

#[test]
fn retired_named_filings_leave_equal_different_and_operator_values_unchanged() {
    let same = |index| Settled {
        placement: crate::settle::BagPlacement::Settings,
        allowed_lifts: Default::default(),
        known_secrets: Vec::new(),
        registrations: Vec::new(),
        index,
        path: vec!["auth".to_owned(), "ldap".to_owned()],
        settings: None,
        core_cfg: vec![cfg(section::ROUTE_MEDIA, "12", r#"{"url": "https://dc1"}"#)],
    };
    let applied = apply(
        STAMPED,
        &[
            store(
                0,
                None,
                vec![cfg(section::ROUTE_MEDIA, "12", r#"{"url": "https://dc1"}"#)],
            ),
            same(1),
        ],
        false,
    )
    .unwrap();
    assert_eq!(applied.text(), STAMPED);
    let differs = Settled {
        core_cfg: vec![cfg(
            section::ROUTE_MEDIA,
            "12",
            r#"{"url": "https://other"}"#,
        )],
        ..same(1)
    };
    let different = apply(
        STAMPED,
        &[
            store(
                0,
                None,
                vec![cfg(section::ROUTE_MEDIA, "12", r#"{"url": "https://dc1"}"#)],
            ),
            differs,
        ],
        false,
    )
    .unwrap();
    assert_eq!(different.text(), STAMPED);
    let operator =
        "config_version: 1\nroutes: {'12': {media: {url: 'https://mine'}}}\nstore: {module: m}\n";
    let clash = apply(
        operator,
        &[store(
            0,
            None,
            vec![cfg(section::ROUTE_MEDIA, "12", r#"{"url": "https://dc1"}"#)],
        )],
        false,
    )
    .unwrap();
    assert_eq!(clash.text(), operator);
}

/// C-LIFT: the slot's exact bytes become a planned 0600 secret file beside config.yaml and the slot a
/// `{file: <path>}` reference; the value never enters a report or the written document.
#[test]
fn a_lifted_literal_becomes_a_secret_file_reference_and_never_a_report_line() {
    let settled = Settled {
        placement: crate::settle::BagPlacement::Settings,
        allowed_lifts: ["/bind_service_password".to_owned()].into_iter().collect(),
        known_secrets: Vec::new(),
        registrations: Vec::new(),
        index: 2,
        path: vec!["auth".to_owned(), "ldap".to_owned()],
        settings: Some(busbar_contract::secure::SecureString::from(
            r#"{"bind_service_password": "hunter2", "url": "ldaps://dc"}"#,
        )),
        core_cfg: vec![cfg(section::LIFT, "", "\"/bind_service_password\"")],
    };
    let scratch = Scratch::new();
    let path = scratch.config(STAMPED);
    let applied = apply_settled(STAMPED, &path, &[settled], false, no_env).unwrap();
    assert!(!applied.text().contains("hunter2"), "{}", applied.text());
    assert!(applied
        .report()
        .iter()
        .all(|line| !line.contains("hunter2")));
    let tree = tree(&applied);
    let slot = tree
        .at("auth")
        .at("ldap")
        .at("settings")
        .at("bind_service_password")
        .at("file");
    let file = Path::new(slot.as_str().expect("a file reference"));
    assert!(
        file.starts_with(scratch.dir()),
        "{file:?} lies under the config directory"
    );
    let [secret] = applied.secrets() else {
        panic!("one planned secret file")
    };
    assert_eq!(secret.path(), file);
    assert_eq!(secret.bytes(), b"hunter2");
    assert!(
        !format!("{secret:?}").contains("hunter2"),
        "Debug never prints the bytes"
    );
}

#[test]
fn a_lift_names_a_string_slot_once_with_an_empty_name() {
    let lift = |name: &str, pointer: &str| cfg(section::LIFT, name, pointer);
    let with = |frags: Vec<CoreCfg>, settings: &str| {
        let mut answer = store(1, Some(settings), frags);
        answer.allowed_lifts = ["/token", "/missing", "/a/0/b", "/a~1b"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        apply(STAMPED, &[answer], false).map(|applied| applied.text().to_owned())
    };
    assert_eq!(
        with(vec![lift("x", "\"/token\"")], r#"{"token": "t"}"#)
            .unwrap_err()
            .word(),
        "CONFIG"
    );
    assert_eq!(
        with(vec![lift("", "\"/token\"")], r#"{"token": 7}"#)
            .unwrap_err()
            .word(),
        "CONFIG"
    );
    assert_eq!(
        with(vec![lift("", "\"/missing\"")], r#"{"token": "t"}"#)
            .unwrap_err()
            .word(),
        "CONFIG"
    );
    let twice = with(
        vec![lift("", "\"/token\""), lift("", "\"/token\"")],
        r#"{"token": "t"}"#,
    )
    .unwrap_err();
    assert!(twice.to_string().contains("instance 1"), "{twice}");
    assert!(
        with(vec![lift("", "\"/a/0/b\"")], r#"{"a": [{"b": "t"}]}"#).is_ok(),
        "array indices are pointer steps"
    );
    assert!(
        with(vec![lift("", "\"/a~1b\"")], r#"{"a/b": "t"}"#).is_ok(),
        "~1 is a slash"
    );
}

/// C-STORE-BAGS: a 1.5.5 store bag the store converted (`{url, junk}` -> `{url}`) is written back as
/// the store answered, key order of the document kept.
#[test]
fn a_converted_store_bag_is_written_as_answered() {
    let text = "config_version: 1\nstore:\n  module: m\n  settings: {url: 'redis://x', junk: 1}\nlisten: y\n";
    let applied = apply(
        text,
        &[store(0, Some(r#"{"url": "redis://x"}"#), vec![])],
        true,
    )
    .unwrap();
    assert!(
        applied.text().contains("settings: {url: 'redis://x'}")
            || applied.text().contains("url: 'redis://x'")
    );
    assert!(!applied.text().contains("junk"));
    assert!(applied.text().ends_with("listen: y\n"));
}

#[test]
fn an_upstream_core_fragment_is_retired_even_during_conversion() {
    let answer = store(
        4,
        None,
        vec![cfg(1, "endpoint", r#"{"url":"https://example.test"}"#)],
    );
    let refused = apply(STAMPED, &[answer], false).expect_err("r3 retires section 1");
    assert_eq!(refused.word(), "CONFIG");
    assert!(refused.to_string().contains("instance 4"));
}

#[test]
fn a_literal_string_does_not_authorize_its_own_lift() {
    let answer = store(
        4,
        Some(r#"{"display_name":"not a secret"}"#),
        vec![cfg(section::LIFT, "", r#""/display_name""#)],
    );
    let refused = apply(STAMPED, &[answer], false)
        .expect_err("no described secret path authorizes this slot");
    assert_eq!(refused.word(), "CONFIG");
    assert!(!refused.to_string().contains("not a secret"));
}

#[test]
fn authorized_lifts_still_require_exact_rfc6901_pointers_and_existing_strings() {
    for (pointer, bag) in [
        ("/bad~2", r#"{"bad~2":"secret"}"#),
        ("/bad~", r#"{"bad~":"secret"}"#),
        ("/items/01", r#"{"items":["first","secret"]}"#),
        ("/items/+1", r#"{"items":["first","secret"]}"#),
        ("/missing", r#"{}"#),
        ("/value", r#"{"value":{"file":"already-a-reference"}}"#),
    ] {
        let mut answer = store(
            8,
            Some(bag),
            vec![cfg(section::LIFT, "", &format!("\"{pointer}\""))],
        );
        answer.allowed_lifts.insert(pointer.to_owned());
        let refused = apply(STAMPED, &[answer], false)
            .expect_err("authorization does not relax pointer or value grammar");
        assert_eq!(refused.word(), "CONFIG");
        assert!(!refused.to_string().contains("secret"));
    }
}

#[test]
fn a_plane_settles_its_whole_top_level_bag_and_lifts_only_admitted_slots() {
    let source = "config_version: 1\nplane: {old: true}\nstore: {module: m}\n";
    let mut answer = store(
        2,
        Some(r#"{"member":{"secret":"literal"}}"#),
        vec![cfg(section::LIFT, "", r#""/member/secret""#)],
    );
    answer.path = vec!["plane".to_owned()];
    answer.placement = crate::settle::BagPlacement::Block;
    answer.allowed_lifts.insert("/member/secret".to_owned());
    let applied = apply(source, &[answer], false).unwrap();
    let doc = tree(&applied);
    assert!(doc.at("plane").get("settings").is_none());
    assert!(doc.at("plane").get("old").is_none());
    assert!(doc
        .at("plane")
        .at("member")
        .at("secret")
        .get("file")
        .is_some());
    assert_eq!(applied.secrets()[0].bytes(), b"literal");
}

/// A plane section as an operator writes it: the plane's own keys beside core's words in that
/// section (its transport acceptance, its card and fees, its routes with a route's audience).
const PLANE_WITH_CORE_WORDS: &str = "plane:\n  old: true\n  insecure_transport: { accept: plaintext, reason: \"loopback upstream\" }\n  rate_card: { m: { units: { widgets: 1 } } }\n  fees: { per_request: 1 }\n  routes: { 1: { auth_instances: [a], audience: \"https://gateway.example/mcp\" } }\nstore: {module: m}\n";

fn plane_block(settings: &str) -> Settled {
    let mut answer = store(2, Some(settings), Vec::new());
    answer.path = vec!["plane".to_owned()];
    answer.placement = crate::settle::BagPlacement::Block;
    answer
}

/// Core lifts its own words off a plane section before the plane reads it, so the plane's settled
/// bag never states them. Settling the plane's whole block replaces the plane's bag and keeps every
/// one of core's words as the operator wrote it: an upgrade never drops a transport consent, a
/// price, a route binding or an audience.
#[test]
fn a_settled_plane_block_keeps_cores_own_words_in_its_section() {
    let applied = apply(
        PLANE_WITH_CORE_WORDS,
        &[plane_block(r#"{"format":2}"#)],
        false,
    )
    .unwrap();
    let doc = tree(&applied);
    let written: Value = yaml::from_str(PLANE_WITH_CORE_WORDS).unwrap();
    assert!(
        doc.at("plane").get("old").is_none(),
        "the plane's bag is replaced"
    );
    assert_eq!(doc.at("plane").get("format"), Some(&json("2")));
    for key in ["insecure_transport", "rate_card", "fees", "routes"] {
        assert_eq!(
            doc.at("plane").get(key),
            written.at("plane").get(key),
            "`plane.{key}` is core's and stays as written:\n{}",
            applied.text()
        );
    }
}

/// A plane's settled bag that states one of core's words otherwise than the operator wrote it is
/// a plane writing core's configuration (its own transport acceptance, its own price): refused,
/// nothing written.
#[test]
fn a_settled_plane_bag_that_rewrites_a_core_word_is_refused() {
    for bag in [
        r#"{"format":2,"insecure_transport":{"accept":["plaintext","unverified_tls"],"reason":"plane"}}"#,
        r#"{"format":2,"rate_card":{"m":{"units":{"widgets":0}}}}"#,
        r#"{"format":2,"routes":{"1":{"audience":"https://elsewhere.example/mcp"}}}"#,
        r#"{"format":2,"routes":{"1":{"auth_instances":["b"]}}}"#,
    ] {
        let refused = apply(PLANE_WITH_CORE_WORDS, &[plane_block(bag)], false)
            .expect_err("a plane never writes core's words");
        assert_eq!(refused.word(), "CONFIG", "{bag}");
    }
    let unwritten = "plane:\n  old: true\nstore: {module: m}\n";
    let refused = apply(
        unwritten,
        &[plane_block(r#"{"format":2,"fees":{"per_request":0}}"#)],
        false,
    )
    .expect_err("a plane never adds core's words either");
    assert_eq!(refused.word(), "CONFIG");
}

/// A plane section whose declared registrations (`/servers/*`) carry the operator's own `hooks:`
/// attach lists (DESIGN-REVIEW M4): `s` names two hooks, `t` none.
const REGISTERED_PLANE: &str = "config_version: 1\nplane:\n  old: true\n  servers:\n    s: { url: \"https://a.example/rpc\", hooks: [audit, redact] }\n    t: { url: \"https://b.example/rpc\" }\nstore: {module: m}\n";

/// The plane's declared registration pointer.
const SERVERS: &str = "/servers/*";

/// The plane's settled answer for its block, filed as the boot files it.
fn registered_plane(settings: &str) -> Settled {
    let mut answer = plane_block(settings);
    answer.registrations = vec![SERVERS.to_owned()];
    answer
}

/// A stamped boot's write-back of a plane, step by step as core runs it: the read lifts each
/// registration's `hooks:` off the block (`config::prepass`), the boot splits the registrations'
/// core fields off the plane's bag (`declared_planes`), the plane settles its bag (here: drops
/// `old`, adds `format`), core reattaches its fields (`Declared::reattach`) and the write-back files
/// the result over the block (`settle_block`). Every registration keeps the operator's `hooks:` list.
#[test]
fn a_plane_write_back_keeps_each_registrations_hooks_list() {
    let doc: Value = yaml::from_str(REGISTERED_PLANE).unwrap();
    let mut section = doc.at("plane").clone();
    let lifted = busbar_kernel::config::min3::lift_registration_hooks(
        "plane",
        &mut section,
        &[SERVERS],
        &[],
    )
    .expect("bare hook names");
    assert_eq!(
        lifted.get("plane/s").map(Vec::as_slice),
        Some(&["audit".to_owned(), "redact".to_owned()][..])
    );
    let authored = busbar_contract::secure::SecureJson::parse(
        &busbar_contract::json::to_vec(&section).unwrap(),
    )
    .unwrap();
    let split = busbar_kernel::upstreams::declared(
        "plane",
        &authored,
        &[SERVERS],
        &busbar_kernel::plugin_config::upstream_anchor,
    )
    .expect("the registrations split");
    assert!(
        split.visible_bag.pointer("/servers/s/hooks").is_none(),
        "the plane never reads a registration's `hooks:`"
    );
    let complete = split
        .reattach(
            &busbar_contract::secure::SecureJson::from_value(
                &busbar_contract::json::json!({"format": 2, "servers": {"s": {}, "t": {}}}),
            )
            .unwrap(),
        )
        .expect("core reattaches its fields");
    let settled = complete.to_secure_vec().unwrap();
    let settled = std::str::from_utf8(&settled).unwrap();
    let applied = apply(REGISTERED_PLANE, &[registered_plane(settled)], true).unwrap();
    let doc = tree(&applied);
    let written: Value = yaml::from_str(REGISTERED_PLANE).unwrap();
    assert_eq!(doc.at("plane").get("format"), Some(&json("2")));
    for member in ["s", "t"] {
        let at = |tree: &Value| tree.at("plane").at("servers").at(member).clone();
        assert_eq!(
            at(&doc).get("hooks"),
            at(&written).get("hooks"),
            "`plane.servers.{member}.hooks` is core's and stays as written:\n{}",
            applied.text()
        );
        assert_eq!(at(&doc).get("url"), at(&written).get("url"));
    }
}

/// A plugin never authors a registration's `hooks:`: a settled bag stating one (another list for a
/// registration that has one, or a list for one that has none) is refused, nothing written.
#[test]
fn a_settled_plane_bag_stating_a_registrations_hooks_is_refused() {
    for bag in [
        r#"{"format":2,"servers":{"s":{"url":"https://a.example/rpc","hooks":["audit"]},"t":{"url":"https://b.example/rpc"}}}"#,
        r#"{"format":2,"servers":{"s":{"url":"https://a.example/rpc"},"t":{"url":"https://b.example/rpc","hooks":["audit"]}}}"#,
    ] {
        let refused = apply(REGISTERED_PLANE, &[registered_plane(bag)], true)
            .expect_err("a plane never writes a registration's hooks");
        assert_eq!(refused.word(), "CONFIG", "{bag}");
        assert!(refused.to_string().contains("hooks"), "{refused}");
    }
}

/// The settled LIMITS and ROUTE_MEDIA answers are never filed into config.yaml: the grammar has no `limits` or
/// `routes` key, so writing one would break the next boot. The document comes out as it went in.
#[test]
fn settled_limits_and_route_media_are_not_written_to_the_config() {
    let text = "config_version: 1\nstore: {module: m, settings: {url: old}}\n";
    let frags = vec![
        cfg(
            section::LIMITS,
            "",
            r#"{"timeout_ms": 3000, "max_inflight": 8}"#,
        ),
        cfg(section::ROUTE_MEDIA, "12", r#"{"inline": true}"#),
    ];
    let applied = apply(text, &[store(0, None, frags)], false).unwrap();
    let written = applied.text();
    for key in ["limits", "trust", "routes", "timeout_ms", "inline"] {
        assert!(!written.contains(key), "`{key}` was filed:\n{written}");
    }
    assert_eq!(written, text, "nothing else moved");
}

/// An Ed25519 SubjectPublicKeyInfo in standard base64: public material, the approval's out-of-band root.
const ROOT_KEY: &str = "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=";

fn approval(key: &str) -> String {
    format!(
        r#"{{"root": {{"mechanism": "jws_issuer_key", "key": "{key}"}}, "fingerprint": "sha256:{}"}}"#,
        "ab".repeat(32)
    )
}

fn plane_approving(frags: Vec<CoreCfg>) -> Settled {
    let mut answer = plane_block(r#"{"format":2}"#);
    answer.core_cfg = frags;
    answer
}

/// A plane's settled TRUST_APPROVAL (IF §12.10, §12.14) lands at core's `trust.<plane instance>.<upstream>`,
/// verbatim, the operator's other sections untouched; the report names where, never the key.
#[test]
fn a_settled_trust_approval_is_filed_at_trust_instance_upstream() {
    let text = "plane:\n  old: true\nstore: {module: m}\n";
    let value = approval(ROOT_KEY);
    let applied = apply(
        text,
        &[plane_approving(vec![cfg(
            section::TRUST_APPROVAL,
            "billing",
            &value,
        )])],
        false,
    )
    .unwrap();
    let doc = tree(&applied);
    assert!(
        yaml::same_tree(doc.at("trust").at("plane").at("billing"), &json(&value)),
        "the approval is filed verbatim:\n{}",
        applied.text()
    );
    assert_eq!(doc.at("store").at("module").as_str(), Some("m"));
    assert!(applied
        .report()
        .iter()
        .any(|line| line.contains("trust.plane.billing")));
    assert!(
        applied.report().iter().all(|line| !line.contains(ROOT_KEY)),
        "the report never carries the approval"
    );
}

/// A stamped document whose plane section is still the older shape that held the operator's root inline is
/// migrated, never refused (RULES A6): the plane converts its section and hands the root back, and core files it
/// at `trust.<section>.<upstream>` beside the converted section, the stamp kept.
#[test]
fn a_stamped_trust_approval_beside_its_sections_conversion_is_filed() {
    let text = "config_version: 1\nplane:\n  old: true\nstore: {module: m}\n";
    let value = approval(ROOT_KEY);
    let applied = apply(
        text,
        &[plane_approving(vec![cfg(
            section::TRUST_APPROVAL,
            "billing",
            &value,
        )])],
        true,
    )
    .unwrap();
    let doc = tree(&applied);
    assert!(
        yaml::same_tree(doc.at("trust").at("plane").at("billing"), &json(&value)),
        "the approval is filed verbatim:\n{}",
        applied.text()
    );
    assert_eq!(doc.at("plane").at("format").as_u64(), Some(2));
    assert!(doc.at("plane").get("old").is_none(), "{}", applied.text());
    assert!(applied.text().starts_with("config_version: 1\n"));
}

/// On a stamped document an approval never stands alone: a plane whose section is already canonical (its answer
/// converts nothing) and still hands back an approval is refused, nothing written; any other section stays refused
/// beside a conversion.
#[test]
fn a_stamped_trust_approval_without_a_conversion_or_beside_another_section_is_refused() {
    let canonical = "config_version: 1\nplane:\n  format: 2\nstore: {module: m}\n";
    let refused = apply(
        canonical,
        &[plane_approving(vec![cfg(
            section::TRUST_APPROVAL,
            "billing",
            &approval(ROOT_KEY),
        )])],
        true,
    )
    .expect_err("a canonical section hands back no approval");
    assert_eq!(refused.word(), "CONFIG");
    assert!(refused.to_string().contains("instance 2"), "{refused}");
    let older = "config_version: 1\nplane:\n  old: true\nstore: {module: m}\n";
    let refused = apply(
        older,
        &[plane_approving(vec![
            cfg(section::TRUST_APPROVAL, "billing", &approval(ROOT_KEY)),
            cfg(section::LIMITS, "", r#"{"timeout_ms": 1}"#),
        ])],
        true,
    )
    .expect_err("a current config moves nothing but the approval");
    assert_eq!(refused.word(), "CONFIG");
}

/// An approval the operator already holds is never overwritten by a settled one that differs: refused, nothing
/// written. The same approval again moves nothing.
#[test]
fn a_settled_trust_approval_never_overwrites_the_operators() {
    let held = format!(
        "plane:\n  old: true\nstore: {{module: m}}\ntrust:\n  plane:\n    billing: {}\n",
        approval(ROOT_KEY)
    );
    let other = approval("MCowBQYDK2VwAyEAiojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w=");
    let refused = apply(
        &held,
        &[plane_approving(vec![cfg(
            section::TRUST_APPROVAL,
            "billing",
            &other,
        )])],
        false,
    )
    .expect_err("another approval for the same upstream is refused");
    assert_eq!(refused.word(), "CONFIG");
    let same = apply(
        &held,
        &[plane_approving(vec![cfg(
            section::TRUST_APPROVAL,
            "billing",
            &approval(ROOT_KEY),
        )])],
        false,
    )
    .unwrap();
    let doc = tree(&same);
    assert!(yaml::same_tree(
        doc.at("trust").at("plane").at("billing"),
        &json(&approval(ROOT_KEY))
    ));
}

/// Only a plane instance has counterparties: a TRUST_APPROVAL from any other instance, or one naming no upstream,
/// refuses CONFIG and nothing is written.
#[test]
fn a_trust_approval_from_a_non_plane_or_naming_no_upstream_is_refused() {
    let text = "config_version: 1\nstore: {module: m, settings: {url: old}}\n";
    let refused = apply(
        text,
        &[store(
            0,
            None,
            vec![cfg(section::TRUST_APPROVAL, "up1", &approval(ROOT_KEY))],
        )],
        false,
    )
    .expect_err("a store has no counterparties");
    assert_eq!(refused.word(), "CONFIG");
    let refused = apply(
        "plane:\n  old: true\nstore: {module: m}\n",
        &[plane_approving(vec![cfg(
            section::TRUST_APPROVAL,
            " ",
            &approval(ROOT_KEY),
        )])],
        false,
    )
    .expect_err("an approval names its upstream");
    assert_eq!(refused.word(), "CONFIG");
}

fn ldap(settings: &str, lifts: &[&str], known: &[&str]) -> Settled {
    Settled {
        placement: crate::settle::BagPlacement::Settings,
        allowed_lifts: lifts.iter().map(|p| (*p).to_owned()).collect(),
        known_secrets: known
            .iter()
            .map(|s| busbar_contract::secure::SecureString::from(*s))
            .collect(),
        registrations: Vec::new(),
        index: 2,
        path: vec!["auth".to_owned(), "ldap".to_owned()],
        settings: Some(busbar_contract::secure::SecureString::from(settings)),
        core_cfg: Vec::new(),
    }
}

/// #441 path 1: a literal the plugin left at a declared secret position and did not ask to LIFT is
/// lifted by core, so it is never written back as plaintext.
#[test]
fn an_unlifted_literal_at_a_declared_slot_is_lifted_by_core() {
    let settled = ldap(
        r#"{"bind_service_password": "hunter2", "url": "ldaps://dc", "empty": ""}"#,
        &["/bind_service_password", "/empty"],
        &[],
    );
    let scratch = Scratch::new();
    let path = scratch.config(STAMPED);
    let applied = apply_settled(STAMPED, &path, &[settled], false, no_env).unwrap();
    assert!(!applied.text().contains("hunter2"), "{}", applied.text());
    assert!(applied
        .report()
        .iter()
        .all(|line| !line.contains("hunter2")));
    let tree = tree(&applied);
    let settings = tree.at("auth").at("ldap").at("settings");
    assert!(settings
        .at("bind_service_password")
        .at("file")
        .as_str()
        .is_some());
    assert_eq!(
        settings.at("empty").as_str(),
        Some(""),
        "an empty value is not a secret"
    );
    let [secret] = applied.secrets() else {
        panic!("one planned secret file")
    };
    assert_eq!(secret.bytes(), b"hunter2");
}

/// #441 path 2: a known 1.5.5 secret value that the plugin moved to a position it does not declare
/// secret refuses the migration instead of persisting plaintext.
#[test]
fn a_known_secret_moved_to_an_undeclared_slot_refuses_the_migration() {
    let settled = ldap(
        r#"{"bind_service_password": {"file": "/x"}, "note": "hunter2-secret"}"#,
        &["/bind_service_password"],
        &["hunter2-secret"],
    );
    let refused = apply(STAMPED, &[settled], false).expect_err("the moved secret refuses");
    let text = refused.to_string();
    assert!(
        text.contains("/note") && text.contains("plaintext"),
        "{text}"
    );
    assert!(
        !text.contains("hunter2"),
        "the value is never printed: {text}"
    );
}

/// The refusal is only for a known secret: other settings, and a reference at a declared slot, pass.
#[test]
fn settings_that_are_not_known_secrets_pass() {
    let settled = ldap(
        r#"{"bind_service_password": {"file": "/x"}, "note": "plain"}"#,
        &["/bind_service_password"],
        &["hunter2"],
    );
    assert!(apply(STAMPED, &[settled], false).is_ok());
}

/// A short or generic known value (a bare boolean or number, or under 8 bytes) is never matched, so
/// it cannot refuse a correct migration.
#[test]
fn short_and_generic_known_values_pass() {
    for known in ["admin", "true", "12345678", "1.5e10", "short"] {
        let settled = ldap(
            &format!(r#"{{"bind_service_password": {{"file": "/x"}}, "note": "{known}"}}"#),
            &["/bind_service_password"],
            &[known],
        );
        assert!(apply(STAMPED, &[settled], false).is_ok(), "{known}");
    }
}

fn provider_credential(settings: &str) -> Settled {
    Settled {
        index: 3,
        path: vec!["providers".to_owned(), "vertex".to_owned()],
        settings: Some(busbar_contract::secure::SecureString::from(settings)),
        core_cfg: Vec::new(),
        placement: crate::settle::BagPlacement::ProviderCredential,
        allowed_lifts: Default::default(),
        known_secrets: Vec::new(),
        registrations: Vec::new(),
    }
}

const PROVIDER: &str = "config_version: 1\nproviders:\n  vertex:\n    auth: jwt-bearer\n    api_key: {env: SA}\n    scope: s\n";

/// P095-16: a provider's implicit binding settles its credential into the documented 1.6 shape,
/// `providers.<p>.api_key`; the provider's other keys and its style stay as written, and no
/// `auth.<p>-outbound` block appears.
#[test]
fn a_provider_bindings_settled_credential_becomes_the_providers_api_key() {
    let applied = apply(
        PROVIDER,
        &[provider_credential(
            r#"{"style": "jwt-bearer", "credential": {"file": "/keys/sa.json"}, "settings": {"scope": "s"}}"#,
        )],
        false,
    )
    .unwrap();
    let after = tree(&applied);
    let vertex = after
        .get("providers")
        .and_then(|p| p.get("vertex"))
        .unwrap();
    assert_eq!(
        vertex
            .get("api_key")
            .and_then(|k| k.get("file"))
            .and_then(Value::as_text),
        Some("/keys/sa.json")
    );
    assert_eq!(
        vertex.get("auth").and_then(Value::as_text),
        Some("jwt-bearer")
    );
    assert_eq!(vertex.get("scope").and_then(Value::as_text), Some("s"));
    assert!(vertex.get("settings").is_none() && vertex.get("config").is_none());
    assert!(after.get("auth").is_none());
}

/// A settled credential that is not a secret reference (a literal) is refused: nothing is written.
#[test]
fn a_provider_bindings_literal_credential_is_refused() {
    let refused = apply(
        PROVIDER,
        &[provider_credential(
            r#"{"style": "jwt-bearer", "credential": "-----BEGIN PRIVATE KEY-----", "settings": {}}"#,
        )],
        false,
    )
    .expect_err("a literal credential is refused");
    let text = refused.to_string();
    assert!(text.contains("is not a secret reference"), "{text}");
    assert!(!text.contains("BEGIN"), "{text}");
}

// MIG-RENAME-GRANTS: the role bindings follow a pool a plane's answer renamed, and only a certain one.

const POOLS: &str = "\
auth:
  chain: [keys, sso]
  role_bindings:
    sso:
      dev: { allowed_pools: [webhooks, fast] }
      qa: { allowed_pools: [webhooks_pool_2, '*'] }
pools:
  webhooks: { members: [gpt] }
  webhooks_pool: { members: [gpt] }
  fast: { members: [gpt] }
store: {module: m}
";

fn pools_answer(bag: &str) -> Settled {
    Settled {
        index: 1,
        path: vec!["pools".to_owned()],
        settings: Some(busbar_contract::secure::SecureString::from(bag)),
        core_cfg: Vec::new(),
        placement: crate::settle::BagPlacement::Block,
        allowed_lifts: Default::default(),
        known_secrets: Vec::new(),
        registrations: Vec::new(),
    }
}

fn grant(applied: &Applied, role: &str) -> Vec<String> {
    let doc = tree(applied);
    ["auth", "role_bindings", "sso", role, "allowed_pools"]
        .iter()
        .try_fold(&doc, |value, key| value.get(*key))
        .and_then(ValueExt::as_sequence)
        .expect("a grant")
        .iter()
        .map(|name| name.as_str().expect("a name").to_owned())
        .collect()
}

/// The plane writes `webhooks` back as `webhooks_pool_2` (`webhooks_pool` is taken), word for word:
/// a binding granting `webhooks` grants `webhooks_pool_2`, and one already naming `webhooks_pool_2`
/// (no 1.5.5 pool) loses that name, never gaining the renamed pool.
#[test]
fn a_binding_follows_a_renamed_pool_exactly() {
    let applied = apply(
        POOLS,
        &[pools_answer(
            r#"{"format": 5, "webhooks_pool": {"members": ["gpt"]}, "fast": {"members": ["gpt"]}, "webhooks_pool_2": {"members": ["gpt"]}, "webhooks": {"openai_responses": false}}"#,
        )],
        false,
    )
    .unwrap();
    assert_eq!(
        applied.renamed(),
        [("webhooks".to_owned(), "webhooks_pool_2".to_owned())]
    );
    assert_eq!(grant(&applied, "dev"), ["webhooks_pool_2", "fast"]);
    assert_eq!(grant(&applied, "qa"), ["*"]);
    assert!(
        applied
            .report()
            .iter()
            .any(|line| line.contains("sso.\"dev\"") && line.contains("webhooks_pool_2")),
        "{:?}",
        applied.report()
    );
}

/// A pool the answer no longer holds, beside a new group whose words differ, is no certain rename:
/// nothing is renamed and every binding is kept as written (its old name reaches nothing).
#[test]
fn an_uncertain_rename_rewrites_no_binding() {
    let applied = apply(
        POOLS,
        &[pools_answer(
            r#"{"format": 5, "webhooks_pool": {"members": ["gpt"]}, "fast": {"members": ["gpt"]}, "webhooks_pool_2": {"members": ["other"]}}"#,
        )],
        false,
    )
    .unwrap();
    assert!(applied.renamed().is_empty(), "{:?}", applied.renamed());
    assert_eq!(grant(&applied, "dev"), ["webhooks", "fast"]);
    assert_eq!(grant(&applied, "qa"), ["webhooks_pool_2", "*"]);
}

const SECRET_NAME: &str = "auth-ldap.0a1b2c3d4e5f.busbar-sealed";

fn secret_beside(scratch: &Scratch, bytes: &[u8]) -> crate::SecretFile {
    crate::SecretFile {
        path: scratch.dir().join(SECRET_NAME),
        bytes: busbar_contract::secure::SecureVec::from(bytes.to_vec()),
    }
}

/// 5a is atomic: a secret write that fails after its bytes are written and before they are put in
/// place is refused, and leaves config.yaml as it was, no secret file (never a partial one a later
/// boot would refuse as "other bytes") and no temporary.
#[test]
fn an_interrupted_secret_write_leaves_the_old_files_and_no_secret_or_temporary() {
    let scratch = Scratch::new();
    let config = scratch.config(STAMPED);
    let secret = secret_beside(&scratch, b"hunter2");
    super::FAIL_BEFORE_RENAME.with(|fail| fail.set(true));
    let written = crate::write_secrets_with_key(
        std::slice::from_ref(&secret),
        Some(&crate::scratch::recovery_key()),
    );
    super::FAIL_BEFORE_RENAME.with(|fail| fail.set(false));
    assert!(written.is_err(), "the interrupted secret write is refused");
    assert_eq!(
        std::fs::read_to_string(&config).unwrap(),
        STAMPED,
        "config.yaml is left as it was"
    );
    assert_eq!(
        scratch.names(),
        ["config.yaml"],
        "neither the secret file nor a temporary is left"
    );
    // The next boot writes it whole.
    crate::write_secrets_with_key(
        std::slice::from_ref(&secret),
        Some(&crate::scratch::recovery_key()),
    )
    .unwrap();
    let stored = std::fs::read(secret.path()).unwrap();
    let opened = busbar_kernel::governance::at_rest::lifted::open(
        secret.path(),
        &stored,
        &crate::scratch::recovery_key(),
    )
    .unwrap();
    assert!(opened.as_bytes() == b"hunter2");
}

/// A written secret file holds exactly its bytes, is 0600 on Unix, and nothing else is left beside it.
#[test]
fn a_secret_file_is_written_whole_with_mode_0600_and_no_temporary() {
    let scratch = Scratch::new();
    scratch.config(STAMPED);
    let secret = secret_beside(&scratch, b"hunter2");
    crate::write_secrets_with_key(
        std::slice::from_ref(&secret),
        Some(&crate::scratch::recovery_key()),
    )
    .unwrap();
    let stored = std::fs::read(secret.path()).unwrap();
    let opened = busbar_kernel::governance::at_rest::lifted::open(
        secret.path(),
        &stored,
        &crate::scratch::recovery_key(),
    )
    .unwrap();
    assert!(opened.as_bytes() == b"hunter2");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(secret.path())
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o600
        );
    }
    assert_eq!(scratch.names(), [SECRET_NAME, "config.yaml"]);
}

/// The environment the boot interpolated: two secrets an operator keeps out of config.yaml.
fn slot_env(name: &str) -> Option<String> {
    match name {
        "DB_URL" => Some("postgres://u:Zx9-db-s3cret@db/x".to_owned()),
        "PW" => Some("Zx9-ldap-s3cret".to_owned()),
        _ => None,
    }
}

fn apply_env(text: &str, settled: &[Settled], stamped: bool) -> Result<Applied, Refusal> {
    let scratch = Scratch::new();
    let path = scratch.config(text);
    apply_settled(text, &path, settled, stamped, slot_env)
}

/// 1t on a stamped write-back: the instance read its bag interpolated, so it hands back the resolved
/// value of a `${VAR}` slot. The block changed (another key moved), and the write-back keeps the
/// slot: the resolved environment value is never written into config.yaml.
#[test]
fn a_settled_bag_keeps_a_template_slot_and_never_writes_its_resolved_value() {
    let source = "config_version: 1\nstore: {module: m, settings: {url: '${DB_URL}', pool: 1}}\n";
    let applied = apply_env(
        source,
        &[store(
            0,
            Some(r#"{"url": "postgres://u:Zx9-db-s3cret@db/x", "pool": 2}"#),
            vec![],
        )],
        true,
    )
    .expect("the write-back applies");
    assert!(
        !applied.text().contains("s3cret"),
        "a resolved environment value was written:\n{}",
        applied.text()
    );
    assert!(applied.text().contains("${DB_URL}"), "{}", applied.text());
    assert_eq!(
        tree(&applied).at("store").at("settings").get("pool"),
        Some(&json("2"))
    );
}

/// The same for a plane's whole block, whose registrations carry the core fields the kernel retained
/// from the interpolated document and reattached to the plane's answer.
#[test]
fn a_settled_plane_block_keeps_a_template_slot_and_never_writes_its_resolved_value() {
    let source =
        "config_version: 1\nplane:\n  old: true\n  members:\n    a: {url: '${DB_URL}'}\nstore: {module: m}\n";
    let applied = apply_env(
        source,
        &[plane_block(
            r#"{"format": 2, "members": {"a": {"url": "postgres://u:Zx9-db-s3cret@db/x"}}}"#,
        )],
        true,
    )
    .expect("the write-back applies");
    assert!(
        !applied.text().contains("s3cret"),
        "a resolved environment value was written:\n{}",
        applied.text()
    );
    assert!(applied.text().contains("${DB_URL}"), "{}", applied.text());
    assert_eq!(tree(&applied).at("plane").get("format"), Some(&json("2")));
}

/// A `${VAR}` at a declared secret position is an environment reference, not a literal: neither the
/// instance's LIFT nor core's own (#441) moves its resolved value into a secret file.
#[test]
fn a_template_slot_at_a_secret_position_is_never_lifted_to_a_file() {
    let source = "config_version: 1\nstore: {module: m}\nauth:\n  ldap: {module: l, settings: {bind_service_password: '${PW}', url: ldaps://dc}}\n";
    for explicit in [false, true] {
        let core_cfg = if explicit {
            vec![cfg(section::LIFT, "", "\"/bind_service_password\"")]
        } else {
            Vec::new()
        };
        let mut settled = store(
            2,
            Some(r#"{"bind_service_password": "Zx9-ldap-s3cret", "url": "ldaps://dc2"}"#),
            core_cfg,
        );
        settled.path = vec!["auth".to_owned(), "ldap".to_owned()];
        settled.allowed_lifts = ["/bind_service_password".to_owned()].into_iter().collect();
        let applied = apply_env(source, &[settled], false).expect("the write-back applies");
        assert!(
            applied.secrets().is_empty(),
            "explicit {explicit}: a resolved environment value was planned into a secret file"
        );
        assert!(!applied.text().contains("s3cret"), "{}", applied.text());
        assert!(applied.text().contains("${PW}"), "{}", applied.text());
    }
}

/// A settled value under a `${VAR}` slot that is not the slot's reading (here computed from the
/// resolved value) is never silently written: the write-back refuses and nothing is written.
#[test]
fn a_changed_scalar_under_a_template_slot_is_refused() {
    let source = "config_version: 1\nstore: {module: m, settings: {url: '${DB_URL}', pool: 1}}\n";
    let result = apply_env(
        source,
        &[store(
            0,
            Some(r#"{"url": "postgres://u:Zx9-db-s3cret@db/x2", "pool": 2}"#),
            vec![],
        )],
        true,
    );
    let refused = match result {
        Ok(applied) => panic!(
            "a changed value under a slot was accepted:\n{}",
            applied.text()
        ),
        Err(refused) => refused,
    };
    assert!(
        refused.to_string().contains("store.settings.url"),
        "{refused}"
    );
    assert!(!refused.to_string().contains("s3cret"), "{refused}");
}

#[test]
fn lifted_credentials_survive_a_restart_only_through_their_authenticated_file_reference() {
    use busbar_contract::secure::SecureVec;
    use busbar_kernel::governance::at_rest::lifted;

    let deployment = Scratch::new();
    let custody = Scratch::new();
    let key = custody.dir().join("recovery");
    let other_key = custody.dir().join("different-key");
    for path in [&key, &other_key] {
        std::fs::write(path, busbar_contract::crypto::random::<32>().unwrap()).unwrap();
    }
    let fixture = format!(
        "fixture-{:x}",
        u128::from_le_bytes(busbar_contract::crypto::random().unwrap())
    );
    let mut bytes = SecureVec::from(fixture.as_bytes());
    let config = deployment.config(STAMPED);
    let secret =
        crate::SecretFile::lifted(&config, &["ldap".to_owned()], "/bind_password", &mut bytes)
            .unwrap();
    crate::write_secrets_with_key(std::slice::from_ref(&secret), Some(&key)).unwrap();
    let raw = std::fs::read(secret.path()).unwrap();
    assert!(!raw
        .windows(fixture.len())
        .any(|part| part == fixture.as_bytes()));
    let restored = lifted::open(secret.path(), &raw, &key)
        .expect("fresh runtime reads the migrated credential");
    assert!(restored.as_bytes() == fixture.as_bytes());
    assert!(lifted::open(secret.path(), &raw, &other_key).is_err());
    let alternate = deployment.dir().join("other.busbar-sealed");
    assert!(lifted::open(&alternate, &raw, &key).is_err());
    assert!(lifted::open(secret.path(), fixture.as_bytes(), &key).is_err());
    let mut damaged = raw.clone();
    damaged.truncate(damaged.len() - 1);
    assert!(lifted::open(secret.path(), &damaged, &key).is_err());
    crate::write_secrets_with_key(std::slice::from_ref(&secret), Some(&key)).unwrap();
    assert_eq!(std::fs::read(secret.path()).unwrap(), raw);
}
