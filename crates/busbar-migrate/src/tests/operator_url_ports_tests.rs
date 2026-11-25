// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! BND-OPERATOR-HOSTS (b), designer 2A-sec 20:27: a 1.5.5 portless non-web URL at a declared `fetch`
//! endpoint position gets the module's port written in at upgrade, userinfo and brackets kept, the URL
//! never logged.

use busbar_contract::yaml::{Value, ValueExt as _};

use super::*;

const PASSWORD: &str = "corpus-store-password";

/// A store module and an auth module, each declaring `fetch` positions (the auth one under a wildcard).
fn declared() -> Vec<FetchPaths> {
    vec![
        FetchPaths {
            words: vec!["valkey".to_owned(), "busbar-store-valkey".to_owned()],
            pointers: vec!["/url".to_owned()],
        },
        FetchPaths {
            words: vec!["ldap".to_owned()],
            pointers: vec!["/servers/*/url".to_owned(), "/web".to_owned()],
        },
    ]
}

fn upgraded(text: &str) -> (Value, Vec<String>) {
    let Value::Map(mut root) = busbar_contract::yaml::from_str::<Value>(text).expect("yaml") else {
        panic!("a mapping");
    };
    let mut report = Vec::new();
    state_ports(&mut root, &declared(), &mut report);
    (Value::Map(root), report)
}

#[test]
fn a_portless_store_url_gets_the_scheme_port_with_its_userinfo_and_brackets_kept() {
    let (after, report) = upgraded(&format!(
        "store:\n  module: valkey\n  settings:\n    url: redis://busbar:{PASSWORD}@[fd00::9]/0\n"
    ));
    assert_eq!(
        after.at("store").at("settings").at("url").as_str(),
        Some(format!("redis://busbar:{PASSWORD}@[fd00::9]:6379/0").as_str())
    );
    assert_eq!(report.len(), 1, "{report:?}");
    assert!(
        report[0].starts_with("store.settings.url: a redis URL with no port"),
        "{report:?}"
    );
    assert!(
        report[0].contains(":6379") && report[0].contains("BUSBAR-3164"),
        "{report:?}"
    );
    for line in &report {
        assert!(
            !line.contains(PASSWORD) && !line.contains("fd00") && !line.contains("redis://"),
            "the URL is never printed: {line}"
        );
    }
}

#[test]
fn a_host_name_a_query_and_any_scheme_case_are_kept_around_the_port() {
    let (after, _) = upgraded(
        "store:\n  module: busbar-store-valkey\n  settings:\n    url: REDISS://cache.internal?db=2\n",
    );
    assert_eq!(
        after.at("store").at("settings").at("url").as_str(),
        Some("REDISS://cache.internal:6379?db=2")
    );
    let (after, _) =
        upgraded("store:\n  module: valkey\n  settings:\n    url: valkey://u@cache.internal\n");
    assert_eq!(
        after.at("store").at("settings").at("url").as_str(),
        Some("valkey://u@cache.internal:6379")
    );
}

#[test]
fn every_declared_position_under_a_wildcard_is_read_inside_any_instance_section() {
    let (after, report) = upgraded(
        "identity-providers:\n  corp:\n    module: ldap\n    settings:\n      servers:\n        \
         - url: ldaps://[fd00::7]/dc=corp\n        - url: ldap://dir.internal:1389\n      \
         note: ldap://not.declared\n",
    );
    let servers = after
        .at("identity-providers")
        .at("corp")
        .at("settings")
        .at("servers");
    assert_eq!(
        servers.at(0_usize).at("url").as_str(),
        Some("ldaps://[fd00::7]:636/dc=corp")
    );
    assert_eq!(
        servers.at(1_usize).at("url").as_str(),
        Some("ldap://dir.internal:1389"),
        "a stated port is kept"
    );
    assert_eq!(
        after
            .at("identity-providers")
            .at("corp")
            .at("settings")
            .at("note")
            .as_str(),
        Some("ldap://not.declared"),
        "a position the module does not declare is not read"
    );
    assert_eq!(report.len(), 1, "{report:?}");
    assert!(
        report[0].starts_with("identity-providers.corp.settings.servers.0.url: a ldaps URL"),
        "{report:?}"
    );
}

#[test]
fn a_web_url_an_unknown_scheme_and_an_undeclared_module_are_left_as_written() {
    let text = "identity-providers:\n  corp:\n    module: ldap\n    settings:\n      \
                web: https://dir.internal/login\n  other:\n    module: oidc\n    settings:\n      \
                url: redis://cache.internal\nstore:\n  module: valkey\n  settings:\n    \
                url: memcached://cache.internal\n";
    let (after, report) = upgraded(text);
    let before = busbar_contract::yaml::from_str::<Value>(text).expect("yaml");
    assert_eq!(after, before);
    assert!(report.is_empty(), "{report:?}");
}

#[test]
fn a_templated_url_is_not_decided_and_its_position_is_named() {
    let text = "store:\n  module: valkey\n  settings:\n    url: redis://${CACHE_HOST}/0\n";
    let (after, report) = upgraded(text);
    assert_eq!(
        after.at("store").at("settings").at("url").as_str(),
        Some("redis://${CACHE_HOST}/0")
    );
    assert_eq!(report.len(), 1, "{report:?}");
    assert!(
        report[0].starts_with("store.settings.url: a redis URL written with `${VAR}`"),
        "{report:?}"
    );
    assert!(!report[0].contains("CACHE_HOST"), "{report:?}");
}

#[test]
fn nothing_declared_reads_nothing() {
    let text = "store:\n  module: valkey\n  settings:\n    url: redis://cache.internal\n";
    let Value::Map(mut root) = busbar_contract::yaml::from_str::<Value>(text).expect("yaml") else {
        panic!("a mapping");
    };
    let before = root.clone();
    let mut report = Vec::new();
    state_ports(&mut root, &[], &mut report);
    assert_eq!(root, before);
    assert!(report.is_empty());
}

/// BND-OPERATOR-HOSTS-B h1 (designer 2A-sec 21:46): a comma host list is left as written and named, never
/// half-rewritten.
#[test]
fn a_comma_host_list_is_left_as_written_and_named_never_half_rewritten() {
    for url in [
        "postgres://a,b/db",
        "postgres://a,b:5433/db",
        "mongodb://busbar:corpus-store-password@h1:27017,h2/app?replicaSet=rs0",
        "redis://cache-a,[fd00::9]",
    ] {
        let text = format!("store:\n  module: valkey\n  settings:\n    url: \"{url}\"\n");
        let (after, report) = upgraded(&text);
        assert_eq!(
            after.at("store").at("settings").at("url").as_str(),
            Some(url),
            "a comma host list is kept byte-identical"
        );
        assert_eq!(report.len(), 1, "{url}: {report:?}");
        assert!(
            report[0].starts_with("store.settings.url: a ")
                && report[0].contains("URL listing more than one host"),
            "{report:?}"
        );
        assert!(
            !report[0].contains(PASSWORD)
                && !report[0].contains("://")
                && !report[0].contains("h1"),
            "the URL is never printed: {report:?}"
        );
    }
}

#[test]
fn a_comma_in_the_userinfo_alone_is_not_a_host_list() {
    let (after, report) = upgraded(
        "store:\n  module: valkey\n  settings:\n    url: \"redis://u:p,w@cache.internal/0\"\n",
    );
    assert_eq!(
        after.at("store").at("settings").at("url").as_str(),
        Some("redis://u:p,w@cache.internal:6379/0")
    );
    assert_eq!(report.len(), 1, "{report:?}");
    assert!(report[0].contains("a redis URL with no port"), "{report:?}");
}
