// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! BND-OPERATOR-HOSTS (b), designer 2A-sec 20:27: a 1.5.5 portless non-web URL at a declared `fetch`
//! endpoint position gets the module's port written in at upgrade, userinfo and brackets kept, the URL
//! never logged.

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
        FetchPaths {
            words: vec!["postgres".to_owned()],
            pointers: vec!["/url".to_owned()],
        },
    ]
}

fn port(scheme: &str, port: u16) -> SchemePort {
    SchemePort {
        scheme: scheme.to_owned(),
        port,
    }
}

/// The store-postgres plugin's distribution entry (`[package.metadata.busbar.scheme-ports]`).
fn postgres_entry() -> Vec<SchemePort> {
    vec![port("postgres", 5432), port("postgresql", 5432)]
}

/// Every first-party store and directory plugin's distribution entry (store-postgres, store-mysql,
/// store-valkey, auth-ldap), as the boot hands them in. No first-party plugin states mongodb, amqp,
/// amqps or nats.
fn ports() -> Vec<SchemePort> {
    let mut ports = postgres_entry();
    ports.extend([
        port("mysql", 3306),
        port("mariadb", 3306),
        port("redis", 6379),
        port("rediss", 6379),
        port("valkey", 6379),
        port("valkeys", 6379),
        port("ldap", 389),
        port("ldaps", 636),
    ]);
    ports
}

fn upgraded(text: &str) -> (Value, Vec<String>) {
    upgraded_with(text, &ports())
}

/// `text` upgraded with `ports` the scheme ports the distribution entries state.
fn upgraded_with(text: &str, ports: &[SchemePort]) -> (Value, Vec<String>) {
    let Value::Map(mut root) = busbar_contract::yaml::from_str::<Value>(text).expect("yaml") else {
        panic!("a mapping");
    };
    let mut report = Vec::new();
    state_ports(&mut root, &declared(), ports, &mut report);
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
    // DEFAULT-PORTS (2A-move 22:38): "no data for a scheme = URL left as written + the report line".
    assert_eq!(report.len(), 1, "{report:?}");
    assert!(
        report[0].starts_with("store.settings.url: a memcached URL with no port")
            && report[0].contains("no plugin's distribution entry states"),
        "{report:?}"
    );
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
    state_ports(&mut root, &[], &ports(), &mut report);
    assert_eq!(root, before);
    assert!(report.is_empty());
}

/// BND-OPERATOR-HOSTS-B h1 (designer 2A-sec 21:46), expectation changed by PT1 MULTIHOST (doctor
/// DECIDED-UNATTENDED on 2A-sec h3 21:53, asked): 1.6 reads each host of a comma host list, so each listed host
/// with no port gets the scheme's port, per host as one host gets it, and one line names the setting. A list
/// with an entry the upgrade cannot read is still left as written and named, never half-rewritten.
#[test]
fn a_comma_host_list_is_left_as_written_and_named_never_half_rewritten() {
    for (url, upgraded_url) in [
        ("postgres://a,b/db", "postgres://a:5432,b:5432/db"),
        ("postgres://a,b:5433/db", "postgres://a:5432,b:5433/db"),
        (
            "mongodb://busbar:corpus-store-password@h1:27017,h2/app?replicaSet=rs0",
            // DEFAULT-PORTS (2A-move 22:38): no plugin's distribution entry states this scheme, so the
            // list is left as written (and named).
            "mongodb://busbar:corpus-store-password@h1:27017,h2/app?replicaSet=rs0",
        ),
        (
            "redis://cache-a,[fd00::9]",
            "redis://cache-a:6379,[fd00::9]:6379",
        ),
        ("postgres://a,,b/db", "postgres://a,,b/db"),
        ("postgres://a,b:99999/db", "postgres://a,b:99999/db"),
        ("postgres://a,[fd00::9/db", "postgres://a,[fd00::9/db"),
    ] {
        let text = format!("store:\n  module: valkey\n  settings:\n    url: \"{url}\"\n");
        let (after, report) = upgraded(&text);
        assert_eq!(
            after.at("store").at("settings").at("url").as_str(),
            Some(upgraded_url),
            "each listed host with no port gets the port; an unreadable list is kept byte-identical"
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

/// PT1 MULTIHOST (doctor DECIDED-UNATTENDED on 2A-sec h3 21:53, asked): 1.5.5's postgres store dialled each host
/// of a comma host list, at the scheme's port when that host stated none; 1.6 reads each listed host and refuses
/// one with no port, so the upgrade writes the port after each such host. One line names the setting, never the
/// URL; a list whose every host states its port is left as written, with no line.
#[test]
fn a_comma_host_list_gets_the_scheme_port_after_each_host_that_states_none() {
    for (url, upgraded_url) in [
        ("postgres://a,b/d", "postgres://a:5432,b:5432/d"),
        ("postgres://a:1,b/d", "postgres://a:1,b:5432/d"),
        (
            "postgresql://busbar:corpus-store-password@a.internal,[fd00::9]:5433/d?sslmode=require",
            "postgresql://busbar:corpus-store-password@a.internal:5432,[fd00::9]:5433/d?sslmode=require",
        ),
    ] {
        let text = format!("store:\n  module: postgres\n  settings:\n    url: \"{url}\"\n");
        let (after, report) = upgraded(&text);
        assert_eq!(
            after.at("store").at("settings").at("url").as_str(),
            Some(upgraded_url),
            "{url}"
        );
        assert_eq!(report.len(), 1, "{url}: {report:?}");
        assert!(
            report[0].starts_with("store.settings.url: a postgres")
                && report[0].contains("URL listing more than one host")
                && report[0].contains(":5432")
                && report[0].contains("BUSBAR-3164"),
            "{report:?}"
        );
        assert!(
            !report[0].contains("://")
                && !report[0].contains(PASSWORD)
                && !report[0].contains("a.internal")
                && !report[0].contains("fd00"),
            "the URL is never printed: {report:?}"
        );
    }
    let text = "store:\n  module: postgres\n  settings:\n    url: \"postgres://a:1,b:2/d\"\n";
    let (after, report) = upgraded(text);
    assert_eq!(
        after.at("store").at("settings").at("url").as_str(),
        Some("postgres://a:1,b:2/d")
    );
    assert!(report.is_empty(), "{report:?}");
}

/// DEFAULT-PORTS (2A-move 22:38, 2A-sec approved): "Each store/ldap plugin's distribution entry states its
/// scheme and default port as migration data; the migrator reads only that, one form, no fallback table in
/// core; no data for a scheme = URL left as written + the report line." A portless postgres URL gets 5432
/// because the store-postgres entry states it; with that entry removed it is left as written and named.
#[test]
fn a_portless_postgres_url_gets_its_port_only_from_the_store_postgres_entry() {
    let text = format!(
        "store:\n  module: postgres\n  settings:\n    url: postgres://busbar:{PASSWORD}@db.internal/app\n"
    );
    let (after, report) = upgraded_with(&text, &postgres_entry());
    assert_eq!(
        after.at("store").at("settings").at("url").as_str(),
        Some(format!("postgres://busbar:{PASSWORD}@db.internal:5432/app").as_str()),
        "the store-postgres entry states the scheme's port"
    );
    assert_eq!(report.len(), 1, "{report:?}");
    assert!(
        report[0].starts_with("store.settings.url: a postgres URL with no port")
            && report[0].contains(":5432"),
        "{report:?}"
    );
    let without: Vec<SchemePort> = ports()
        .into_iter()
        .filter(|stated| !postgres_entry().contains(stated))
        .collect();
    let (after, report) = upgraded_with(&text, &without);
    assert_eq!(
        after.at("store").at("settings").at("url").as_str(),
        Some(format!("postgres://busbar:{PASSWORD}@db.internal/app").as_str()),
        "no entry states the scheme: the URL is left as written"
    );
    assert_eq!(report.len(), 1, "{report:?}");
    assert!(
        report[0].starts_with("store.settings.url: a postgres URL with no port")
            && report[0].contains("no plugin's distribution entry states")
            && report[0].contains("BUSBAR-3164"),
        "{report:?}"
    );
    assert!(
        !report[0].contains("://")
            && !report[0].contains(PASSWORD)
            && !report[0].contains("db.internal"),
        "the URL is never printed: {report:?}"
    );
}

/// DEFAULT-PORTS (2A-move 22:38): a scheme no plugin's distribution entry states (no first-party plugin
/// dials mongodb, amqp, amqps or nats) is left as written, one host or a host list, and one line names
/// the setting and the scheme, never the URL.
#[test]
fn a_scheme_no_entry_states_is_left_as_written_and_named() {
    for (url, scheme) in [
        (
            format!("mongodb://busbar:{PASSWORD}@h1.internal/app"),
            "mongodb",
        ),
        ("amqp://broker.internal/vhost".to_owned(), "amqp"),
        ("AMQPS://[fd00::9]".to_owned(), "amqps"),
        ("nats://bus.internal".to_owned(), "nats"),
        (
            format!("mongodb://busbar:{PASSWORD}@h1.internal:27017,h2.internal/app"),
            "mongodb",
        ),
    ] {
        let text = format!("store:\n  module: valkey\n  settings:\n    url: \"{url}\"\n");
        let (after, report) = upgraded(&text);
        assert_eq!(
            after.at("store").at("settings").at("url").as_str(),
            Some(url.as_str()),
            "no entry states {scheme}: left as written"
        );
        assert_eq!(report.len(), 1, "{url}: {report:?}");
        assert!(
            report[0].starts_with(&format!("store.settings.url: a {scheme} URL"))
                && report[0].contains("no plugin's distribution entry states")
                && report[0].contains("BUSBAR-3164"),
            "{report:?}"
        );
        assert!(
            !report[0].contains("://")
                && !report[0].contains(PASSWORD)
                && !report[0].contains("internal")
                && !report[0].contains("fd00"),
            "the URL is never printed: {report:?}"
        );
    }
}

/// DEFAULT-PORTS d2 (2A-sec+2A-move 23:01): "an absent table means zero rows, allowed (URLs left as written +
/// report), never refused." With no scheme port handed in, a portless URL of every first-party scheme is left
/// as written and named, one line each, the URL never printed.
#[test]
fn with_zero_scheme_port_rows_each_portless_url_is_left_as_written_and_named() {
    for (module, url, scheme) in [
        (
            "postgres",
            format!("postgres://busbar:{PASSWORD}@db.internal/app"),
            "postgres",
        ),
        ("valkey", "rediss://cache.internal".to_owned(), "rediss"),
        ("valkey", "valkey://[fd00::7]/0".to_owned(), "valkey"),
    ] {
        let text = format!("store:\n  module: {module}\n  settings:\n    url: \"{url}\"\n");
        let (after, report) = upgraded_with(&text, &[]);
        assert_eq!(
            after.at("store").at("settings").at("url").as_str(),
            Some(url.as_str()),
            "zero rows: {scheme} left as written"
        );
        assert_eq!(report.len(), 1, "{url}: {report:?}");
        assert!(
            report[0].starts_with(&format!("store.settings.url: a {scheme} URL"))
                && report[0].contains("no plugin's distribution entry states")
                && report[0].contains("BUSBAR-3164"),
            "{report:?}"
        );
        assert!(
            !report[0].contains("://")
                && !report[0].contains(PASSWORD)
                && !report[0].contains("internal")
                && !report[0].contains("fd00"),
            "the URL is never printed: {report:?}"
        );
    }
}

/// DEFAULT-PORTS (2A-move 22:38): "no fallback table in core". No source of busbar-migrate (tests aside)
/// spells a scheme the former default port table named: each port is the distribution entry's data.
#[test]
fn busbar_migrate_names_no_plugin_url_scheme() {
    const FORMER_TABLE: [&str; 14] = [
        "postgres",
        "postgresql",
        "mysql",
        "mariadb",
        "redis",
        "rediss",
        "valkey",
        "valkeys",
        "mongodb",
        "amqp",
        "amqps",
        "nats",
        "ldap",
        "ldaps",
    ];
    let mut named = Vec::new();
    let mut dirs = vec![std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src")];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).expect("busbar-migrate/src reads") {
            let path = entry.expect("a directory entry").path();
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default()
                .to_owned();
            if path.is_dir() {
                if name != "tests" {
                    dirs.push(path);
                }
                continue;
            }
            if !name.ends_with(".rs") || name.ends_with("_tests.rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("a source file reads");
            for (line, words) in text.lines().enumerate() {
                for word in words.split(|c: char| !c.is_ascii_alphanumeric()) {
                    if FORMER_TABLE
                        .iter()
                        .any(|scheme| scheme.eq_ignore_ascii_case(word))
                    {
                        named.push(format!("{}:{}: {word}", path.display(), line + 1));
                    }
                }
            }
        }
    }
    assert!(
        named.is_empty(),
        "busbar-migrate names a plugin's URL scheme; the port is its distribution entry's data:\n{}",
        named.join("\n")
    );
}

/// LIM-VALUE_MAX (`VALUE_MAX` = 2048): the longest `fetch` value the upgrade reads as an address. A
/// portless URL of exactly 2048 bytes gets its port written in; one of 2049 bytes is not read, so it is
/// left as written and no line names it. A host list of 2048 bytes gets the port after each listed host;
/// one of 2049 bytes is left as written and named as one the upgrade cannot read.
#[test]
fn a_fetch_value_of_2048_bytes_is_read_and_one_of_2049_is_not() {
    let value = |head: &str, len: usize| {
        assert!(head.len() < len, "the padding fits");
        format!("{head}{}", "a".repeat(len - head.len()))
    };
    let at = |url: &str| {
        let text = format!("store:\n  module: valkey\n  settings:\n    url: \"{url}\"\n");
        let (after, report) = upgraded(&text);
        let written = after
            .at("store")
            .at("settings")
            .at("url")
            .as_str()
            .map(str::to_owned);
        (written, report)
    };

    let one_host = value("redis://cache.internal/", 2048);
    assert_eq!(one_host.len(), 2048);
    let (written, report) = at(&one_host);
    assert_eq!(
        written,
        Some(one_host.replacen("cache.internal/", "cache.internal:6379/", 1)),
        "a 2048-byte portless URL gets the scheme's port"
    );
    assert_eq!(report.len(), 1, "{report:?}");
    assert!(report[0].contains("a redis URL with no port"), "{report:?}");

    let one_host = value("redis://cache.internal/", 2049);
    assert_eq!(one_host.len(), 2049);
    let (written, report) = at(&one_host);
    assert_eq!(
        written.as_deref(),
        Some(one_host.as_str()),
        "a 2049-byte URL is not read: left as written"
    );
    assert!(report.is_empty(), "{report:?}");

    let listed = value("redis://cache-a,cache-b/", 2048);
    assert_eq!(listed.len(), 2048);
    let (written, report) = at(&listed);
    assert_eq!(
        written,
        Some(listed.replacen("cache-a,cache-b/", "cache-a:6379,cache-b:6379/", 1)),
        "a 2048-byte host list gets the port after each listed host"
    );
    assert_eq!(report.len(), 1, "{report:?}");
    assert!(
        report[0].contains("the upgrade wrote :6379 after each listed host"),
        "{report:?}"
    );

    let listed = value("redis://cache-a,cache-b/", 2049);
    assert_eq!(listed.len(), 2049);
    let (written, report) = at(&listed);
    assert_eq!(
        written.as_deref(),
        Some(listed.as_str()),
        "a 2049-byte host list is not read: left as written"
    );
    assert_eq!(report.len(), 1, "{report:?}");
    assert!(
        report[0].contains("cannot read as a host or host:port"),
        "{report:?}"
    );
}

/// A valkey instance block with a portless URL behind `wrappers` enclosing mappings
/// (`n0:` .. `n<wrappers - 1>:`): the walk reaches the block at depth `wrappers`.
fn nested_store(wrappers: usize) -> String {
    let mut text = String::new();
    for level in 0..wrappers {
        text.push_str(&"  ".repeat(level));
        text.push_str(&format!("n{level}:\n"));
    }
    let indent = "  ".repeat(wrappers);
    text.push_str(&format!(
        "{indent}module: valkey\n{indent}settings:\n{indent}  url: redis://cache.internal\n"
    ));
    text
}

/// NESTING_MAX is 32: an instance block reached at nesting depth 32 still gets its scheme port
/// written in, and the same block one mapping deeper (depth 33) is not entered at all.
#[test]
fn an_instance_block_at_nesting_max_is_upgraded_and_one_level_deeper_is_not_entered() {
    assert_eq!(NESTING_MAX, 32);
    let (_, at_limit) = upgraded(&nested_store(NESTING_MAX));
    assert_eq!(at_limit.len(), 1, "{at_limit:?}");
    assert!(
        at_limit[0].contains(":6379") && at_limit[0].contains("BUSBAR-3164"),
        "{at_limit:?}"
    );
    let (_, over) = upgraded(&nested_store(NESTING_MAX + 1));
    assert!(
        over.is_empty(),
        "a block past NESTING_MAX is never read: {over:?}"
    );
}

/// LIM-NESTING_MAX: an instance block 32 mappings down is read, one 33 down is left as written.
#[test]
fn nesting_max_admits_n_and_refuses_n_plus_one() {
    assert_eq!(super::NESTING_MAX, 32);
    let at_depth = |wrappers: usize| {
        let mut text = String::new();
        for level in 0..wrappers {
            text.push_str(&format!("{}k:\n", "  ".repeat(level)));
        }
        let indent = "  ".repeat(wrappers);
        text.push_str(&format!(
            "{indent}module: valkey\n{indent}settings:\n{indent}  url: redis://cache.internal/0\n"
        ));
        let (after, _) = upgraded(&text);
        let mut at = &after;
        for _ in 0..wrappers {
            at = at.at("k");
        }
        at.at("settings").at("url").as_str().map(str::to_owned)
    };
    assert_eq!(
        at_depth(32).as_deref(),
        Some("redis://cache.internal:6379/0")
    );
    assert_eq!(at_depth(33).as_deref(), Some("redis://cache.internal/0"));
}

/// LIM-SCHEME_MAX: a scheme of 32 bytes is read, one of 33 is not.
#[test]
fn scheme_max_admits_n_and_refuses_n_plus_one() {
    assert_eq!(super::SCHEME_MAX, 32);
    let url = |len: usize| format!("{}://cache.internal/0", "a".repeat(len));
    let at_32 = url(32);
    let scheme = "a".repeat(32);
    assert_eq!(
        super::non_web_scheme(&at_32),
        Some((scheme.as_str(), "cache.internal/0"))
    );
    assert_eq!(super::non_web_scheme(&url(33)), None);
}

/// LIM-VALUE_MAX: a value of 2048 bytes is read as an address, one of 2049 is not.
#[test]
fn value_max_admits_n_and_refuses_n_plus_one() {
    assert_eq!(super::VALUE_MAX, 2048);
    let url = |len: usize| format!("kafka://{}", "h".repeat(len - "kafka://".len()));
    assert_eq!(url(2048).len(), 2048);
    assert!(super::portless(&url(2048), &[]).is_some());
    assert!(super::portless(&url(2049), &[]).is_none());
}
