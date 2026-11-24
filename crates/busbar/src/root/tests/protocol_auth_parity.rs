// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A keyed provider entry that states no `auth:` binds EXACTLY as it did before the outbound presentation moved
//! out of core (E01 phase 2, PM 08:50 non-negotiable): the binding (style word + settings) core now builds from
//! the serving plane's stated D_PROTOCOL_AUTH item equals the one core built from the plane's former
//! D_DIALECT_AUTH row, for every entry of the shipped `providers.yaml`, of every 1.5.5 upgrade-corpus catalog
//! (`crates/busbar-migrate/corpus/1.5.5/*/providers.yaml`) and for every keyed provider of every 1.5.5
//! upgrade-corpus `config.yaml`.
//!
//! Expected data: [`FORMER_ROWS`] is what the llm, decisions and streaming planes stated as D_DIALECT_AUTH
//! before the move (plane heads llm 0268a4c, decisions 580aefa, streaming 205deb1), and [`former_binding`] is
//! core's former row-to-binding rule (`outbound_styles::dialect_binding`, deleted from core), kept here only as
//! the oracle. [`STATED`] is what each plane states now (the plane-side spec); the linked half checks every
//! linked plane image states exactly that. The binding under test runs through core's real binder
//! (`auth_bindings::bind_providers`). For the request-signing style the settings move the host rule into the
//! settings the signer reads (`region_after`, `region_default`), so the comparison is of what the signer
//! signs with: [`signer_region`] is the signer's documented rule over those settings.

use busbar_contract::json::{self, JsonContainerTrait as _, JsonValueTrait as _};
use busbar_contract::yaml::{Value as Yaml, ValueExt as _};
use busbar_kernel::auth_bindings::{
    bind_providers, MemberView, ProtocolAuth, ProviderAuth, ProviderPlan, ProviderView,
};

/// One former D_DIALECT_AUTH row.
enum Former {
    Header {
        key: Option<&'static str>,
        own: Option<&'static str>,
        passthrough: Option<&'static str>,
        families: &'static [(&'static str, &'static str, bool)],
    },
    Sign {
        service: &'static str,
        region_after: &'static [&'static str],
        region_default: &'static str,
    },
}

const BEARER_ROW: Former = Former::Header {
    key: None,
    own: None,
    passthrough: None,
    families: &[],
};

const SIGN_ROW: Former = Former::Sign {
    service: "bedrock",
    region_after: &[
        "bedrock-runtime",
        "bedrock-runtime-fips",
        "bedrock",
        "bedrock-fips",
    ],
    region_default: "us-east-1",
};

/// The planes' former rows, by protocol word.
const FORMER_ROWS: &[(&str, Former)] = &[
    // llm
    (
        "anthropic",
        Former::Header {
            key: Some("x-api-key"),
            own: Some("x-api-key"),
            passthrough: None,
            families: &[("sk-ant-api", "x-api-key", true), ("sk-ant-oat", "", false)],
        },
    ),
    ("openai", BEARER_ROW),
    (
        "gemini",
        Former::Header {
            key: Some("x-goog-api-key"),
            own: Some("x-goog-api-key"),
            passthrough: Some("x-goog-api-key"),
            families: &[],
        },
    ),
    ("bedrock", SIGN_ROW),
    ("responses", BEARER_ROW),
    ("cohere", BEARER_ROW),
    ("bedrock-invoke", SIGN_ROW),
    // decisions
    ("jev", BEARER_ROW),
    ("nanojev", BEARER_ROW),
    (
        "gemini-decisions",
        Former::Header {
            key: Some("x-goog-api-key"),
            own: None,
            passthrough: None,
            families: &[],
        },
    ),
    ("openai-decisions", BEARER_ROW),
    // streaming
    ("openai_realtime", BEARER_ROW),
    (
        "gemini_live",
        Former::Header {
            key: Some("x-goog-api-key"),
            own: None,
            passthrough: None,
            families: &[],
        },
    ),
];

const SIGN_STATED: &str = r#"{"service":"bedrock","region_after":["bedrock-runtime","bedrock-runtime-fips","bedrock","bedrock-fips"],"region_default":"us-east-1"}"#;

/// What each plane states now (D_PROTOCOL_AUTH): word, style, settings.
const STATED: &[(&str, &str, &str)] = &[
    (
        "anthropic",
        "api-key",
        r#"{"header":"x-api-key","own":{"header":"x-api-key"},"passthrough":{},"families":[{"prefix":"sk-ant-api","header":"x-api-key","trim_start":true},{"prefix":"sk-ant-oat"}],"protocol":"anthropic"}"#,
    ),
    (
        "openai",
        "bearer",
        r#"{"own":{},"passthrough":{},"families":[],"protocol":"openai"}"#,
    ),
    (
        "gemini",
        "api-key",
        r#"{"header":"x-goog-api-key","own":{"header":"x-goog-api-key"},"passthrough":{"header":"x-goog-api-key"},"families":[],"protocol":"gemini"}"#,
    ),
    ("bedrock", "sigv4", SIGN_STATED),
    (
        "responses",
        "bearer",
        r#"{"own":{},"passthrough":{},"families":[],"protocol":"responses"}"#,
    ),
    (
        "cohere",
        "bearer",
        r#"{"own":{},"passthrough":{},"families":[],"protocol":"cohere"}"#,
    ),
    ("bedrock-invoke", "sigv4", SIGN_STATED),
    (
        "jev",
        "bearer",
        r#"{"own":{},"passthrough":{},"families":[],"protocol":"jev"}"#,
    ),
    (
        "nanojev",
        "bearer",
        r#"{"own":{},"passthrough":{},"families":[],"protocol":"nanojev"}"#,
    ),
    (
        "gemini-decisions",
        "api-key",
        r#"{"header":"x-goog-api-key","own":{},"passthrough":{},"families":[],"protocol":"gemini-decisions"}"#,
    ),
    (
        "openai-decisions",
        "bearer",
        r#"{"own":{},"passthrough":{},"families":[],"protocol":"openai-decisions"}"#,
    ),
    (
        "openai_realtime",
        "bearer",
        r#"{"own":{},"passthrough":{},"families":[],"protocol":"openai_realtime"}"#,
    ),
    (
        "gemini_live",
        "api-key",
        r#"{"header":"x-goog-api-key","own":{},"passthrough":{},"families":[],"protocol":"gemini_live"}"#,
    ),
];

fn quote(s: &str) -> String {
    json::to_string(s).expect("a string encodes")
}

fn header_object(header: Option<&str>) -> String {
    header.map_or_else(
        || "{}".to_owned(),
        |h| format!("{{\"header\":{}}}", quote(h)),
    )
}

/// The region the former rule derived for `host`: the label after the first label equal to one of `after`,
/// else `default` with core's former unread text.
fn former_region(host: &str, after: &[&str], default: &str) -> (String, Option<String>) {
    let labels: Vec<&str> = host.split('.').collect();
    let found = labels
        .iter()
        .position(|l| after.contains(l))
        .and_then(|i| labels.get(i + 1))
        .filter(|l| !l.is_empty());
    match found {
        Some(region) => ((*region).to_owned(), None),
        None => (
            default.to_owned(),
            Some(format!(
                "could not derive the signing region from the provider host '{host}'; signing with the default \
                 region '{default}' (use a host whose label after one of {} is the region)",
                after.join(", ")
            )),
        ),
    }
}

/// What the former binding meant: a style word and either exact settings text or a signing scope.
#[derive(Debug, PartialEq, Eq)]
enum Meant {
    Settings(String, String),
    Signs {
        style: String,
        service: String,
        region: String,
        unread: Option<String>,
    },
}

/// Core's former row-to-binding rule (the oracle). `d` = the attempt's protocol word.
fn former_binding(row: &Former, d: &str, host: &str) -> Meant {
    match row {
        Former::Header {
            key,
            own,
            passthrough,
            families,
        } => {
            let mut entries = Vec::new();
            if let Some(k) = key {
                entries.push(format!("\"header\":{}", quote(k)));
            }
            entries.push(format!("\"own\":{}", header_object(*own)));
            entries.push(format!("\"passthrough\":{}", header_object(*passthrough)));
            let items: Vec<String> = families
                .iter()
                .map(|(prefix, header, trim)| {
                    let mut e = vec![format!("\"prefix\":{}", quote(prefix))];
                    if !header.is_empty() {
                        e.push(format!("\"header\":{}", quote(header)));
                    }
                    if *trim {
                        e.push("\"trim_start\":true".to_owned());
                    }
                    format!("{{{}}}", e.join(","))
                })
                .collect();
            entries.push(format!("\"families\":[{}]", items.join(",")));
            entries.push(format!("\"protocol\":{}", quote(d)));
            let style = if key.is_some() { "api-key" } else { "bearer" };
            Meant::Settings(style.to_owned(), format!("{{{}}}", entries.join(",")))
        }
        Former::Sign {
            service,
            region_after,
            region_default,
        } => {
            let (region, unread) = former_region(host, region_after, region_default);
            Meant::Signs {
                style: "sigv4".to_owned(),
                service: (*service).to_owned(),
                region,
                unread,
            }
        }
    }
}

/// The signer's documented rule over a binding's settings (auth-sigv4, `region_after` / `region_default`):
/// `region` if set; else the label after the first host label equal to one of `region_after`, else
/// `region_default` with the unread text.
fn signer_region(settings: &json::Value, host: &str) -> (String, Option<String>) {
    if let Some(region) = settings.get("region").and_then(|r| r.as_str()) {
        return (region.to_owned(), None);
    }
    let after: Vec<&str> = settings
        .get("region_after")
        .and_then(|a| a.as_array())
        .map(|a| a.iter().filter_map(|l| l.as_str()).collect())
        .unwrap_or_default();
    let default = settings
        .get("region_default")
        .and_then(|d| d.as_str())
        .unwrap_or_default();
    former_region(host, &after, default)
}

/// What the binding under test means, read the way its auth image reads it.
fn meant_now(style: &str, settings: &str, host: &str) -> Meant {
    let value = json::parse_value(settings.as_bytes()).expect("stated settings are JSON");
    if value.get("service").is_some() {
        let (region, unread) = signer_region(&value, host);
        Meant::Signs {
            style: style.to_owned(),
            service: value
                .get("service")
                .and_then(|s| s.as_str())
                .unwrap_or_default()
                .to_owned(),
            region,
            unread,
        }
    } else {
        Meant::Settings(style.to_owned(), settings.to_owned())
    }
}

fn stated_rows() -> Vec<ProtocolAuth> {
    STATED
        .iter()
        .map(|(word, style, settings)| ProtocolAuth {
            word: (*word).into(),
            style: (*style).into(),
            settings: busbar_contract::config::outbound_styles::Settings::Stated(
                (*settings).into(),
            ),
        })
        .collect()
}

/// The binding core builds now for one keyed provider with no `auth:`, through the real binder: `Ok((style,
/// settings))`, or the refusal.
fn bound_now(
    rows: &[(&str, Vec<ProtocolAuth>)],
    protocol: &str,
    wire_format: Option<&str>,
    base_url: &str,
) -> Result<(String, String), Vec<String>> {
    let styles: Vec<(&str, Vec<&str>)> = vec![(
        "auth-image",
        STATED.iter().map(|(_, style, _)| *style).collect(),
    )];
    let providers = [ProviderView {
        name: "p",
        protocol,
        base_url: Some(base_url),
        auth: ProviderAuth::None,
        has_api_key: true,
        token_url: None,
        scope: None,
        subject: None,
    }];
    let members = [MemberView {
        member: "m",
        plane: "plane",
        image: "plane-image",
        provider: "p",
        wire_format,
    }];
    let got = bind_providers(&ProviderPlan {
        members: &members,
        providers: &providers,
        rows,
        styles: &styles,
        operator: &[],
    })?;
    assert_eq!(got.implicit.len(), 1, "one keyed provider, one binding");
    let one = &got.implicit[0];
    Ok((one.style.to_string(), one.settings.to_json()))
}

/// One provider entry's parity: the former binding (or the former refusal when no row served the word) equals
/// the one core builds now. Returns whether a binding was compared.
fn assert_parity(
    rows: &[(&str, Vec<ProtocolAuth>)],
    at: &str,
    protocol: &str,
    wire_format: Option<&str>,
    base_url: &str,
) -> bool {
    let d = wire_format.unwrap_or(protocol);
    let host = busbar_contract::net::url_host(base_url).unwrap_or_default();
    let former = FORMER_ROWS
        .iter()
        .find(|(w, _)| *w == d)
        .or_else(|| FORMER_ROWS.iter().find(|(w, _)| *w == protocol))
        .map(|(_, row)| former_binding(row, d, &host));
    let now = bound_now(rows, protocol, wire_format, base_url);
    match (former, now) {
        (Some(former), Ok((style, settings))) => {
            assert_eq!(
                meant_now(&style, &settings, &host),
                former,
                "{at}: the binding of a keyed entry with no `auth:` changed (protocol {d}, host {host})"
            );
            true
        }
        (None, Err(refused)) => {
            assert!(
                refused.iter().any(|r| r.contains("states no `auth:`")),
                "{at}: {refused:?}"
            );
            false
        }
        (former, now) => panic!("{at}: protocol {d}: former {former:?}, now {now:?}"),
    }
}

fn read_yaml(path: &std::path::Path) -> Yaml {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    busbar_contract::yaml::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn text<'v>(entry: &'v Yaml, key: &str) -> Option<&'v str> {
    entry.get(key).and_then(Yaml::as_str)
}

fn base_url_of(entry: &Yaml) -> Option<&str> {
    text(entry, "base_url").or_else(|| text(entry, "url"))
}

fn repo() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn corpus_cases() -> Vec<std::path::PathBuf> {
    let root = repo().join("crates/busbar-migrate/corpus/1.5.5");
    let mut cases: Vec<_> = std::fs::read_dir(&root)
        .unwrap_or_else(|e| panic!("{}: {e}", root.display()))
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.is_dir())
        .collect();
    cases.sort();
    cases
}

/// Every catalog entry, keyed by the operator and stating no `auth:`, binds as before: the shipped catalog and
/// every 1.5.5 corpus catalog.
#[test]
fn every_catalog_entry_keyed_without_auth_binds_as_before() {
    let stated = stated_rows();
    let rows = vec![("plane-image", stated)];
    let mut catalogs = vec![repo().join("providers.yaml")];
    catalogs.extend(
        corpus_cases()
            .into_iter()
            .map(|case| case.join("providers.yaml"))
            .filter(|path| path.is_file()),
    );
    let (mut entries, mut compared, mut names) =
        (0_usize, 0_usize, std::collections::BTreeSet::new());
    for catalog in &catalogs {
        let document = read_yaml(catalog);
        let Some(map) = document.as_mapping() else {
            continue;
        };
        for (name, entry) in map.iter() {
            let (Some(name), Some(protocol)) = (name.as_str(), text(entry, "protocol")) else {
                continue;
            };
            entries += 1;
            names.insert(name.to_owned());
            // An entry stating its own `auth:` binds that (unchanged path, not this move's).
            if entry.get("auth").is_some() {
                continue;
            }
            let base_url = base_url_of(entry).unwrap_or_default();
            let at = format!("{}: {name}", catalog.display());
            compared += usize::from(assert_parity(&rows, &at, protocol, None, base_url));
        }
    }
    assert!(
        compared > 100,
        "{compared} of {entries} catalog entries ({} distinct names) compared",
        names.len()
    );
}

/// Every keyed provider of every 1.5.5 corpus config (no `auth:`), as each member reaching it serves it
/// (`protocol` / `dialect` override included), binds as before. Its protocol and destination come from the config
/// entry, else from the case's catalog.
#[test]
fn every_keyed_provider_of_every_v155_corpus_config_binds_as_before() {
    let stated = stated_rows();
    let rows = vec![("plane-image", stated)];
    let mut compared = 0_usize;
    for case in corpus_cases() {
        let config = case.join("config.yaml");
        if !config.is_file() {
            continue;
        }
        let document = read_yaml(&config);
        let catalog = case.join("providers.yaml");
        let catalog = catalog.is_file().then(|| read_yaml(&catalog));
        let Some(providers) = document.get("providers").and_then(Yaml::as_mapping) else {
            continue;
        };
        for (name, entry) in providers.iter() {
            let Some(name) = name.as_str() else { continue };
            if entry.get("api_key").is_none() || entry.get("auth").is_some() {
                continue;
            }
            let listed = catalog.as_ref().and_then(|c| c.get(name));
            let protocol =
                text(entry, "protocol").or_else(|| listed.and_then(|l| text(l, "protocol")));
            let base_url = base_url_of(entry)
                .or_else(|| listed.and_then(base_url_of))
                .unwrap_or_default();
            let Some(protocol) = protocol else { continue };
            let mut overrides: Vec<Option<&str>> = vec![None];
            if let Some(members) = document.get("models").and_then(Yaml::as_mapping) {
                for (_, member) in members.iter() {
                    if text(member, "provider") == Some(name) {
                        overrides
                            .push(text(member, "protocol").or_else(|| text(member, "dialect")));
                    }
                }
            }
            overrides.sort();
            overrides.dedup();
            for wire_format in overrides {
                let at = format!("{}: providers.{name}", config.display());
                compared += usize::from(assert_parity(&rows, &at, protocol, wire_format, base_url));
            }
        }
    }
    assert!(compared > 0, "no keyed 1.5.5 corpus provider was compared");
}

/// The request-signing settings bind as before for hosts the catalog never names: a FIPS endpoint, an
/// interface endpoint, a proxy that names no region and an IP literal.
#[test]
fn the_signing_scope_is_the_former_one_for_every_host_shape() {
    let rows = vec![("plane-image", stated_rows())];
    for url in [
        "https://bedrock-runtime.eu-west-1.amazonaws.com",
        "https://bedrock-runtime-fips.us-gov-west-1.amazonaws.com",
        "https://bedrock.ap-south-1.amazonaws.com/model",
        "https://vpce-1.bedrock-runtime.us-west-2.vpce.amazonaws.com",
        "https://proxy.example.com",
        "http://10.0.0.7:8080",
    ] {
        for word in ["bedrock", "bedrock-invoke"] {
            assert!(assert_parity(&rows, url, word, None, url));
        }
    }
}

/// Every linked plane image states, for each protocol word it serves that a former row served, exactly the
/// binding of [`STATED`]: the bundled planes implement the plane-side spec the parity above proves.
#[test]
fn every_linked_plane_states_the_spec_binding() {
    let process = crate::root::boot::images::process().expect("the process plugin resources");
    let plugins = busbar_kernel::config::PluginsCfg {
        enabled: false,
        ..Default::default()
    };
    let files = crate::root::boot::images::prepare(
        &process,
        &busbar_kernel::config::grammar::PhaseOneIn::of(&plugins),
    )
    .unwrap_or_else(|refusal| panic!("the linked images prepare: {}", refusal.0));
    let linked = crate::root::min3_provider_plan::protocol_auth(&files)
        .unwrap_or_else(|refusal| panic!("the linked images' protocol bindings decode: {refusal}"));
    for (identity, stated) in &linked {
        for one in stated {
            let Some((_, style, settings)) = STATED.iter().find(|(w, _, _)| **w == *one.word)
            else {
                continue;
            };
            assert_eq!(
                (&*one.style, one.settings.to_json().as_str()),
                (*style, *settings),
                "{identity}: its D_PROTOCOL_AUTH for `{}` is not the spec binding",
                one.word
            );
        }
    }
    // Every former word is in the spec.
    for (word, _) in FORMER_ROWS {
        assert!(STATED.iter().any(|(w, _, _)| w == word), "{word}");
    }
}
