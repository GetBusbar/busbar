// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Stateless top-level plane config section splitter and reserved-key vocabulary.

use serde::Deserialize as _;

/// `CORE_CFG` section constants returned by plugin `open`.
pub use crate::records::core_cfg;

/// Core-owned keys reserved inside every plane's root block (registrations may not use them: `BUSBAR-3101`).
/// A plane's member-set key is reserved dynamically from `D_GROUP_PATH` ([`declared_path_key`]).
pub const PLANE_RESERVED_WORDS: &[&str] = &[
    REGISTRATION_HOOKS_KEY,
    UPSTREAM_CREDENTIALS_KEY,
    USAGE_OBSERVATIONS_KEY,
    PLANE_ROUTES_KEY,
    PLANE_INSECURE_TRANSPORT_KEY,
    "breaker",
    "on_exhausted",
    "affinity",
    "gates",
    crate::plane_words::MEMBER_TIER_KEY,
    "repeatable",
    RESERVED_WORK_KEY,
    ENTRY_TIMEOUT_KEY,
    "rate_card",
    "fees",
    PLANE_EXPECTED_UNITS_KEY,
];

/// Top-level host keys stripped by a section split before deserializing registrations.
pub const RESERVED_SECTION_KEYS: &[&str] = PLANE_RESERVED_WORDS.split_at(3).0;

/// Core-owned per-request expected-units map (`expected_units: {<class>: <count>}`) for budget reserves and hooks.
pub const PLANE_EXPECTED_UNITS_KEY: &str = "expected_units";

/// Core-owned hook attach list key (section-wide or per registration).
pub const REGISTRATION_HOOKS_KEY: &str = "hooks";

/// Core-owned per-route settings key inside a plane block.
pub const PLANE_ROUTES_KEY: &str = "routes";

/// Core-owned insecure-transport policy key inside a plane block.
pub const PLANE_INSECURE_TRANSPORT_KEY: &str = "insecure_transport";

/// Host-only durable accounting policy, keyed by configured upstream member.
pub const USAGE_OBSERVATIONS_KEY: &str = "usage_observations";

/// Host-owned durable accounting configuration validated before exclusion from registrations.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageObservationPolicy {
    pub accounting_namespace: String,
    pub classes: Vec<String>,
    #[serde(default)]
    pub rated_subjects: Vec<String>,
    pub reserve_nanos: u64,
    #[serde(default)]
    pub ordered_revisions: bool,
}

/// Parse `usage_observations` strictly as a mapping (rejecting null or sequence shorthand).
pub fn usage_observation_policies(
    value: crate::yaml::Value,
) -> Result<std::collections::BTreeMap<String, UsageObservationPolicy>, String> {
    if !value.is_map() {
        return Err("usage_observations must be a mapping".into());
    }
    crate::yaml::from_value(value).map_err(|e| e.to_string())
}

/// Reserved `upstream_credentials` key (`own`, `passthrough`, or `connection`).
pub const UPSTREAM_CREDENTIALS_KEY: &str = "upstream_credentials";

/// Reserved `work` sub-key bounding live/retained work handles for a plane section.
pub const RESERVED_WORK_KEY: &str = "work";

/// Maximum live work handles per instance under [`RESERVED_WORK_KEY`].
pub const WORK_MAX_LIVE_KEY: &str = "max_live";

/// Settled work handle retention in seconds under [`RESERVED_WORK_KEY`].
pub const WORK_RETAIN_S_KEY: &str = "retain_s";

/// Reserved per-entry wall-clock attempt timeout key.
pub const ENTRY_TIMEOUT_KEY: &str = "timeout";

/// Parse an [`ENTRY_TIMEOUT_KEY`] duration string into non-zero milliseconds.
pub fn entry_timeout_ms(written: &str) -> Result<u64, String> {
    let secs = crate::duration::parse_duration_secs(written)
        .map_err(|e| format!("`{ENTRY_TIMEOUT_KEY}:` {e}"))?;
    if secs == 0 {
        return Err(format!(
            "`{ENTRY_TIMEOUT_KEY}: {written}` is zero, which would refuse every call to this entry \
             before it was sent. There is no spelling for an unlimited deadline: an attempt that \
             cannot time out holds a concurrency slot for as long as the far end chooses."
        ));
    }
    Ok(secs.saturating_mul(1000))
}

/// Extract `<key>` from a one-segment `/<key>/*` JSON pointer (`D_UPSTREAM_PATH` / `D_GROUP_PATH`).
#[must_use]
pub fn declared_path_key(pointer: &str) -> Option<&str> {
    pointer
        .strip_suffix("/*")?
        .strip_prefix('/')
        .filter(|key| !key.is_empty() && !key.contains('/') && *key != "*")
}

/// Prefix for per-member `target_from` paths (`settings.*.<key>`).
pub const MEMBER_TARGET_PREFIX: &str = "settings.*.";

/// Extract the registration key suffix from a `settings.*.<key>` path.
#[must_use]
pub fn member_target(target_from: &str) -> Option<&str> {
    target_from
        .strip_prefix(MEMBER_TARGET_PREFIX)
        .filter(|key| key.split('.').all(|part| !part.is_empty() && part != "*"))
}

/// Per-member program path (`settings.*`) selecting each registration of the section.
pub const MEMBER_PROGRAM: &str = "settings.*";

/// Prefix for `trust_from` paths into another owned section (`owned.<section>.<key>`).
pub const OWNED_PATH_PREFIX: &str = "owned.";

/// Extract the relative path from an `owned.<section>.<key>` path.
#[must_use]
pub fn owned_path(path: &str) -> Option<&str> {
    path.strip_prefix(OWNED_PATH_PREFIX)
        .filter(|rest| !rest.is_empty() && rest.split('.').all(|segment| !segment.is_empty()))
}

/// Top-level plane config section split into reserved host knobs and insertion-ordered registrations.
#[derive(Debug)]
pub struct Section<T> {
    /// Reserved `<section>.hooks:` attach list (additive).
    pub hooks: Vec<String>,
    /// Reserved `<section>.upstream_credentials:` default (override).
    pub upstream_credentials: Option<crate::config::UpstreamCreds>,
    /// Registrations (every key not in [`RESERVED_SECTION_KEYS`]).
    pub entries: indexmap::IndexMap<String, T>,
}

/// Split a plane's top-level config section during serde deserialization.
/// Plugins reading JSON settings should use [`read_section`] to preserve specific error text without quoting values.
pub fn split_section<'de, D, T>(
    deserializer: D,
    section: &'static str,
    noun: &'static str,
    validate: impl Fn(&str, &T) -> Result<(), String>,
) -> Result<Section<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    let raw = indexmap::IndexMap::<String, crate::yaml::UntypedValue>::deserialize(deserializer)?;
    split(raw, section, noun, validate)
        .map_err(|refusal| serde::de::Error::custom(refusal.quoted(section)))
}

/// Parse and split a JSON plane section, validating outside serde so refusals name offending keys without quoting values.
pub fn read_section<T>(
    text: &[u8],
    section: &'static str,
    noun: &'static str,
    validate: impl Fn(&str, &T) -> Result<(), String>,
) -> Result<Section<T>, String>
where
    T: serde::de::DeserializeOwned,
{
    let raw =
        crate::json::parse_foreign::<indexmap::IndexMap<String, crate::yaml::UntypedValue>>(text)
            .map_err(|e| e.to_string())?;
    split(raw, section, noun, validate).map_err(|refusal| refusal.unquoted(section, noun))
}

enum Refusal {
    Said(String),
    Hooks(String),
    Creds { word: Option<String>, error: String },
    Entry(String, EntryCause),
}

struct EntryCause {
    message: String,
    path: Option<String>,
    naming: Option<String>,
}

impl EntryCause {
    fn new(e: &crate::yaml::Error) -> Self {
        Self {
            message: e.message().to_owned(),
            path: e.path().map(str::to_owned),
            naming: e.key_naming().map(str::to_owned),
        }
    }

    // Format key path and structured expected-type info without quoting written values.
    fn naming_keys(&self) -> String {
        let mut said = String::new();
        if let Some(path) = &self.path {
            said.push_str(&format!(" at `{path}`"));
        }
        if let Some(naming) = &self.naming {
            said.push_str(": ");
            said.push_str(naming);
        }
        said
    }
}

impl Refusal {
    // Serde refusal wording (includes error detail).
    fn quoted(self, section: &str) -> String {
        match self {
            Self::Said(said) => said,
            Self::Hooks(e) => format!(
                "the reserved `{section}.hooks:` all-{section} attach must be a list of hook \
                 names: {e}"
            ),
            Self::Creds { word, error } => {
                // Keep operator-facing wording for unknown scalar modes rather than listing internal variants.
                let why = word.map_or_else(
                    || error,
                    |word| format!("unknown variant `{word}`, expected `own` or `passthrough`"),
                );
                format!(
                    "the reserved `{section}.upstream_credentials:` all-{section} default must be \
                     `own` or `passthrough`: {why}"
                )
            }
            Self::Entry(_, e) => e.message,
        }
    }

    fn unquoted(self, section: &str, noun: &str) -> String {
        match self {
            Self::Said(said) => said,
            Self::Hooks(_) => format!(
                "the reserved `{section}.hooks:` all-{section} attach must be a list of hook names"
            ),
            Self::Creds { .. } => format!(
                "the reserved `{section}.upstream_credentials:` all-{section} default must be \
                 `own` or `passthrough`"
            ),
            Self::Entry(name, cause) => format!(
                "the {noun} `{name}` in `{section}:` does not match the expected type{}",
                cause.naming_keys()
            ),
        }
    }
}

fn split<T>(
    mut raw: indexmap::IndexMap<String, crate::yaml::UntypedValue>,
    section: &'static str,
    noun: &'static str,
    validate: impl Fn(&str, &T) -> Result<(), String>,
) -> Result<Section<T>, Refusal>
where
    T: serde::de::DeserializeOwned,
{
    for reserved in RESERVED_SECTION_KEYS {
        if *reserved == USAGE_OBSERVATIONS_KEY {
            continue;
        }
        if raw
            .get(*reserved)
            .is_some_and(|v| matches!(&v.0, crate::yaml::Value::Map(_)))
        {
            return Err(Refusal::Said(reserved_name_refusal(
                section, noun, reserved,
            )));
        }
    }

    let hooks: Vec<String> = match raw.shift_remove(REGISTRATION_HOOKS_KEY) {
        None => Vec::new(),
        Some(crate::yaml::UntypedValue(v)) => {
            crate::yaml::from_value::<Vec<String>>(v).map_err(|e| Refusal::Hooks(e.to_string()))?
        }
    };

    let upstream_credentials = match raw.shift_remove(UPSTREAM_CREDENTIALS_KEY) {
        None => None,
        Some(crate::yaml::UntypedValue(v)) => {
            let word = crate::yaml::ValueExt::as_str(&v).map(str::to_owned);
            Some(
                crate::yaml::from_value::<crate::config::UpstreamCreds>(v).map_err(|e| {
                    Refusal::Creds {
                        word,
                        error: e.to_string(),
                    }
                })?,
            )
        }
    };

    let mut entries = indexmap::IndexMap::new();
    if let Some(value) = raw.shift_remove(USAGE_OBSERVATIONS_KEY) {
        usage_observation_policies(value.0).map_err(|_| {
            Refusal::Said(format!("invalid `{section}.{USAGE_OBSERVATIONS_KEY}`: expected a mapping of named usage observation policies"))
        })?;
    }
    for (name, crate::yaml::UntypedValue(value)) in raw {
        if RESERVED_SECTION_KEYS.contains(&name.as_str()) {
            return Err(Refusal::Said(reserved_name_refusal(section, noun, &name)));
        }
        let def: T = match crate::yaml::with_value_deserializer(value, |d| T::deserialize(d)) {
            Ok(def) => def,
            Err(e) => return Err(Refusal::Entry(name, EntryCause::new(&e))),
        };
        validate(&name, &def).map_err(Refusal::Said)?;
        entries.insert(name, def);
    }

    Ok(Section {
        hooks,
        upstream_credentials,
        entries,
    })
}

crate::coded_text! {
    /// Coded reserved-name refusal (`BUSBAR-3101`).
    pub fn reserved_name(noun, name, section) => crate::diagnostic::CONFIG_RESERVED_NAME,
    RESERVED_NAME_TEXT = "a {noun} may not be named `{name}` (reserved in `{section}:`)"
}

/// Format the coded `BUSBAR-3101` refusal for a registration colliding with a reserved name.
#[must_use]
pub fn reserved_name_refusal(section: &str, noun: &str, name: &str) -> String {
    reserved_name(noun, name, section).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(input: &str) -> Result<Section<crate::yaml::Value>, crate::yaml::Error> {
        crate::yaml::with_deserializer(input, |d| {
            split_section(d, "witness", "member", |_, _| Ok(()))
        })
    }

    #[test]
    fn host_observation_policy_is_validated_and_excluded_from_members() {
        let parsed = parse(
            r#"{
            "usage_observations": {
                "one": {"accounting_namespace":"example", "classes":["requests"], "reserve_nanos":1}
            },
            "one": {"target":"https://example.test"}
        }"#,
        )
        .unwrap();
        assert_eq!(parsed.entries.len(), 1);
        assert!(parsed.entries.contains_key("one"));
    }

    #[test]
    fn malformed_host_observation_policy_cannot_swallow_a_registration() {
        for value in [
            r#"{"target":"https://example.test"}"#,
            r#"{"one":{"accounting_namespace":"example","classes":[],"reserve_nanos":1,"unknown":true}}"#,
            "null",
            "[]",
            "true",
            "17",
        ] {
            let input = format!(r#"{{"usage_observations":{value}}}"#);
            let error = parse(&input).unwrap_err().to_string();
            let refusal = "invalid `witness.usage_observations`: expected a mapping of named usage observation policies";
            assert!(error.contains(refusal), "{value}: {error}");
        }
    }

    #[test]
    fn ordinary_reserved_keys_still_refuse_member_definitions() {
        for key in ["hooks", UPSTREAM_CREDENTIALS_KEY] {
            let input = format!(r#"{{"{key}":{{"target":"https://example.test"}}}}"#);
            let error = parse(&input).unwrap_err().to_string();
            let refusal = reserved_name_refusal("witness", "member", key);
            assert!(error.contains(&refusal), "{key}: {error}");
        }
        let parsed = parse(r#"{"hooks":["gate"],"upstream_credentials":"own","one":{}}"#).unwrap();
        assert_eq!(parsed.hooks, ["gate"]);
        assert_eq!(parsed.entries.len(), 1);
    }

    #[test]
    fn a_section_read_through_the_json_facade_names_its_own_refusals() {
        const CANARY: &str = "canary-e8-split-section";
        const MASKED: &str = "JSON value does not match the expected type";
        let read = |input: &str| {
            read_section::<crate::yaml::Value>(input.as_bytes(), "witness", "member", |_, _| Ok(()))
                .map(|_| ())
                .unwrap_err()
        };
        let cases = [
            (
                format!(r#"{{"hooks":{{"target":"{CANARY}"}}}}"#),
                reserved_name_refusal("witness", "member", "hooks"),
            ),
            (
                format!(r#"{{"{UPSTREAM_CREDENTIALS_KEY}":{{"target":"{CANARY}"}}}}"#),
                reserved_name_refusal("witness", "member", UPSTREAM_CREDENTIALS_KEY),
            ),
            (
                format!(r#"{{"hooks":"{CANARY}"}}"#),
                "the reserved `witness.hooks:` all-witness attach must be a list of hook names"
                    .to_owned(),
            ),
        ];
        for (input, expected) in cases {
            let error = read(&input);
            assert_eq!(error, expected, "{input}");
            assert_ne!(error, MASKED, "{input}");
            assert!(!error.contains(CANARY), "{input}: {error}");
        }

        // The plane's own rule speaks for itself.
        let error =
            read_section::<crate::yaml::Value>(br#"{"one":{}}"#, "witness", "member", |name, _| {
                Err(format!("the member `{name}` is refused by its plane"))
            })
            .map(|_| ())
            .unwrap_err();
        assert_eq!(error, "the member `one` is refused by its plane");

        // A registration of the wrong shape is named, its value is not quoted.
        let input = format!(r#"{{"one":{{"n":"{CANARY}"}}}}"#);
        let error = read_section::<std::collections::BTreeMap<String, u64>>(
            input.as_bytes(),
            "witness",
            "member",
            |_, _| Ok(()),
        )
        .map(|_| ())
        .unwrap_err();
        assert!(
            error.starts_with("the member `one` in `witness:` does not match the expected type"),
            "{error}"
        );
        assert!(error.contains("`n`"), "{error}");
        assert!(!error.contains(CANARY), "{error}");

        // A written value that itself contains ", expected " leaks no tail: the expected type comes
        // from the structured refusal, never from splitting its message.
        const TAIL: &str = "canary-tail-after-expected";
        for written in [
            format!("{CANARY}, expected {TAIL}"),
            format!("{CANARY}, expected {TAIL}, expected {TAIL}"),
        ] {
            let input = format!(r#"{{"one":{{"n":"{written}"}}}}"#);
            let error = read_section::<std::collections::BTreeMap<String, u64>>(
                input.as_bytes(),
                "witness",
                "member",
                |_, _| Ok(()),
            )
            .map(|_| ())
            .unwrap_err();
            assert!(!error.contains(CANARY), "{error}");
            assert!(!error.contains(TAIL), "{error}");
            assert_eq!(error.matches(", expected ").count(), 1, "{error}");
        }

        // A section the rules accept reads as the serde split reads it.
        let parsed = read_section::<crate::yaml::Value>(
            br#"{"hooks":["gate"],"upstream_credentials":"own","one":{}}"#,
            "witness",
            "member",
            |_, _| Ok(()),
        )
        .unwrap();
        assert_eq!(parsed.hooks, ["gate"]);
        assert_eq!(
            parsed.upstream_credentials,
            Some(crate::config::UpstreamCreds::Own)
        );
        assert_eq!(parsed.entries.len(), 1);
    }

    #[test]
    fn a_refused_registration_names_the_key_and_never_quotes_a_value() {
        const CANARY: &str = "canary-keynames-value";
        #[derive(Debug, serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Registration {
            #[allow(dead_code)]
            port: u64,
        }
        let read = |input: String| {
            read_section::<Registration>(input.as_bytes(), "witness", "member", |_, _| Ok(()))
                .map(|_| ())
                .unwrap_err()
        };
        let error = read(format!(r#"{{"one":{{"port":1,"oauth":"{CANARY}"}}}}"#));
        assert!(error.contains("the member `one` in `witness:`"), "{error}");
        assert!(error.contains("unknown field `oauth`"), "{error}");
        assert!(!error.contains(CANARY), "{error}");

        let error = read(format!(r#"{{"one":{{"port":"{CANARY}"}}}}"#));
        assert!(error.contains("the member `one` in `witness:`"), "{error}");
        assert!(error.contains("`port`"), "{error}");
        assert!(!error.contains(CANARY), "{error}");
    }

    #[test]
    fn connection_is_an_accepted_credential_mode() {
        let parsed = parse(r#"{"upstream_credentials":"connection"}"#).unwrap();
        assert_eq!(
            parsed.upstream_credentials,
            Some(crate::config::UpstreamCreds::Connection)
        );
    }
}
