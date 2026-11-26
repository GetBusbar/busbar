// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SECTION-MAP SPLIT a plane's top-level config section is read by: a pure, stateless helper.

use serde::Deserialize as _;

/// THE ONE LIST of words core owns inside every plane's root block (ARCH-PLAN D1): the two tables of
/// `docs/configuration.md` ("Reserved at the top of every plane section", "Reserved settings Busbar
/// owns") in their order. Every other key of the block is the plane's, handed to it unchanged and in
/// order; core reads none of them. A registration may not take one of these names (`BUSBAR-3101`).
/// A plane's member-set key is no word of this list: it is reserved in that plane's block because
/// the plane declared it (`D_GROUP_PATH`, [`declared_path_key`]), never because core spells it.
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
    crate::member_set::MEMBER_TIER_KEY,
    "repeatable",
    RESERVED_WORK_KEY,
    ENTRY_TIMEOUT_KEY,
    "rate_card",
    "fees",
];

/// Reserved host configuration keys at every plane section's top level: the head of
/// [`PLANE_RESERVED_WORDS`] a section split takes off before its registrations.
pub const RESERVED_SECTION_KEYS: &[&str] = PLANE_RESERVED_WORDS.split_at(3).0;

/// The `hooks:` word: at a block's top level the all-section attach list; inside one registration
/// (at each `D_UPSTREAM_PATH` member) that registration's own attach list. Core consumes both.
pub const REGISTRATION_HOOKS_KEY: &str = "hooks";

/// Core's per-route settings inside a plane block (`<term>.routes.<id>.auth_instances`, D6).
pub const PLANE_ROUTES_KEY: &str = "routes";

/// A plane block's transport acceptance (TRANSPORT-SECURITY-POLICY §4): core's, never the plane's.
pub const PLANE_INSECURE_TRANSPORT_KEY: &str = "insecure_transport";

/// Host-only durable accounting policy, keyed by configured upstream member.
pub const USAGE_OBSERVATIONS_KEY: &str = "usage_observations";

/// Host-owned accounting configuration. The root validates member/class bindings;
/// section parsers validate the same shape before excluding it from registrations.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageObservationPolicy {
    /// Durable accounting namespace.
    pub accounting_namespace: String,
    /// Declared usage classes charged by observations.
    pub classes: Vec<String>,
    /// Additional configured members that may be charged.
    #[serde(default)]
    pub rated_subjects: Vec<String>,
    /// Reservation held before dispatch, in nanos.
    pub reserve_nanos: u64,
    /// Whether revisions must arrive in sequence.
    #[serde(default)]
    pub ordered_revisions: bool,
}

/// Read the host policy map without accepting null or sequence shorthand as an empty map.
pub fn usage_observation_policies(
    value: crate::yaml::Value,
) -> Result<std::collections::BTreeMap<String, UsageObservationPolicy>, String> {
    if !value.is_map() {
        return Err("usage_observations must be a mapping".into());
    }
    crate::yaml::from_value(value).map_err(|e| e.to_string())
}

/// The reserved `upstream_credentials:` word: how a member is credentialed (`own` or
pub const UPSTREAM_CREDENTIALS_KEY: &str = "upstream_credentials";

/// THE RESERVED `work` SUB-KEY of a plane's section (the member-set verbs design, lifted as a member set is): the bounds
pub const RESERVED_WORK_KEY: &str = "work";

/// The most live work handles one instance holds, inside [`RESERVED_WORK_KEY`].
pub const WORK_MAX_LIVE_KEY: &str = "max_live";

/// How long a settled work handle is retained, in seconds, inside [`RESERVED_WORK_KEY`].
pub const WORK_RETAIN_S_KEY: &str = "retain_s";

/// THE RESERVED PER-ENTRY `timeout:` of any plane's section: an entry's wall-clock bound on ONE attempt to reach it,
pub const ENTRY_TIMEOUT_KEY: &str = "timeout";

/// [`ENTRY_TIMEOUT_KEY`] as written, in milliseconds: THE ONE READING of the value, the kernel's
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

/// The key of a plane's member-set or member path: the parent of a declared `/<key>/*` pointer
/// (`D_UPSTREAM_PATH`, `D_GROUP_PATH`). The block words are the plane's, never core's: `None` for a
/// pointer that is not one key deep.
#[must_use]
pub fn declared_path_key(pointer: &str) -> Option<&str> {
    pointer
        .strip_suffix("/*")?
        .strip_prefix('/')
        .filter(|key| !key.is_empty() && !key.contains('/') && *key != "*")
}

/// THE MEMBER-TARGET PATH of a need's `target_from` (a door plane's member
pub const MEMBER_TARGET_PREFIX: &str = "settings.*.";

/// The registration key a member-target path names ([`MEMBER_TARGET_PREFIX`]); `None` for any
#[must_use]
pub fn member_target(target_from: &str) -> Option<&str> {
    target_from
        .strip_prefix(MEMBER_TARGET_PREFIX)
        .filter(|key| key.split('.').all(|part| !part.is_empty() && part != "*"))
}

/// THE MEMBER-PROGRAM PATH of a need's `target_from`: `settings.*`, where `*` stands for EACH registration of the section, names
pub const MEMBER_PROGRAM: &str = "settings.*";

/// THE OWNED-SECTION PATH of a need's `trust_from`: `owned.<section>.<key>[...]` names a value in one of the plane's OTHER OWNED
pub const OWNED_PATH_PREFIX: &str = "owned.";

/// The path inside the owned sections an owned-section path names ([`OWNED_PATH_PREFIX`]):
#[must_use]
pub fn owned_path(path: &str) -> Option<&str> {
    path.strip_prefix(OWNED_PATH_PREFIX)
        .filter(|rest| !rest.is_empty() && rest.split('.').all(|segment| !segment.is_empty()))
}

/// One plane's top-level section, split into its two reserved knobs and its registrations.
///
/// Insertion-ordered, because catalogue construction and every operator-facing listing read it and a
/// hash-ordered listing is a listing that changes between runs for no reason.
#[derive(Debug)]
pub struct Section<T> {
    /// The reserved `<section>.hooks:` all-plane attach list. LIST ⇒ ADDITIVE.
    pub hooks: Vec<String>,
    /// The reserved `<section>.upstream_credentials:` all-plane default. SCALAR ⇒ OVERRIDE.
    pub upstream_credentials: Option<crate::config::UpstreamCreds>,
    /// The registrations — every key that is not one of [`RESERVED_SECTION_KEYS`].
    pub entries: indexmap::IndexMap<String, T>,
}

/// THE SECTION-MAP SPLIT: read one plane's top-level section into its two reserved knobs and its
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
    use serde::de::Error as _;

    // Each member is read as serde_yaml read a `Value`: repeated keys refused, tags kept.
    let mut raw =
        indexmap::IndexMap::<String, crate::yaml::UntypedValue>::deserialize(deserializer)?;

    for reserved in RESERVED_SECTION_KEYS {
        if *reserved == USAGE_OBSERVATIONS_KEY {
            continue;
        }
        if raw
            .get(*reserved)
            .is_some_and(|v| matches!(&v.0, crate::yaml::Value::Map(_)))
        {
            return Err(D::Error::custom(reserved_name_refusal(
                section, noun, reserved,
            )));
        }
    }

    let hooks: Vec<String> = match raw.shift_remove("hooks") {
        None => Vec::new(),
        Some(crate::yaml::UntypedValue(v)) => {
            crate::yaml::from_value::<Vec<String>>(v).map_err(|e| {
                D::Error::custom(format!(
                    "the reserved `{section}.hooks:` all-{section} attach must be a list of hook \
                 names: {e}"
                ))
            })?
        }
    };

    let upstream_credentials = match raw.shift_remove("upstream_credentials") {
        None => None,
        Some(crate::yaml::UntypedValue(v)) => {
            let word = crate::yaml::ValueExt::as_str(&v).map(str::to_owned);
            Some(
                crate::yaml::from_value::<crate::config::UpstreamCreds>(v).map_err(|e| {
                    // A scalar that names no mode keeps 1.5.5's sentence byte for byte; the
                    // enum's own list is not the operator-facing wording of this default.
                    let why = word.map_or_else(
                        || e.to_string(),
                        |word| format!("unknown variant `{word}`, expected `own` or `passthrough`"),
                    );
                    D::Error::custom(format!(
                    "the reserved `{section}.upstream_credentials:` all-{section} default must be \
                     `own` or `passthrough`: {why}"
                ))
                })?,
            )
        }
    };

    let mut entries = indexmap::IndexMap::new();
    if let Some(value) = raw.shift_remove(USAGE_OBSERVATIONS_KEY) {
        usage_observation_policies(value.0).map_err(|_| {
            D::Error::custom(format!("invalid `{section}.{USAGE_OBSERVATIONS_KEY}`: expected a mapping of named usage observation policies"))
        })?;
    }
    for (name, crate::yaml::UntypedValue(value)) in raw {
        if RESERVED_SECTION_KEYS.contains(&name.as_str()) {
            return Err(D::Error::custom(reserved_name_refusal(
                section, noun, &name,
            )));
        }
        let def: T = crate::yaml::from_value(value).map_err(D::Error::custom)?;
        validate(&name, &def).map_err(D::Error::custom)?;
        entries.insert(name, def);
    }

    Ok(Section {
        hooks,
        upstream_credentials,
        entries,
    })
}

crate::coded_text! {
    /// The coded reserved-name refusal (`BUSBAR-3101`): names the offending word and the section
    /// it is reserved in, and links the code's page, which lists every reserved name.
    pub fn reserved_name(noun, name, section) => crate::diagnostic::CONFIG_RESERVED_NAME,
    RESERVED_NAME_TEXT = "a {noun} may not be named `{name}` (reserved in `{section}:`)"
}

/// THE SENTENCE an operator reads when they name a registration with a reserved word, written once
/// for every reserved name: the section-level keys (`hooks`, `upstream_credentials`,
/// `usage_observations`) and the core-owned settings (`breaker`, ...) alike. Owner decision
/// 2026-11-12 (operator error codes): one coded sentence, `BUSBAR-3101`, linking the page that lists
/// every reserved name; 1.5.5 spelled each reserved word's role inline.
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

    /// RULING E8 option 2: a section read through the JSON facade (a plugin's settings) judges its
    /// rules after the parse, so each refusal reaches the operator in its own words, never as the
    /// facade's fixed "JSON value does not match the expected type", and never quotes a value.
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
        assert_eq!(
            error,
            "the member `one` in `witness:` does not match the expected type"
        );
        assert!(!error.contains(CANARY), "{error}");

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
    fn connection_is_an_accepted_credential_mode() {
        let parsed = parse(r#"{"upstream_credentials":"connection"}"#).unwrap();
        assert_eq!(
            parsed.upstream_credentials,
            Some(crate::config::UpstreamCreds::Connection)
        );
    }
}
