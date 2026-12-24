// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Parsing of `outbound.tls`, per-provider `tls:`, and `telemetry.response_headers`.

use crate::load::{refuse, DocExt as _, Key};
use std::sync::Arc;

use busbar_host::carriers::SecurityHeaders;
use busbar_host::errors::Refusal;
use busbar_host::tls::{Destination, Outbound, Roots, Trust, Wiped};
use busbar_plugin_sdk::yaml::prelude::*;

/// One PEM source: inline text, `{file: PATH}` (read once, here) or `{env: NAME}`.
fn source(at: &str, value: &Value) -> Result<String, Refusal> {
    if let Some(text) = value.as_str() {
        return Ok(text.to_owned());
    }
    match crate::load::env_or_file(value) {
        Some(Key::File(path)) => crate::load::read_secret_file(&path).ok_or_else(|| {
            let path = path.display();
            refuse(format!("{at}: cannot read {path}: it must be a readable regular file of UTF-8 text, at most 16 MiB"))
        }),
        Some(Key::Env(name)) => std::env::var(&name)
            .map_err(|_| refuse(format!("{at}: the environment variable {name} is not set"))),
        _ => Err(refuse(format!(
            "{at}: a PEM source is inline text, {{file: PATH}} or {{env: NAME}}"
        ))),
    }
}

/// The items of a one-or-many value (absent and null: none).
fn items(value: Option<&Value>) -> Vec<&Value> {
    match value {
        None | Some(Value::Null) => Vec::new(),
        Some(value) => match value.as_sequence() {
            Some(seq) => seq.iter().collect(),
            None => vec![value],
        },
    }
}

fn sources(at: &str, value: Option<&Value>) -> Result<Vec<String>, Refusal> {
    let mut out = Vec::new();
    for (i, item) in items(value).into_iter().enumerate() {
        out.push(source(&format!("{at}[{i}]"), item)?);
    }
    Ok(out)
}

fn pins(at: &str, value: Option<&Value>) -> Result<Vec<[u8; 32]>, Refusal> {
    let mut out: Vec<[u8; 32]> = Vec::new();
    for (i, item) in items(value).into_iter().enumerate() {
        let pin = item.as_str().and_then(busbar_host::tls::pin).ok_or_else(|| {
            refuse(format!(
                "{at}[{i}] is not a SHA-256 SubjectPublicKeyInfo digest; write `sha256/<base64>` of the \
                 32-byte digest, or 64 hex digits optionally prefixed `sha256:`"
            ))
        })?;
        if !out.contains(&pin) {
            out.push(pin);
        }
    }
    Ok(out)
}

impl_one! {
    /// Refuses a TLS block that is no mapping, or that holds a key outside `keys`.
    fn closed(at: &str, block: &Value, keys: &str) -> Result<(), Refusal> { let mut bad = Vec::new(); crate::rules::unknown_keys(Some(block), keys, at, &mut bad); if !block.is_mapping() { bad.push(format!("{at}: must be a mapping")); } bad.pop().map_or(Ok(()), |why| Err(refuse(why))) }
}

/// A TLS block's key pins under either spelling (`pin_spki_sha256`, `pin_spki`), once the block is [`closed`].
fn pins_of(at: &str, block: &Value, keys: &str) -> Result<Vec<[u8; 32]>, Refusal> {
    closed(at, block, keys)?;
    let mut out = pins(
        &format!("{at}.pin_spki_sha256"),
        block.get("pin_spki_sha256"),
    )?;
    out.extend(pins(&format!("{at}.pin_spki"), block.get("pin_spki"))?);
    Ok(out)
}

fn client_identity(at: &str, value: Option<&Value>) -> Result<Option<Wiped>, Refusal> {
    let Some(v) = value.filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    if let (Some(cert), Some(key)) = (v.get("cert"), v.get("key")) {
        let cert = source(&format!("{at}.cert"), cert)?;
        let key = source(&format!("{at}.key"), key)?;
        return Ok(Some(Wiped::new(format!("{cert}\n{key}"))));
    }
    Ok(Some(Wiped::new(source(at, v)?)))
}

pub(crate) fn read(doc: &Value) -> Result<Outbound, Refusal> {
    let mut out = Outbound::default();
    let Some(outbound) = doc.get("outbound") else {
        return Ok(out);
    };
    out.allow_private = outbound.bool_of("block_private_addresses") == Some(false);
    let resolution = outbound.get("proxy_resolution").filter(|v| !v.is_null());
    out.proxy_resolves = match resolution.map(Value::as_str) {
        None | Some(Some("local")) => false,
        Some(Some("proxy")) => true,
        Some(_) => {
            return Err(refuse(
                "outbound.proxy_resolution: must be `local` or `proxy`".into(),
            ))
        }
    };
    let Some(tls) = outbound.get("tls").filter(|v| !v.is_null()) else {
        return Ok(out);
    };
    const KEYS: &str = "roots trust_anchors client_identity destinations";
    closed("outbound.tls", tls, KEYS)?;
    match tls.get("roots").filter(|v| !v.is_null()) {
        None => {}
        Some(v) if v.as_str() == Some("bundled") => out.base.roots = Roots::Bundled,
        Some(v) if v.as_str() == Some("system") => out.base.roots = Roots::System,
        Some(v) if v.as_str() == Some("none") => out.base.roots = Roots::None,
        Some(_) => {
            return Err(refuse(
                "outbound.tls.roots: must be `bundled`, `system` or `none`".into(),
            ))
        }
    }
    out.base.anchors = sources("outbound.tls.trust_anchors", tls.get("trust_anchors"))?;
    out.base.client_identity =
        client_identity("outbound.tls.client_identity", tls.get("client_identity"))?;
    let entries = match tls.get("destinations").filter(|v| !v.is_null()) {
        None => None,
        Some(v) => Some(
            v.as_sequence()
                .ok_or_else(|| refuse("outbound.tls.destinations: must be a list".into()))?,
        ),
    };
    for (i, entry) in entries.into_iter().flatten().enumerate() {
        let at = format!("outbound.tls.destinations[{i}]");
        let Some(matches) = entry.str_of("match").filter(|s| !s.trim().is_empty()) else {
            let why = format!("{at}: `match` names a host, a *.domain, an IP or a CIDR");
            return Err(refuse(why));
        };
        if let Some(domain) = matches.trim().strip_prefix("*.") {
            let domain = domain.trim_end_matches('.');
            if !domain.contains('.') || domain.starts_with('.') || domain.contains('*') {
                return Err(refuse(format!(
                    "{at}.match `{matches}`: single-label or nested wildcards are refused; name at least two labels (e.g. `*.example.com`)"
                )));
            }
        }
        if entry.bool_of("plaintext") == Some(true) {
            return Err(refuse(
                "`plaintext` on an `outbound.tls.destinations` entry is refused: set `insecure_transport: \
                 { accept: plaintext, reason: \"...\" }` on the instance that needs it"
                    .into(),
            ));
        }
        let pin_only = match entry.get("verify").filter(|v| !v.is_null()) {
            None => false,
            Some(v) if v.as_str() == Some("pin") => true,
            Some(v) if v.as_str() == Some("chain") => false,
            Some(_) => return Err(refuse(format!("{at}.verify: must be `pin` or `chain`"))),
        };
        const KEYS: &str = "match plaintext verify pin_spki_sha256 pin_spki trust_anchors client_identity include_roots";
        let pins = pins_of(&at, entry, KEYS)?;
        if pin_only && pins.is_empty() {
            return Err(refuse(format!(
                "outbound.tls.destinations entry `{matches}` sets `verify: pin` but lists no `pin_spki_sha256` pin"
            )));
        }
        out.destinations.push(Destination {
            matches: matches.to_owned(),
            trust: Trust {
                roots: Roots::None,
                anchors: sources(&format!("{at}.trust_anchors"), entry.get("trust_anchors"))?,
                pins,
                pin_only,
                client_identity: client_identity(
                    &format!("{at}.client_identity"),
                    entry.get("client_identity"),
                )?,
            },
            include_roots: entry.bool_of("include_roots") == Some(true),
        });
    }
    Ok(out)
}

/// The `tls:` block of the provider entry or registration written at `at` (`trust:` an operator CA for this
/// upstream, `pin_spki:` its key pins), on top
/// of the outbound store.
pub(crate) fn provider(at: &str, entry: &Value) -> Result<Option<Trust>, Refusal> {
    let Some(tls) = entry.get("tls").filter(|tls| !matches!(tls, Value::Null)) else {
        return Ok(None);
    };
    let at = format!("{at}.tls");
    Ok(Some(Trust {
        roots: Roots::Bundled,
        anchors: sources(&format!("{at}.trust"), tls.get("trust"))?,
        pins: pins_of(&at, tls, "trust pin_spki pin_spki_sha256 client_identity")?,
        pin_only: false,
        client_identity: client_identity(
            &format!("{at}.client_identity"),
            tls.get("client_identity"),
        )?,
    }))
}

impl_one! {
    pub(crate) fn server_timing(doc: &Value) -> bool { response_header(doc, "server_timing") }
    pub(crate) fn route_policy(doc: &Value) -> bool { response_header(doc, "route_policy") }
}

/// Parses `telemetry.response_headers` HSTS and `nosniff` settings (default: HSTS 1 year over TLS, `nosniff` on).
pub(crate) fn security_headers(doc: &Value) -> Result<SecurityHeaders, Refusal> {
    let stated = doc.path("telemetry", "response_headers");
    let Some(rh) = stated.filter(|v| !v.is_null()) else {
        return Ok(SecurityHeaders::default());
    };
    let nosniff = match rh.get("content_type_options").filter(|v| !v.is_null()) {
        None => true,
        Some(v) => v.as_bool().ok_or_else(|| {
            refuse("response_headers.content_type_options: must be a boolean".into())
        })?,
    };
    let hsts = match rh.get("strict_transport_security").filter(|v| !v.is_null()) {
        None => SecurityHeaders::default().hsts,
        Some(v) => parse_hsts(v)?,
    };
    Ok(SecurityHeaders { hsts, nosniff })
}

fn parse_hsts(v: &Value) -> Result<Option<Arc<str>>, Refusal> {
    let Some(map) = v.as_mapping() else {
        return Err(refuse(
            "response_headers.strict_transport_security: must be a mapping".into(),
        ));
    };
    let bool_field = |name, val: &Value| {
        val.as_bool().ok_or_else(|| {
            refuse(format!(
                "response_headers.strict_transport_security.{name}: must be a boolean"
            ))
        })
    };
    let (mut enabled, mut max_age, mut include_subdomains, mut preload) =
        (true, 31_536_000u64, false, false);
    for (k, val) in map {
        match k.as_str().unwrap_or_default() {
            "enabled" => enabled = bool_field("enabled", val)?,
            "max_age" => {
                max_age = val.as_u64().ok_or_else(|| {
                    refuse("response_headers.strict_transport_security.max_age: must be a non-negative integer".into())
                })?;
            }
            "include_subdomains" => include_subdomains = bool_field("include_subdomains", val)?,
            "preload" => preload = bool_field("preload", val)?,
            other => {
                return Err(refuse(format!(
                    "response_headers.strict_transport_security: unknown field `{other}`"
                )));
            }
        }
    }
    if !enabled {
        return Ok(None);
    }
    let mut header = format!("max-age={max_age}");
    if include_subdomains {
        header.push_str("; includeSubDomains");
    }
    if preload {
        header.push_str("; preload");
    }
    Ok(Some(Arc::from(header)))
}

fn response_header(doc: &Value, name: &str) -> bool {
    // An old `advanced.response_headers` key was carried here, never over a value written here (`strict::carried`).
    let headers = doc.path("telemetry", "response_headers");
    headers.and_then(|h| h.bool_of(name)) == Some(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(text: &str) -> Value {
        let parsed: Result<Value, _> = busbar_plugin_sdk::yaml::from_str(text);
        parsed.unwrap_or(Value::Null)
    }

    #[test]
    fn the_store_reads_its_roots_anchors_and_destinations() {
        let hex = "ab".repeat(32);
        let store = read(&doc(&format!(
            "outbound:\n  tls:\n    roots: none\n    trust_anchors: [\"BASE\"]\n    destinations:\n      - match: \"127.0.0.1\"\n        trust_anchors: [\"CA\"]\n        pin_spki_sha256: \"sha256:{hex}\"\n"
        )))
        .expect("reads");
        assert_eq!(store.base.roots, Roots::None);
        assert_eq!(store.base.anchors, ["BASE"]);
        let entry = store.destinations.first().expect("one entry");
        assert_eq!(entry.matches, "127.0.0.1");
        assert_eq!(entry.trust.anchors, ["CA"]);
        assert_eq!(entry.trust.pins, [[0xab; 32]]);
        assert_eq!(
            read(&doc("listen: a\n")).expect("reads"),
            Outbound::default()
        );
    }

    #[test]
    fn a_pin_only_entry_without_a_pin_and_a_bad_pin_are_refused() {
        assert!(read(&doc(
            "outbound:\n  tls:\n    destinations:\n      - match: a.example\n        verify: pin\n"
        ))
        .is_err());
        assert!(provider("p", &doc("tls:\n  pin_spki: [\"sha256:zz\"]\n")).is_err());
        assert_eq!(provider("p", &doc("base_url: x\n")).expect("reads"), None);
    }

    #[test]
    fn server_timing_is_off_unless_turned_on() {
        assert!(!server_timing(&doc("listen: a\n")));
        assert!(server_timing(&doc(
            "telemetry:\n  response_headers:\n    server_timing: true\n"
        )));
        assert!(!server_timing(&doc(
            "telemetry:\n  response_headers:\n    server_timing: false\n"
        )));
    }

    #[test]
    fn mistyped_roots_and_mapping_destinations_are_refused() {
        assert!(read(&doc("outbound:\n  tls:\n    roots: false\n")).is_err());
        assert!(read(&doc(
            "outbound:\n  tls:\n    destinations:\n      match: a.example\n"
        ))
        .is_err());
    }

    #[test]
    fn unknown_verify_and_empty_match_are_refused() {
        assert!(read(&doc(
            "outbound:\n  tls:\n    destinations:\n      - match: a.example\n        verify: pni\n"
        ))
        .is_err());
        assert!(read(&doc(
            "outbound:\n  tls:\n    destinations:\n      - match: a.example\n        verify: true\n"
        ))
        .is_err());
        assert!(read(&doc(
            "outbound:\n  tls:\n    destinations:\n      - match: \"   \"\n"
        ))
        .is_err());
    }

    #[test]
    fn security_headers_parse_defaults_overrides_and_refuse_unknown_fields() {
        let def = security_headers(&doc("listen: a\n")).expect("defaults");
        assert_eq!(def.hsts.as_deref(), Some("max-age=31536000"));
        assert!(def.nosniff);
        let custom = security_headers(&doc(
            "telemetry:\n  response_headers:\n    content_type_options: false\n    strict_transport_security:\n      max_age: 600\n      include_subdomains: true\n      preload: true\n",
        ))
        .expect("custom");
        assert_eq!(
            custom.hsts.as_deref(),
            Some("max-age=600; includeSubDomains; preload")
        );
        assert!(!custom.nosniff);
        let off = security_headers(&doc(
            "telemetry:\n  response_headers:\n    strict_transport_security:\n      enabled: false\n",
        ))
        .expect("off");
        assert_eq!(off.hsts, None);
        assert!(off.nosniff);
        assert!(security_headers(&doc(
            "telemetry:\n  response_headers:\n    strict_transport_security:\n      typo: true\n",
        ))
        .is_err());
    }

    #[test]
    fn roots_system_client_identity_and_single_label_wildcard_refusal() {
        let sys = read(&doc(
            "outbound:\n  tls:\n    roots: system\n    destinations:\n      - match: \"*.corp.example\"\n        client_identity:\n          cert: \"CERT\"\n          key: \"KEY\"\n",
        ))
        .expect("system roots and client_identity parse");
        assert_eq!(sys.base.roots, Roots::System);
        assert_ne!(sys.base.roots, Roots::Bundled);
        assert_eq!(
            sys.destinations[0]
                .trust
                .client_identity
                .as_deref()
                .map(String::as_str),
            Some("CERT\nKEY")
        );
        assert!(read(&doc(
            "outbound:\n  tls:\n    destinations:\n      - match: \"*.internal\"\n"
        ))
        .is_err());
    }

    #[test]
    fn fix1_an_outbound_tls_block_of_another_shape_or_with_an_unknown_key_is_refused() {
        for bad in [
            "{root: none}",
            "{destination: []}",
            "[x]",
            "true",
            "bundled",
        ] {
            let refused = read(&doc(&format!("outbound:\n  tls: {bad}\n"))).expect_err(bad);
            assert!(refused.text.contains("outbound.tls"), "{}", refused.text);
        }
        for fine in ["null", "{}", "{roots: none, trust_anchors: [CA]}"] {
            assert!(
                read(&doc(&format!("outbound:\n  tls: {fine}\n"))).is_ok(),
                "{fine}"
            );
        }
    }
}
