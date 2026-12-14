// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What boot reads off a settled document before anything starts: the data-plane worker count, the `log:` filter
//! and the retired cloud-metadata carve-outs it still states (rc1 removes them with one BUSBAR-3411 line).

use crate::load::DocExt as _;
use busbar_plugin_sdk::yaml::prelude::*;

use crate::load::{document, Key, Settled};
use busbar_errors::Refusal;

/// The most data workers run, whatever is stated (rc1's `MAX_WORKER_THREADS`).
const MAX_WORKERS: usize = 128;

impl Settled {
    fn doc(&self) -> Option<Value> {
        document(&self.source.0).ok()
    }

    /// The data workers the config states, in 1.5.5's order (retired worker vars around `advanced.worker_threads`);
    /// capped at 128. `None`: one per core.
    pub fn workers(&self) -> Option<usize> {
        let stated = || {
            let n = self.doc()?.get("advanced")?.get("worker_threads")?.as_u64();
            n.and_then(|n| usize::try_from(n).ok()).filter(|n| *n > 0)
        };
        crate::retired::worker_count(0)
            .or_else(stated)
            .or_else(|| crate::retired::worker_count(1))
            .map(|n| n.min(MAX_WORKERS))
    }

    /// The `log:` filter the document states.
    pub fn log(&self) -> Option<String> {
        self.doc()?.get("log")?.as_str().map(str::to_owned)
    }

    /// `config.locked: true`: the config is read-only to the admin API (rc1's start line says so).
    pub fn locked(&self) -> bool {
        let locked = self
            .doc()
            .and_then(|doc| doc.get("config")?.get("locked")?.as_bool());
        locked == Some(true)
    }

    /// The BUSBAR-3411 line for the retired carve-out keys the document still states, naming paths and never values.
    pub fn carve_outs(&self) -> Option<String> {
        let doc = self.doc()?;
        let mut paths: Vec<String> = ["allow_metadata_hosts", "allow_all_metadata"]
            .into_iter()
            .filter(|key| doc.get("security").and_then(|s| s.get(*key)).is_some())
            .map(|key| format!("security.{key}"))
            .collect();
        let providers = doc.get("providers").and_then(|p| p.as_mapping());
        for (name, entry) in providers.into_iter().flatten() {
            if let (Some(name), Some(_)) = (name.as_str(), entry.get("allow_metadata_hosts")) {
                paths.push(format!(
                    "providers.{}.allow_metadata_hosts",
                    name.escape_debug()
                ));
            }
        }
        (!paths.is_empty()).then(|| {
            format!(
                "BUSBAR-3411: removed the retired cloud-metadata carve-out key(s) {}; 1.6.0 refuses cloud metadata \
                 for every outbound connection and no configuration admits it, so a destination they reached is now \
                 refused (use workload-identity federation for instance credentials)",
                paths.join(", ")
            )
        })
    }
}

/// One listener's `tls:` / `admin_tls:` references, resolved when the listener is secured.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsRefs {
    pub cert: Key,
    pub key: Key,
    pub client_ca: Option<Key>,
    /// `client_auth: optional`: a certificate is checked when offered, not required.
    pub optional: bool,
}

/// A reference as the config writes it: `{env: NAME}`, `{file: PATH}`, `{module: NAME, settings: ..}` or the PEM itself.
fn pem_ref(value: &Value) -> Option<Key> {
    if let Value::Text(text) = value {
        return Some(Key::Text(text.clone()));
    }
    if let Some(module_key) = crate::load::parse_module_key(value) {
        return Some(module_key);
    }
    // Exactly one key, `env` or `file`, naming text: anything else is no reference.
    let [(name, target)] = value.as_mapping()?.as_slice() else {
        return None;
    };
    let target = target.as_str()?;
    match name.as_str()? {
        "env" => Some(Key::Env(target.to_owned())),
        "file" => Some(Key::File(target.into())),
        _ => None,
    }
}

/// The `tls:` and `admin_tls:` blocks the document writes, read once at load: `(slot, references or why not)`.
pub(crate) fn tls_blocks(doc: &Value) -> Vec<(&'static str, Result<TlsRefs, String>)> {
    [("listen", "tls"), ("admin_listen", "admin_tls")]
        .into_iter()
        .filter_map(|(slot, section)| tls_block(doc, section).map(|refs| (slot, refs)))
        .collect()
}

fn tls_block(doc: &Value, section: &str) -> Option<Result<TlsRefs, String>> {
    let block = doc.get(section).filter(|b| !b.is_null())?;
    let refused = |why: String| Some(Err(format!("{section}: {why}")));
    let Some(pairs) = block.as_mapping() else {
        return refused("must be a map with `cert` and `key`".into());
    };
    for (name, _) in pairs {
        if !matches!(
            name.as_str(),
            Some("cert" | "key" | "client_ca" | "client_auth")
        ) {
            let at = name.as_str().unwrap_or_default();
            return refused(format!(
                "unknown field `{at}`, expected one of `cert`, `key`, `client_ca`, `client_auth`"
            ));
        }
    }
    let field = |name: &str| block.get(name).and_then(pem_ref);
    let (Some(cert), Some(key)) = (field("cert"), field("key")) else {
        return refused("`cert` and `key` are each {env: NAME} or {file: PATH}".into());
    };
    // A present `client_ca` that is no reference must refuse: reading it as absent would switch mTLS off silently.
    let ca = block.get("client_ca").filter(|c| !c.is_null());
    let client_ca = match ca.map(pem_ref) {
        Some(None) => return refused("`client_ca` is {env: NAME} or {file: PATH}".into()),
        Some(some) => some,
        None => None,
    };
    let raw_auth = block.get("client_auth").filter(|a| !a.is_null());
    let optional = match raw_auth {
        None => false,
        Some(a) => match a.as_str() {
            Some("required") => false,
            Some("optional") => true,
            _ => return refused("`client_auth` is `required` or `optional`".into()),
        },
    };
    if raw_auth.is_some() && client_ca.is_none() {
        return refused(
            "client_auth needs client_ca: with no CA there is no client certificate to verify; \
             set client_ca or remove client_auth"
                .into(),
        );
    }
    Some(Ok(TlsRefs {
        cert,
        key,
        client_ca,
        optional,
    }))
}

/// A value as serde names it in an `invalid type` refusal.
fn shown(value: &Value) -> String {
    match value {
        Value::Text(text) => format!("invalid type: string {text:?}"),
        Value::Bool(b) => format!("invalid type: boolean `{b}`"),
        Value::Null => "invalid type: unit value".to_owned(),
        Value::Array(_) => "invalid type: sequence".to_owned(),
        Value::Map(_) => "invalid type: map".to_owned(),
        Value::Integer(n) => format!("invalid value: integer `{}`", i128::from(*n)),
        _ => "invalid type: floating point".to_owned(),
    }
}

/// rc1's root listeners: `(slot, address default, tls section, acceptance key)`.
const LISTENERS: [(&str, &str, &str, &str); 2] = [
    ("listen", "0.0.0.0:8080", "tls", "listen_insecure_transport"),
    (
        "admin_listen",
        "127.0.0.1:8081",
        "admin_tls",
        "admin_listen_insecure_transport",
    ),
];

/// Whether `address` binds only to loopback: a literal socket address with a loopback ip (`::ffff:127.0.0.1`
/// included). A host name, `0.0.0.0` or `[::]` does not.
pub(crate) fn loopback_only(address: &str) -> bool {
    address
        .parse::<std::net::SocketAddr>()
        .is_ok_and(|at| busbar_plugin_sdk::net::ip_is_loopback(at.ip()))
}

/// rc1's `insecure_transport_at` for a root listener: `{accept: plaintext, reason: ".."}` and nothing else.
fn acceptance(key: &str, value: &Value) -> Result<(), String> {
    let refuse = |at: &str, why: &str| Err(format!("BUSBAR-3163: {key}{at} {why}"));
    let Some(pairs) = value.as_mapping() else {
        return refuse(
            "",
            "must be a map: { accept: plaintext | unverified_tls | [plaintext, unverified_tls], reason: \"...\" }",
        );
    };
    for (name, _) in pairs {
        match name.as_str() {
            Some("accept" | "reason") => {}
            Some(other) => {
                return refuse(
                    &format!(".{other}"),
                    "is not a key of an acceptance: the keys are accept and reason",
                )
            }
            None => {
                return refuse(
                    "",
                    "has a key that is not a word: the keys are accept and reason",
                )
            }
        }
    }
    let word = |v: &Value| matches!(v.as_str(), Some("plaintext" | "unverified_tls"));
    let words: Vec<&str> = match value.get("accept") {
        None => {
            return refuse(
                ".accept",
                "is missing: name plaintext, unverified_tls or both",
            )
        }
        Some(a) if word(a) => a.as_str().into_iter().collect(),
        Some(a) => match a.as_sequence().filter(|items| items.iter().all(word)) {
            Some(items) => items.iter().filter_map(Value::as_str).collect(),
            None => {
                return refuse(
                    ".accept",
                    "is not plaintext, unverified_tls or a list of them",
                )
            }
        },
    };
    if value
        .get("reason")
        .is_some_and(|r| !r.is_null() && r.as_str().is_none())
    {
        return refuse(".reason", "must be one line of text");
    }
    if words != ["plaintext"] {
        return Err(format!(
            "BUSBAR-3163: {key}.accept names unverified_tls: a listener serves TLS or plaintext, so the only word it \
             accepts is plaintext"
        ));
    }
    Ok(())
}

/// rc1's listener acceptance (SEC-L1) and the TLS blocks' own refusals: a listener with no TLS serves plaintext only
/// under its written acceptance; TLS beside an acceptance is a contradiction; a loopback-only listener needs none and
/// is warned. Returns the refusals and the warnings, in listener order.
pub(crate) fn listeners(doc: &Value) -> (Vec<String>, Vec<String>) {
    let (mut refused, mut warned) = (Vec::new(), Vec::new());
    for (slot, default, section, key) in LISTENERS {
        let address = match doc.get(slot) {
            Some(Value::Null) => continue,
            Some(a) => match a.as_str() {
                Some(text)
                    if slot == "admin_listen"
                        && (text.trim().is_empty() || text.trim().eq_ignore_ascii_case("none")) =>
                {
                    continue
                }
                Some(text) => text,
                None => continue,
            },
            None => default,
        };
        let secured = doc.get(section).is_some_and(|b| !b.is_null());
        if let Some(Err(why)) = tls_block(doc, section) {
            refused.push(Refusal::new(3129, why).to_string());
        }
        let written = doc.get(key).filter(|a| !a.is_null());
        match (secured, written) {
            (true, Some(_)) => refused.push(
                Refusal::new(
                    3172,
                    format!(
                        "`{key}` is written beside `{section}`: a listener with TLS has no plaintext to accept; \
                 remove `{key}`"
                    ),
                )
                .to_string(),
            ),
            (false, Some(accepted)) => {
                if let Err(why) = acceptance(key, accepted) {
                    refused.push(why);
                }
            }
            (false, None) if loopback_only(address) => warned.push(format!(
                "`{slot}` {address} has no TLS: it serves in the clear to this host only (it is bound to a loopback \
                 address). Add `{section}:` to secure it"
            )),
            (false, None) => refused.push(
                Refusal::new(
                    3172,
                    format!(
                        "`{slot}` {address} has no TLS and no acceptance: it would serve plaintext, so anything \
                 sent to it, credentials included, could be read and altered on the network path; add `{section}:` \
                 (cert and key), or to serve it in the clear deliberately add `{key}: {{ accept: [plaintext], reason: \
                 \"<why>\" }}` with your real reason. A listener bound only to a loopback address (127.0.0.0/8, [::1]) \
                 needs no acceptance; a host name, 0.0.0.0, [::] or any other address does"
                    ),
                )
                .to_string(),
            ),
            (true, None) => {}
        }
    }
    if let Some(limit) = doc
        .path("limits", "tls_handshake_timeout_secs")
        .filter(|v| !v.is_null())
    {
        match limit.as_u64() {
            // rc1: a `u64` field (serde refuses anything else in its words), then `>= 1`.
            None => refused.push(format!(
                "limits.tls_handshake_timeout_secs: {}, expected u64",
                shown(limit)
            )),
            Some(0) => refused.push(
                Refusal::new(
                    3117,
                    "limits.tls_handshake_timeout_secs must be >= 1 (0 would abort every TLS handshake)",
                )
                .to_string(),
            ),
            Some(_) => {}
        }
    }
    (refused, warned)
}

impl Settled {
    /// The TLS the listener `slot` (`listen` or `admin_listen`) terminates: `None` when its section is absent.
    pub fn tls(&self, slot: &str) -> Option<Result<TlsRefs, String>> {
        self.tls
            .iter()
            .find(|(s, _)| *s == slot)
            .map(|(_, refs)| refs.clone())
    }

    /// `limits.tls_handshake_timeout_secs`: how long a client has to finish its TLS handshake (default 10).
    pub fn handshake(&self) -> std::time::Duration {
        let stated = self
            .doc()
            .and_then(|d| d.get("limits")?.get("tls_handshake_timeout_secs")?.as_u64());
        std::time::Duration::from_secs(stated.unwrap_or(10))
    }

    /// `limits.upstream_request_timeout_secs`: how long an upstream head/request may take (default 300).
    pub fn upstream_request_timeout(&self) -> std::time::Duration {
        let stated = self
            .doc()
            .and_then(|d| {
                d.get("limits")?
                    .get("upstream_request_timeout_secs")?
                    .as_u64()
            })
            .filter(|&s| s > 0);
        std::time::Duration::from_secs(stated.unwrap_or(300))
    }

    /// The WARN lines of the listeners that serve in the clear to this host only (loopback, no acceptance).
    pub fn listener_notes(&self) -> Vec<String> {
        self.doc().map_or_else(Vec::new, |doc| listeners(&doc).1)
    }
}

impl Settled {
    /// The listeners served in the clear under a written acceptance, with rc1's ERROR banner and the audit
    /// resource of each: `(banner, resource)`.
    pub fn plaintext_accepted(&self) -> Vec<(String, String)> {
        let Some(doc) = self.doc() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (slot, default, section, key) in LISTENERS {
            let address = match doc.get(slot) {
                Some(Value::Null) => continue,
                Some(a) => match a.as_str() {
                    Some(text)
                        if slot == "admin_listen"
                            && (text.trim().is_empty()
                                || text.trim().eq_ignore_ascii_case("none")) =>
                    {
                        continue
                    }
                    Some(text) => text,
                    None => continue,
                },
                None => default,
            };
            let secured = doc.get(section).is_some_and(|b| !b.is_null());
            let Some(accepted) = doc.get(key).filter(|a| !a.is_null()).filter(|_| !secured) else {
                continue;
            };
            if acceptance(key, accepted).is_err() {
                continue;
            }
            let reason = accepted
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or_default();
            out.push((
                format!(
                    "`{slot}` {address} serves PLAINTEXT under `{key}` (reason: \"{reason}\"): anything sent to it, \
                     credentials included, can be read and altered by anyone who can intercept the network path. Add \
                     `{section}:` and remove `{key}` to secure it"
                ),
                format!("listener:{slot}:accept=plaintext"),
            ));
        }
        out
    }
}
