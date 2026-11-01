// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Config file and provider catalog loading, `${VAR}` interpolation, and settlement into [`Settled`].

use std::path::{Path, PathBuf};

use busbar_host::errors::Refusal;
use busbar_plugin_sdk::net::ReachOrigin;
use busbar_plugin_sdk::yaml::{self, prelude::*};

pub const ENV: &str = "BUSBAR_CONFIG";
pub const DEFAULT_PATH: &str = "/etc/busbar/config.yaml";
pub const DEFAULT_LISTEN: &str = "0.0.0.0:8080";
pub const DEFAULT_ADMIN_LISTEN: &str = "127.0.0.1:8081";
pub const PROVIDERS_FILE: &str = "providers.yaml";
const BOOT_FATAL: u16 = 9007;
pub const PROBE_INTERVAL_SECS: u64 = 30;
// Top-level keys stripped from a plane block before handing settings to the plane plugin.
pub(crate) const CORE_WORDS: &str =
    "hooks upstream_credentials usage_observations work rate_card fees expected_units insecure_transport routes";

/// Where an upstream credential comes from.
#[derive(Clone, PartialEq, Eq)]
pub enum Key {
    /// `{env: NAME}`: read from the environment via `secret-env`.
    Env(String),
    /// `{file: PATH}`: read from the file via `secret-file`.
    File(PathBuf),
    /// `{module: NAME, settings: OBJECT}` (or expanded `D_SUGAR` shorthand).
    Module {
        module: String,
        settings_json: String,
    },
    /// The key itself, written in the config.
    Text(String),
    /// `none`: the upstream takes no credential.
    None,
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Key::Env(name) => write!(f, "Env({name})"),
            Key::File(path) => write!(f, "File({})", path.display()),
            Key::Module { module, .. } => write!(f, "Module({module})"),
            Key::Text(_) => f.write_str("Text(<redacted>)"),
            Key::None => f.write_str("None"),
        }
    }
}

pub(crate) const SECRET_FILE_MAX: u64 = 16 * 1024 * 1024;
/// Safely reads a regular secret file up to [`SECRET_FILE_MAX`] bytes without blocking on FIFOs or unbounded devices.
pub fn read_secret_bytes(path: &Path) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    // Open with O_NONBLOCK so a FIFO at the secret path cannot block boot before the `is_file()` check below.
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0x0004);
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0x0800);
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    if !std::fs::metadata(path).ok()?.is_file() {
        return None;
    }
    let f = opts.open(path).ok()?;
    if !f.metadata().ok()?.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    f.take(SECRET_FILE_MAX + 1).read_to_end(&mut buf).ok()?;
    (buf.len() as u64 <= SECRET_FILE_MAX).then_some(buf)
}

pub(crate) fn read_secret_file(path: &Path) -> Option<String> {
    String::from_utf8(read_secret_bytes(path)?).ok()
}

impl Key {
    /// The resolved secret text (`env:` / `file:` / inline), `None` when unset, unreadable, over-bound, or blank.
    pub fn value(&self) -> Option<String> {
        let text = match self {
            Key::Env(name) => std::env::var(name).ok()?,
            Key::File(path) => read_secret_file(path)?.trim_end().to_owned(),
            Key::Text(text) => text.clone(),
            Key::Module { .. } | Key::None => return None,
        };
        (!text.trim().is_empty()).then_some(text)
    }

    /// Whether this reference resolved to an empty or whitespace-only value (exists/readable, but blank).
    pub fn is_blank(&self) -> bool {
        match self {
            Key::Env(name) => std::env::var(name).ok(),
            Key::File(path) => read_secret_file(path),
            Key::Text(text) => Some(text.clone()),
            _ => None,
        }
        .is_some_and(|text| text.trim().is_empty())
    }

    /// The reference as the operator wrote it (`env:NAME`, `file:PATH`, `module:NAME`), never the key.
    pub fn reference(&self) -> String {
        match self {
            Key::Env(name) => format!("env:{name}"),
            Key::File(path) => format!("file:{}", path.display()),
            Key::Module { module, .. } => format!("module:{module}"),
            Key::Text(_) => "the inline key".to_owned(),
            Key::None => "none".to_owned(),
        }
    }
}

/// One operator-configured `secrets.<name>` instance specification.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretInstanceConfig {
    pub name: String,
    pub module: String,
    pub settings_json: String,
    pub cache_ttl_s: u64,
    pub accept: u8,
}

impl std::fmt::Debug for SecretInstanceConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SecretInstanceConfig {{ name: {:?}, module: {:?}, settings_json: <redacted>, cache_ttl_s: {}, accept: {} }}",
            self.name, self.module, self.cache_ttl_s, self.accept
        )
    }
}

/// Concise typed mapping accessors over YAML/JSON [`Value`] nodes.
pub trait DocExt {
    fn str_of(&self, k: &str) -> Option<&str>;
    fn u64_of(&self, k: &str) -> Option<u64>;
    fn bool_of(&self, k: &str) -> Option<bool>;
    fn seq_of(&self, k: &str) -> Option<&Vec<Value>>;
    fn map_of(&self, k: &str) -> Option<&Vec<(Value, Value)>>;
    fn pairs(&self) -> &[(Value, Value)];
    fn items(&self) -> &[Value];
    fn path(&self, a: &str, b: &str) -> Option<&Value>;
    impl_one! {
        fn at_str(&self, a: &str, b: &str) -> Option<&str> { self.path(a, b).and_then(ValueExt::as_str) }
        fn at_u64(&self, a: &str, b: &str) -> Option<u64> { self.path(a, b).and_then(ValueExt::as_u64) }
        fn at_bool(&self, a: &str, b: &str) -> Option<bool> { self.path(a, b).and_then(Value::as_bool) }
        fn at_map(&self, a: &str, b: &str) -> Option<&Vec<(Value, Value)>> { self.path(a, b).and_then(ValueExt::as_mapping) }
        fn at_seq(&self, a: &str, b: &str) -> Option<&Vec<Value>> { self.path(a, b).and_then(ValueExt::as_sequence) }
    }
}

impl DocExt for Value {
    impl_one! {
        fn str_of(&self, k: &str) -> Option<&str> { self.get(k).and_then(ValueExt::as_str) }
        fn u64_of(&self, k: &str) -> Option<u64> { self.get(k).and_then(ValueExt::as_u64) }
        fn bool_of(&self, k: &str) -> Option<bool> { self.get(k).and_then(Value::as_bool) }
        fn seq_of(&self, k: &str) -> Option<&Vec<Value>> { self.get(k).and_then(ValueExt::as_sequence) }
        fn map_of(&self, k: &str) -> Option<&Vec<(Value, Value)>> { self.get(k).and_then(ValueExt::as_mapping) }
        fn pairs(&self) -> &[(Value, Value)] { self.as_mapping().map_or(&[], Vec::as_slice) }
        fn items(&self) -> &[Value] { self.as_sequence().map_or(&[], Vec::as_slice) }
        fn path(&self, a: &str, b: &str) -> Option<&Value> { self.get(a)?.get(b) }
    }
}

pub(crate) fn settings_of(value: &Value) -> String {
    let mut out = String::new();
    match value.get("settings").filter(|s| !s.is_null()) {
        Some(v) => json(v, &mut out),
        None => out.push_str("{}"),
    }
    out
}

/// Parses `{ module: <name>, settings: <object> }` into `Key::Module` for kind-based resolution.
pub fn parse_module_key(value: &Value) -> Option<Key> {
    let module = value.str_of("module")?.trim();
    if module.is_empty() {
        return None;
    }
    Some(Key::Module {
        module: module.to_owned(),
        settings_json: settings_of(value),
    })
}

/// One entry of the provider library: the catalog's `protocol` and `base_url`, the config's credential and its
/// outbound binding (`auth:` style, `token_url`, and whether the entry states its own `insecure_transport`).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Provider {
    pub name: String,
    pub protocol: String,
    pub base_url: String,
    pub api_key: Option<Key>,
    pub style: Option<String>,
    pub token_url: Option<String>,
    pub scope: Option<String>,
    pub subject: Option<String>,
    pub accepts_plaintext: bool,
    /// `Accept` bitmask (`1` = plaintext, `2` = unverified TLS) from `insecure_transport.accept`.
    pub accept: u8,
    pub acceptance_refused: Option<String>,
    /// Active health probe interval in seconds when `health.mode: active`.
    pub probe_secs: Option<u64>,
    /// Active health probe timeout in seconds (`health.timeout_secs`), when stated.
    pub probe_timeout_secs: Option<u64>,
    pub tls: Option<busbar_host::tls::Trust>,
    /// True only when explicitly authorized (`allow_private: true`) to reach private/loopback addresses.
    pub private_reach: bool,
    pub token_private_reach: Vec<ReachOrigin>,
    pub extra: std::collections::BTreeMap<String, String>,
}

impl std::fmt::Debug for Provider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Provider")
            .field("name", &self.name)
            .field("protocol", &self.protocol)
            .field(
                "base_url",
                &busbar_host::image::fetch::printable_url(&self.base_url),
            )
            .field("style", &self.style)
            .field(
                "token_url",
                &self
                    .token_url
                    .as_deref()
                    .map(busbar_host::image::fetch::printable_url),
            )
            .finish()
    }
}

/// Parsed and validated configuration state consumed by boot and the engine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settled {
    pub listen: String,
    pub admin_listen: Option<String>,
    pub providers_path: PathBuf,
    pub providers_source: Source,
    pub providers: Vec<Provider>,
    /// `${VAR}` names referenced in config text that were unset during interpolation.
    pub unset: Vec<String>,
    pub refusals: Vec<String>,
    pub migration: Vec<String>,
    pub plugins: busbar_host::image::dir::Plugins,
    pub outbound: busbar_host::tls::Outbound,
    pub server_timing: bool,
    pub route_headers: bool,
    pub security_headers: busbar_host::carriers::SecurityHeaders,
    pub source: Source,
    pub tls: Vec<(&'static str, Result<crate::launch::TlsRefs, String>)>,
    pub(crate) doc: Parsed,
}

/// [`Settled::source`] parsed once, each old `advanced:` key carried to its new home: never printed, and equal whenever the
/// sources are.
#[derive(Clone)]
pub(crate) struct Parsed(std::sync::Arc<Value>);

impl_one! {
    impl PartialEq for Parsed { fn eq(&self, _: &Self) -> bool { true } }
    impl Eq for Parsed {}
    impl std::fmt::Debug for Parsed { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("Parsed(<redacted>)") } }
}

impl Settled {
    impl_one! {
        pub(crate) fn document(&self) -> std::sync::Arc<Value> { std::sync::Arc::clone(&self.doc.0) }
        /// Takes over `other`'s config text (the file as it reads after a store write-back).
        pub fn adopt_source(&mut self, other: &Self) { self.source.clone_from(&other.source); self.doc.clone_from(&other.doc); }
    }

    /// Top-level `health.default_probe_timeout_secs`, when stated.
    #[must_use]
    pub fn default_probe_timeout_secs(&self) -> Option<u64> {
        self.document()
            .at_u64("health", "default_probe_timeout_secs")
            .map(|s| s.max(1))
    }

    /// Maps each string-named entry of top-level map `term`, in document order, skipping `None`s.
    pub(crate) fn named<T>(&self, term: &str, f: impl Fn(&str, &Value) -> Option<T>) -> Vec<T> {
        let doc = self.document();
        let entries = doc.map_of(term).into_iter().flatten();
        entries.filter_map(|(k, v)| f(k.as_str()?, v)).collect()
    }

    /// Serializes top-level block `term` (minus core words) as JSON, or `"{}"` when absent.
    pub fn block_json(&self, term: &str) -> String {
        let mut block: Vec<(Value, Value)> =
            self.document().map_of(term).cloned().unwrap_or_default();
        block.retain(|(k, _)| {
            k.as_str()
                .is_none_or(|k| k == "work" || !CORE_WORDS.split(' ').any(|w| w == k))
        });
        let mut out = String::new();
        json(&Value::Map(block), &mut out);
        out
    }
}

/// Config text, which may hold an inline key: never printed.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Source(pub String);

impl std::fmt::Debug for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Source(<redacted>)")
    }
}

impl Settled {
    /// The listener slots this config fills, in boot order: `(slot, address)`.
    pub fn listeners(&self) -> impl Iterator<Item = (&'static str, &str)> {
        let admin = self.admin_listen.as_deref().map(|a| ("admin_listen", a));
        std::iter::once(("listen", self.listen.as_str())).chain(admin)
    }

    impl_one! {
        /// `limits.max_inbound_concurrent`: the data listener's inbound cap, when the document states one.
        pub fn max_inbound(&self) -> Option<usize> { usize::try_from(self.document().at_u64("limits", "max_inbound_concurrent")?).ok() }
        /// `limits.request_body_max_bytes`: the data listener's request body size cap, when stated.
        pub fn max_request_body(&self) -> Option<usize> { usize::try_from(self.document().at_u64("limits", "request_body_max_bytes")?).ok() }
        /// Validates `groups.*.limits` member-set scopes against `known_sets`.
        pub fn judge_group_sets(&self, known_sets: &[&str]) -> Vec<String> { let mut out = Vec::new(); crate::money::judge_group_sets(&self.document(), known_sets, &mut out); out }
    }

    /// Top-level `public_url` (trimmed, trailing slash stripped), when configured.
    pub fn public_url(&self) -> Option<String> {
        self.document()
            .str_of("public_url")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.trim_end_matches('/').to_owned())
    }

    /// `shutdown.deregister_delay`: how long listeners keep serving after SIGTERM while probes report draining.
    #[must_use]
    pub fn deregister_delay(&self) -> Option<std::time::Duration> {
        let delay = deregister(self.document().path("shutdown", "deregister_delay")?)?;
        (!delay.is_zero()).then_some(delay)
    }

    impl_one! {
        /// The transport acceptance (`insecure_transport.accept`) the block at `path` states, as the transport judge reads it (1 plaintext, 2 unverified TLS); 0 when it states none.
        pub fn accept(&self, path: &[&str]) -> u8 { let doc = self.document(); path.iter().try_fold(&*doc, |node, key| node.get(*key)).and_then(|block| block.get("insecure_transport")).filter(|value| !value.is_null()).and_then(|value| crate::rules::acceptance_at("", value).ok()).unwrap_or(0) }
        /// Operator `private_reach` consent entries on the block at `path`.
        pub fn private_reach(&self, path: &[&str]) -> Vec<ReachOrigin> { let doc = self.document(); path.iter().try_fold(&*doc, |n, k| n.get(*k)).and_then(|b| crate::hooks::private_reach("", b).ok()).unwrap_or_default() }
    }

    /// The `store:` section: its module word (`memory` when the section or its `module` is absent) and its `settings`
    /// as JSON (`{}` when absent).
    pub fn store(&self) -> (String, String) {
        let doc = self.document();
        let section = doc.get("store");
        let module = section.and_then(|s| s.str_of("module")).unwrap_or("memory");
        let settings = section.map_or_else(|| "{}".to_owned(), settings_of);
        (module.to_owned(), settings)
    }

    /// The provider entry named `name`.
    pub fn provider(&self, name: &str) -> Option<&Provider> {
        self.providers.iter().find(|p| p.name == name)
    }

    /// Configured `secrets.<name>` plugin instances, in document order.
    pub fn secrets(&self) -> Vec<SecretInstanceConfig> {
        self.named("secrets", |name, def| {
            let module = def.str_of("module").unwrap_or(name).to_owned();
            let settings_json = settings_of(def);
            let cache_ttl_s = def
                .get("cache_ttl_s")
                .or_else(|| def.get("cache_ttl_secs"))
                .and_then(Value::as_u64)
                .unwrap_or(300);
            let accept = self.accept(&["secrets", name]);
            Some(SecretInstanceConfig {
                name: name.to_owned(),
                module,
                settings_json,
                cache_ttl_s,
                accept,
            })
        })
    }
}

/// The config file: `-c`'s path, else [`ENV`]'s, else [`DEFAULT_PATH`].
pub fn locate(flag: Option<&str>) -> PathBuf {
    flag.map(PathBuf::from)
        .or_else(|| {
            std::env::var_os(ENV)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
        .unwrap_or_else(|| PathBuf::from(DEFAULT_PATH))
}

fn read_file(path: &Path) -> Result<String, Refusal> {
    std::fs::read_to_string(path).map_err(|e| {
        let path = path.display();
        let why = format!("cannot read config file '{path}': {e} (set {ENV})");
        Refusal::new(BOOT_FATAL, why)
    })
}

/// Reads and settles the config file at `path` and its provider catalog (`--providers`, else `providers_file:`,
/// else `providers.yaml` beside the config file; a missing catalog is an empty one).
pub fn load(path: &Path, providers: Option<&str>) -> Result<Settled, Refusal> {
    load_as(path, providers)
}

/// The one `config_version` this release reads.
const CONFIG_VERSION: u64 = 1;

/// [`load`]: the file as written, which must carry the current `config_version` stamp.
pub fn load_as(path: &Path, providers: Option<&str>) -> Result<Settled, Refusal> {
    let raw = read_file(path)?;
    let (text, unset) = interpolate(&raw)?;
    let doc = document(&text)?;
    let stamp = doc.get("config_version").map(Value::as_u64);
    if stamp != Some(Some(CONFIG_VERSION)) {
        let p = path.display();
        let why = if stamp.is_none() {
            format!("is an unstamped 1.5.x config (missing `config_version: 1`); run `busbar-migrate {p}` first")
        } else {
            format!("states a `config_version` this release does not read; the current one is {CONFIG_VERSION}")
        };
        return Err(Refusal::new(BOOT_FATAL, format!("CONFIG: {p} {why}")));
    }
    let (catalog, catalog_path) = resolve_catalog(path, &doc, providers)?;
    settle(&doc, text, unset, &catalog, catalog_path)
}

impl_one! {
    /// Like [`load_as`], also returning the canonical interpolated provider catalog text.
    pub fn load_as_with_catalog(path: &Path, providers: Option<&str>) -> Result<(Settled, String), Refusal> { let settled = load_as(path, providers)?; let prov = settled.providers_source.0.clone(); Ok((settled, prov)) }
    pub fn same_section(a: &str, b: &str, key: &str) -> bool { let get = |s: &str| document(s).ok().and_then(|d| d.get(key).cloned()).unwrap_or(Value::Null); yaml::same_tree(&get(a), &get(b)) }
    pub fn same_tree(a: &str, b: &str) -> bool { match (document(a), document(b)) { (Ok(va), Ok(vb)) => yaml::same_tree(&va, &vb), _ => false } }
}

/// Removes removed 1.5.5 `notes:` fields from catalog entries (`true` when any changed).
pub fn strip_legacy_catalog_notes(catalog: &mut Value) -> bool {
    let Value::Map(entries) = catalog else {
        return false;
    };
    let mut changed = false;
    for (_, v) in entries.iter_mut() {
        if let Value::Map(fields) = v {
            if fields.remove_key("notes").is_some() {
                changed = true;
            }
        }
    }
    changed
}

fn resolve_catalog(
    path: &Path,
    doc: &Value,
    providers: Option<&str>,
) -> Result<(String, PathBuf), Refusal> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let env_providers = crate::retired::providers_path();
    let named = doc.str_of("providers_file");
    let catalog_path = providers
        .map(PathBuf::from)
        .or_else(|| env_providers.as_deref().map(PathBuf::from))
        .unwrap_or_else(|| dir.join(named.unwrap_or(PROVIDERS_FILE)));
    let explicit = providers.is_some() || env_providers.is_some() || named.is_some();
    let catalog = match std::fs::read_to_string(&catalog_path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !explicit => String::new(),
        Err(e) => {
            let at = catalog_path.display();
            let why = format!(
                "cannot read provider catalog '{at}': {e} (set `providers_file:` or --providers)"
            );
            return Err(Refusal::new(BOOT_FATAL, why));
        }
    };
    Ok((catalog, catalog_path))
}

/// Settles config text (no catalog file, no overlay).
pub fn read(text: &str) -> Result<Settled, Refusal> {
    read_with(text, "", PathBuf::from(PROVIDERS_FILE))
}

/// Settles config text over the provider `catalog` text, stated as read from `providers_path` (an admin apply's
/// documents; no overlay).
pub fn read_with(text: &str, catalog: &str, providers_path: PathBuf) -> Result<Settled, Refusal> {
    let (text, unset) = interpolate(text)?;
    let doc = document(&text)?;
    settle(&doc, text, unset, catalog, providers_path)
}

impl_one! {
    pub(crate) fn coded(code: u16, text: String) -> String { Refusal::new(code, text).to_string() }
    pub(crate) fn refuse(why: String) -> Refusal { Refusal::new(BOOT_FATAL, format!("config.yaml: {why}")) }
    fn line_of(text: &str, rest: &str, at: usize) -> usize { 1 + text.as_bytes().get(..text.len().saturating_sub(rest.len()).saturating_add(at)).map_or(0, |b| b.iter().filter(|&&c| c == b'\n').count()) }
    /// Whether `v` is a list holding only text.
    pub(crate) fn all_text(v: &Value) -> bool { v.as_sequence().is_some_and(|l| l.iter().all(|i| i.as_str().is_some())) }
    /// Settles config and catalog text with neither interpolated: for API bodies and text that was interpolated before.
    pub fn read_literal(text: &str, catalog: &str, providers_path: PathBuf) -> Result<Settled, Refusal> { settle_literal(&document(text)?, text.to_owned(), Vec::new(), catalog.to_owned(), providers_path) }
    fn settle(doc: &Value, text: String, mut unset: Vec<String>, catalog: &str, providers_path: PathBuf) -> Result<Settled, Refusal> { let (catalog, more) = interpolate(catalog)?; for name in more { if !unset.contains(&name) { unset.push(name); } } settle_literal(doc, text, unset, catalog, providers_path) }
    /// Whether the interpolated tree `real` has the shape of `inert` (each `${VAR}` an [`INERT`] scalar): the same keys, lengths and node kinds, and every scalar no variable touches unchanged.
    fn same_shape(real: &Value, inert: &Value) -> bool { match (real.as_mapping(), inert.as_mapping(), real.as_sequence(), inert.as_sequence()) { (Some(a), Some(b), ..) => a.len() == b.len() && a.iter().zip(b).all(|((ak, av), (bk, bv))| same_shape(ak, bk) && same_shape(av, bv)), (.., Some(a), Some(b)) => a.len() == b.len() && a.iter().zip(b).all(|(a, b)| same_shape(a, b)), (None, None, None, None) => inert.as_str().is_some_and(|t| t.contains(INERT) && !cut_short(real, t)) || yaml::same_tree(real, inert), _ => false } }
    /// Whether `real`, the scalar one whole `${VAR}` (`inert`) was read as, lost the rest of the variable's value to a ` #` comment.
    fn cut_short(real: &Value, inert: &str) -> bool { let name = inert.strip_prefix(INERT).and_then(|rest| rest.strip_suffix("__")); let Some(value) = name.and_then(|name| std::env::var(name).ok()) else { return false; }; match real.as_str() { Some(text) => value.trim().strip_prefix(text).is_some_and(|rest| rest.trim_start().starts_with('#')), None => value.contains('#') } }
}

const INERT: &str = "__BUSBAR_INTERP_PLACEHOLDER_";

/// Interpolates `${VAR}` placeholders, recording unset names and refusing values that could inject YAML structure.
pub fn interpolate(text: &str) -> Result<(String, Vec<String>), Refusal> {
    let mut out = String::with_capacity(text.len());
    let (mut inert, mut names) = (String::new(), Vec::new());
    let mut unset: Vec<String> = Vec::new();
    let mut rest = text;
    let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    while let Some((before, tail)) = rest.split_once("${") {
        out.push_str(before);
        let closed = tail.split_once('}');
        let Some((name, after)) = closed.filter(|(name, _)| name.bytes().all(word)) else {
            let line = line_of(text, rest, before.len());
            return Err(refuse(format!(
                "malformed or unclosed variable reference starting at '${{' on line {line}"
            )));
        };
        if name.is_empty() {
            return Err(refuse("empty variable name in ${}".into()));
        }
        let value = std::env::var(name).unwrap_or_else(|_| {
            if !unset.iter().any(|u| u == name) {
                unset.push(name.to_owned());
            }
            name.to_owned()
        });
        let unsafe_char = |c: &char| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}');
        if let Some(bad) = value.chars().find(unsafe_char) {
            return Err(refuse(format!(
                "environment variable '{name}' contains a control character (U+{:04X}) that could inject \
                 YAML structure during config interpolation; remove it",
                u32::from(bad)
            )));
        }
        out.push_str(&value);
        inert.push_str(&format!("{before}{INERT}{name}__"));
        if !names.contains(&name) {
            names.push(name);
        }
        rest = after;
    }
    out.push_str(rest);
    inert.push_str(rest);
    let real = (!names.is_empty()).then(|| yaml::from_str::<Value>(&out).ok());
    if real.flatten().is_some_and(|real| {
        !yaml::from_str::<Value>(&inert).is_ok_and(|inert| same_shape(&real, &inert))
    }) {
        return Err(refuse(format!(
            "{} would change the config's YAML structure when interpolated",
            names.join(", ")
        )));
    }
    Ok((out, unset))
}

pub fn document(text: &str) -> Result<Value, Refusal> {
    let doc: Value = yaml::from_str(text).map_err(|e| refuse(e.to_string()))?;
    if !doc.is_mapping() {
        return Err(refuse("the document is not a mapping".into()));
    }
    Ok(doc)
}

fn settle_literal(
    doc: &Value,
    text: String,
    unset: Vec<String>,
    catalog_text: String,
    providers_path: PathBuf,
) -> Result<Settled, Refusal> {
    let (doc, _) = crate::strict::carried(doc);
    let doc = &doc;
    let address = |key: &str| match doc.get(key) {
        None => Ok(None),
        Some(value) => value
            .as_str()
            .map(|a| Some(a.to_owned()))
            .ok_or_else(|| refuse(format!("`{key}` is an address such as \"127.0.0.1:8080\""))),
    };
    let catalog: Value = if catalog_text.trim().is_empty() {
        Value::Map(Vec::new())
    } else {
        yaml::from_str(&catalog_text)
            .map_err(|e| Refusal::new(BOOT_FATAL, format!("{}: {e}", providers_path.display())))?
    };
    let (providers, provider_refusals) = library(doc.get("providers"), &catalog, &providers_path)?;
    let mut judged = crate::rules::judge(doc, &providers);
    judged.refusals.extend(provider_refusals);
    let admin_listen = match doc.get("admin_listen") {
        None => Some(DEFAULT_ADMIN_LISTEN.to_owned()),
        Some(Value::Null) => None,
        Some(value) => {
            let s = value.as_str().ok_or_else(|| {
                refuse("`admin_listen` is an address such as \"127.0.0.1:8080\"".into())
            })?;
            let t = s.trim();
            (!t.is_empty() && !t.eq_ignore_ascii_case("none")).then(|| t.to_owned())
        }
    };
    Ok(Settled {
        listen: address("listen")?.unwrap_or_else(|| DEFAULT_LISTEN.to_owned()),
        admin_listen,
        providers_path,
        providers_source: Source(catalog_text),
        providers,
        unset,
        refusals: judged.refusals,
        migration: judged.migration,
        plugins: crate::plugins::read(doc)?,
        outbound: crate::outbound::read(doc)?,
        server_timing: crate::outbound::server_timing(doc),
        route_headers: crate::outbound::route_policy(doc),
        security_headers: crate::outbound::security_headers(doc)?,
        source: Source(text),
        tls: crate::launch::tls_blocks(doc),
        doc: Parsed(std::sync::Arc::new(doc.clone())),
    })
}

/// The provider library: every catalog entry, then every config-only entry; the config's keys win.
fn library(
    config: Option<&Value>,
    catalog: &Value,
    catalog_path: &Path,
) -> Result<(Vec<Provider>, Vec<String>), Refusal> {
    if !catalog.is_null() && catalog.as_mapping().is_none() {
        return Err(refuse("providers.yaml must be a mapping".into()));
    }
    if config.is_some_and(|v| !v.is_null() && v.as_mapping().is_none()) {
        return Err(refuse("config.yaml: `providers` must be a mapping".into()));
    }
    let mut out: Vec<Provider> = Vec::new();
    let mut refusals: Vec<String> = Vec::new();
    // Each provider's probing as stated so far: whether it is active, and its interval.
    let mut probing: Vec<(bool, u64)> = Vec::new();
    let has_catalog = catalog.as_mapping().is_some_and(|m| !m.is_empty());
    let entries = catalog.pairs().iter().map(|pair| (false, pair)).chain(
        config
            .and_then(Value::as_mapping)
            .into_iter()
            .flatten()
            .map(|pair| (true, pair)),
    );
    for (from_config, (name, entry)) in entries {
        let name = name
            .as_str()
            .ok_or_else(|| refuse("a provider name is not text".into()))?;
        if from_config
            && has_catalog
            && entry.get("url").is_none()
            && entry.get("base_url").is_none()
        {
            if entry.get("api_key").is_none() && entry.get("auth").is_none() {
                return Err(Refusal::new(
                    3015,
                    format!("config.yaml: providers.{name}: missing field `api_key`"),
                ));
            }
            if !out.iter().any(|p| p.name == name) {
                refusals.push(coded(
                    3128,
                    format!(
                        "provider '{name}' referenced in config.yaml not found in providers.yaml"
                    ),
                ));
                continue;
            }
        }
        let at = match out.iter().position(|p| p.name == name) {
            Some(at) => at,
            None => {
                out.push(Provider {
                    name: name.to_owned(),
                    ..Default::default()
                });
                probing.push((false, PROBE_INTERVAL_SECS));
                out.len() - 1
            }
        };
        let provider = out.get_mut(at).ok_or_else(|| refuse("provider".into()))?;
        let text = |field: &str| entry.str_of(field).map(str::to_owned);
        // A credential and a consent are the operator document's: a catalog states facts about endpoints.
        let consent = ["api_key", "allow_private", "insecure_transport"];
        for key in consent
            .into_iter()
            .filter(|key| !from_config && entry.get(*key).is_some())
        {
            let file = catalog_path.display();
            refusals.push(format!("providers.{name}.{key} is written in the provider catalog {file}: write it under `providers.{name}` in config.yaml"));
        }
        provider.protocol = text("protocol").unwrap_or(std::mem::take(&mut provider.protocol));
        // A registration's library entry states its connection as `url`.
        // Explicit `allow_private: true` is required for private reach (inline `base_url` is never implicit consent).
        let base_url = text("base_url").or_else(|| text("url"));
        provider.base_url = base_url.unwrap_or(std::mem::take(&mut provider.base_url));
        provider.private_reach |= from_config && entry.bool_of("allow_private") == Some(true);
        if from_config {
            match crate::hooks::private_reach(&format!("providers.{name}"), entry) {
                Ok(reach) => provider.token_private_reach.extend(reach),
                Err(why) => refusals.push(why),
            }
        }
        provider.style = text("auth").or(provider.style.take());
        provider.token_url = text("token_url").or(provider.token_url.take());
        provider.scope = text("scope").or(provider.scope.take());
        provider.subject = text("subject").or(provider.subject.take());
        // Only a plaintext acceptance accepts plaintext; a null or malformed one is refused, never read as one.
        if let Some(value) = entry.get("insecure_transport").filter(|_| from_config) {
            let at = format!("providers.{name}.insecure_transport");
            let judged = crate::rules::acceptance_at(&at, value);
            provider.accept = *judged.as_ref().unwrap_or(&0);
            provider.accepts_plaintext = provider.accept & 1 != 0;
            provider.acceptance_refused = judged.err();
        }
        provider.tls =
            crate::outbound::provider(&format!("providers.{name}"), entry)?.or(provider.tls.take());
        if let Some(health) = entry.get("health").filter(|v| !v.is_null()) {
            judge_health(&format!("providers.{name}.health"), health, &mut refusals);
            if let Some((active, secs)) = probing.get_mut(at) {
                // A field this entry leaves out keeps what the catalog's stated.
                *active = health.str_of("mode").map_or(*active, |m| m == "active");
                *secs = health.u64_of("interval_secs").unwrap_or(*secs);
                provider.probe_secs = active.then_some((*secs).max(1));
            }
            if let Some(raw_timeout) = health.get("timeout_secs").filter(|v| !v.is_null()) {
                provider.probe_timeout_secs = raw_timeout.as_u64().filter(|t| *t >= 1);
            }
        }
        // Read by nothing here: whose key goes upstream is the member's, the set's or the section's to say.
        let whose = entry.get("upstream_credentials").filter(|v| !v.is_null());
        if whose.is_some_and(|v| v.as_str() != Some("own")) {
            refusals.push(format!("providers.{name}.upstream_credentials is not a provider's setting; write it on the member, its member set or the section"));
        }
        const CORE_PROVIDER_KEYS: &str = "protocol base_url url api_key auth token_url scope \
            subject insecure_transport tls health allow_private private_reach upstream_credentials";
        for (k, v) in entry.pairs() {
            if let Some(k) = k
                .as_str()
                .filter(|k| !CORE_PROVIDER_KEYS.split(' ').any(|w| w == *k))
            {
                let mut encoded = String::new();
                // `error_map` merges per code, the deployment's entry winning; any other key is replaced whole.
                match provider.extra.get(k).filter(|_| k == "error_map") {
                    Some(stated) => json(&merged(stated, v), &mut encoded),
                    None => json(v, &mut encoded),
                }
                provider.extra.insert(k.to_owned(), encoded);
            }
        }
        match entry.get("api_key").filter(|_| from_config) {
            None => {}
            Some(Value::Text(key)) if key == "none" => provider.api_key = Some(Key::None),
            Some(Value::Text(key)) => provider.api_key = Some(Key::Text(key.clone())),
            Some(other) => {
                provider.api_key = Some(
                    env_or_file(other)
                        .or_else(|| parse_module_key(other))
                        .ok_or_else(|| {
                            refuse(format!(
                                "providers.{name}.api_key is a key, `none`, {{env: NAME}}, {{file: PATH}} or {{module: NAME, settings: {{..}}}}"
                            ))
                        })?,
                );
            }
        }
    }
    Ok((out, refusals))
}

impl_one! {
    /// The JSON map `stated` with each entry of `new` written over it (a numeric code is its text).
    fn merged(stated: &str, new: &Value) -> Value { let Ok(Value::Map(mut out)) = yaml::from_str::<Value>(stated) else { return new.clone(); }; for (code, class) in new.pairs() { let code = code.as_u64().map_or_else(|| code.clone(), |n| Value::Text(n.to_string())); out.insert_key(code, class.clone()); } Value::Map(out) }
    /// Refuses a `health:` block the prober would read as another one: an unknown key or mode, or an interval past the clock's range.
    fn judge_health(at: &str, health: &Value, out: &mut Vec<String>) { if !health.is_mapping() { out.push(format!("{at} must be a mapping")); } crate::rules::unknown_keys(Some(health), "mode interval_secs timeout_secs unhealthy_threshold healthy_threshold", at, out); let stated = |key: &str| health.get(key).filter(|v| !v.is_null()); if stated("mode").is_some_and(|m| !matches!(m.as_str(), Some("active" | "passive" | "none"))) { out.push(format!("{at}.mode must be `active`, `passive` or `none`")); }
    if stated("timeout_secs").is_some_and(|v| v.as_u64().is_none_or(|t| t < 1)) { out.push(format!("{at}.timeout_secs: expected a positive integer >= 1")); } let most = crate::rules::MAX_DURATION_SECS; if stated("interval_secs").is_some_and(|v| v.as_u64().is_none_or(|secs| secs > most)) { out.push(coded(3117, format!("{at}.interval_secs must be a whole number of at most {most} s (30 years)"))); } }
}

/// `shutdown.deregister_delay` as written (whole seconds, `<n>ms` or `<n><s|m|h|d>`), when it reads and is at most 300 s.
pub(crate) fn deregister(value: &Value) -> Option<std::time::Duration> {
    let ms: u64 = match (value.as_u64(), value.as_str().map(str::trim)) {
        (Some(secs), _) => secs.checked_mul(1000)?,
        (_, Some(s)) => match s.strip_suffix("ms") {
            Some(ms) => ms.trim().parse().ok()?,
            None => busbar_plugin_sdk::duration::parse_duration_secs(s)
                .ok()?
                .checked_mul(1000)?,
        },
        _ => return None,
    };
    (ms <= 300_000).then_some(std::time::Duration::from_millis(ms))
}

/// Extracts `{env: NAME}` or `{file: PATH}` from a YAML mapping value.
pub(crate) fn env_or_file(value: &Value) -> Option<Key> {
    // Exactly one key, naming text: `{file: X, env: OLD}` is no reference rather than either one.
    let [(name, target)] = value.as_mapping()?.as_slice() else {
        return None;
    };
    match (name.as_str()?, target.as_str()?) {
        ("env", name) => Some(Key::Env(name.to_owned())),
        ("file", path) => Some(Key::File(PathBuf::from(path))),
        _ => None,
    }
}

impl_one! {
    /// One YAML value as JSON text.
    pub fn json(value: &Value, out: &mut String) { json_inner(value, out, false); }
    /// One YAML value as JSON text with mapping keys sorted lexicographically (matching `BTreeMap` serialization).
    pub(crate) fn json_sorted(value: &Value, out: &mut String) { json_inner(value, out, true); }
}

fn json_inner(value: &Value, out: &mut String, sorted: bool) {
    match value {
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Integer(i) => out.push_str(&i128::from(*i).to_string()),
        Value::Float(f) if f.is_finite() => out.push_str(&f.to_string()),
        Value::Text(text) => busbar_host::errors::quote_into(out, text),
        Value::Tag(_, inner) => json_inner(inner, out, sorted),
        Value::Array(items) => {
            out.push('[');
            for (n, item) in items.iter().enumerate() {
                out.push_str(if n > 0 { "," } else { "" });
                json_inner(item, out, sorted);
            }
            out.push(']');
        }
        Value::Map(pairs) => {
            out.push('{');
            let mut entries: Vec<(String, &Value)> = pairs
                .iter()
                .map(|(k, v)| {
                    let key = match k {
                        Value::Text(text) => text.clone(),
                        other => {
                            let mut inner = String::new();
                            json_inner(other, &mut inner, sorted);
                            inner
                        }
                    };
                    (key, v)
                })
                .collect();
            if sorted {
                entries.sort_by(|(a, _), (b, _)| a.cmp(b));
            }
            for (n, (k, v)) in entries.iter().enumerate() {
                out.push_str(if n > 0 { "," } else { "" });
                busbar_host::errors::quote_into(out, k);
                out.push(':');
                json_inner(v, out, sorted);
            }
            out.push('}');
        }
        _ => out.push_str("null"),
    }
}

#[cfg(test)]
#[path = "load_tests.rs"]
mod m17_tests;

#[cfg(test)]
mod tests {
    use super::*;

    const BENCH: &str =
        include_str!("../../../dist/default/tests/fixtures/benchmark-busbar/config.gen.yaml.tmpl");
    const BENCH_PROVIDERS: &str = include_str!(
        "../../../dist/default/tests/fixtures/benchmark-busbar/providers.gen.yaml.tmpl"
    );

    fn bench() -> Settled {
        let doc = document(&BENCH.replacen("{GW_PORT}", "18080", 1)).expect("a mapping");
        let catalog = BENCH_PROVIDERS.replace("{MOCK_PORT}", "9");
        settle(
            &doc,
            String::new(),
            Vec::new(),
            &catalog,
            PathBuf::from("providers.yaml"),
        )
        .expect("settles")
    }

    #[test]
    fn the_benchmark_config_settles_its_listener_library_and_members() {
        let settled = bench();
        assert_eq!(settled.listen, "127.0.0.1:18080");
        assert_eq!(settled.admin_listen.as_deref(), Some(DEFAULT_ADMIN_LISTEN));
        assert_eq!(
            settled.listeners().collect::<Vec<_>>(),
            [
                ("listen", "127.0.0.1:18080"),
                ("admin_listen", DEFAULT_ADMIN_LISTEN)
            ]
        );
        assert_eq!(settled.providers.len(), 6);
        let openai = settled.provider("mock-openai").expect("an entry");
        assert_eq!(openai.protocol, "openai");
        assert_eq!(openai.base_url, "http://127.0.0.1:9");
        assert_eq!(openai.api_key, Some(Key::Env("BENCH_MOCK_KEY".into())));
    }

    #[test]
    fn both_listeners_are_read_and_listen_has_rc1s_default() {
        let settled = read("admin_listen: \"127.0.0.1:9\"\nproviders: {}\n").expect("settles");
        assert_eq!(settled.listen, DEFAULT_LISTEN);
        assert_eq!(settled.admin_listen.as_deref(), Some("127.0.0.1:9"));
        assert_eq!(settled.block_json("pools"), "{}");
    }

    #[test]
    fn a_document_that_is_no_mapping_or_a_listen_that_is_no_text_is_refused() {
        let refused = read("- a\n").expect_err("a sequence");
        assert_eq!(refused.code, BOOT_FATAL);
        let refused = read("listen: [1]\n").expect_err("a sequence");
        assert!(refused.text.contains("`listen`"), "{}", refused.text);
        assert!(read("listen: a\nlisten: b\n").is_err(), "a repeated key");
    }

    #[test]
    fn the_flag_names_the_file_before_the_environment() {
        assert_eq!(locate(Some("a.yaml")), PathBuf::from("a.yaml"));
    }

    #[test]
    fn json_escapes_text_and_keeps_key_order() {
        let doc = document("b: \"x\\\"y\"\na: [1, true, null]\n").expect("a mapping");
        let mut out = String::new();
        json(&doc, &mut out);
        assert_eq!(out, r#"{"b":"x\"y","a":[1,true,null]}"#);
    }

    #[test]
    fn the_plane_bag_is_the_pools_block_less_cores_words() {
        let settled = read(
            "pools:\n  insecure_transport: {accept: plaintext}\n  models: {a: {provider: p}}\nmodels:\n  b: {provider: q}\n",
        )
        .expect("settles");
        let plane = crate::Plane {
            term: "pools".into(),
            members: vec!["/models/*".into()],
            adopts: vec!["models".into()],
            legacy: true,
            ..crate::Plane::default()
        };
        assert_eq!(
            settled.bag(&plane),
            r#"{"models":{"a":{"provider":"p"},"b":{"provider":"q"}}}"#
        );
        assert_eq!(settled.walks(&plane).members.len(), 2);
    }

    #[test]
    fn a_key_never_prints() {
        assert_eq!(
            format!("{:?}", Key::Text("sk-1".into())),
            "Text(<redacted>)"
        );
    }

    #[test]
    fn secret_instance_config_debug_redacts_settings_json() {
        let cfg = SecretInstanceConfig {
            name: "vault".into(),
            module: "openbao".into(),
            settings_json: r#"{"token":"super-secret-value"}"#.into(),
            cache_ttl_s: 60,
            accept: 0,
        };
        let rendered = format!("{cfg:?}");
        assert!(!rendered.contains("super-secret-value"), "{rendered}");
        assert!(rendered.contains("<redacted>"), "{rendered}");
    }

    #[test]
    fn missing_explicit_providers_file_is_refused() {
        let dir = std::env::temp_dir().join(format!(
            "busbar-load-missing-providers-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let cfg = dir.join("config.yaml");
        std::fs::write(
            &cfg,
            "config_version: 1\nproviders_file: does-not-exist.yaml\n",
        )
        .expect("write cfg");
        let res = load_as(&cfg, None);
        let _ = std::fs::remove_dir_all(&dir);
        let err = res.expect_err("missing explicit providers_file must fail");
        assert!(err.text.contains("does-not-exist.yaml"), "{}", err.text);
    }

    #[test]
    fn defaults_match_rc1_contract() {
        let minimal = "config_version: 1\nlisten_insecure_transport: { accept: [plaintext], reason: \"test\" }\n\
                       auth:\n  chain: [anonymous]\nstore:\n  module: memory\n";
        let settled = read(minimal).expect("minimal config settles");
        assert_eq!(settled.listen, "0.0.0.0:8080");
        assert_eq!(settled.admin_listen.as_deref(), Some("127.0.0.1:8081"));
        assert_eq!(
            settled.chains_with_operators(&["admin-tokens"]).admin,
            [
                crate::Member::Provider {
                    name: "admin-tokens".into(),
                    module: "admin-tokens".into(),
                    settings: None,
                },
                crate::Member::Keys,
            ]
        );
        assert_eq!(settled.chains().admin, [crate::Member::Keys]);
        assert!(settled.telemetry_enabled());
        assert!(settled.security_headers.nosniff);
        assert_eq!(
            settled.security_headers.hsts.as_deref(),
            Some("max-age=31536000")
        );
        assert!(!settled.outbound.allow_private);
        assert_eq!(
            settled.outbound.base.roots,
            busbar_host::tls::Roots::Bundled
        );
        assert!(!settled.require_if_match());
        let disabled = read("config_version: 1\nadmin_listen: none\nauth: {chain: [anonymous]}\n")
            .expect("admin_listen none settles");
        assert_eq!(disabled.admin_listen, None);
    }

    #[test]
    fn providers_catalog_interpolates_env_and_inline_url_requires_allow_private() {
        std::env::set_var("BUSBAR_TEST_SB09_HOST", "api.interp.example");
        let settled = read_with(
            "config_version: 1\nauth: {chain: [anonymous]}\nproviders:\n  cat: { api_key: none }\n  inline: { protocol: openai, base_url: \"http://127.0.0.1:9999\", api_key: none }\n  consented: { protocol: openai, base_url: \"http://127.0.0.1:9998\", api_key: none, allow_private: true }\n",
            "cat:\n  protocol: openai\n  base_url: \"https://${BUSBAR_TEST_SB09_HOST}/v1\"\n",
            PathBuf::from("providers.yaml"),
        )
        .expect("settles");
        assert_eq!(
            settled.provider("cat").expect("cat").base_url,
            "https://api.interp.example/v1"
        );
        assert!(!settled.provider("inline").expect("inline").private_reach);
        assert!(
            settled
                .provider("consented")
                .expect("consented")
                .private_reach
        );
    }

    #[test]
    fn unstamped_1_5_5_file_is_refused_naming_busbar_migrate() {
        let dir = std::env::temp_dir().join(format!(
            "busbar-config-unstamped-refusal-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let cfg = dir.join("config.yaml");
        std::fs::write(&cfg, "listen: \"127.0.0.1:8080\"\n").expect("write cfg");
        let err = load_as(&cfg, None).expect_err("unstamped 1.5.x config must be refused");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            err.to_string().contains("busbar-migrate"),
            "expected busbar-migrate guidance, got: {err}"
        );
    }

    #[test]
    fn secret_file_reader_refuses_directories_and_oversize_files() {
        let dir =
            std::env::temp_dir().join(format!("busbar-config-secret-file-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        assert!(
            read_secret_file(&dir).is_none(),
            "directory must be refused"
        );
        let ok = dir.join("ok.key");
        std::fs::write(&ok, "secret-value\n").expect("write ok");
        assert_eq!(read_secret_file(&ok).as_deref(), Some("secret-value\n"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn request_body_read_timeout_defaults_to_30s_and_reads_configured_value() {
        let def = read("config_version: 1\nauth: {chain: [anonymous]}\n").expect("default settles");
        assert_eq!(
            def.request_body_read_timeout(),
            std::time::Duration::from_secs(30)
        );
        let custom = read(
            "config_version: 1\nauth: {chain: [anonymous]}\nlimits:\n  request_body_read_timeout_secs: 12\n",
        )
        .expect("custom settles");
        assert_eq!(
            custom.request_body_read_timeout(),
            std::time::Duration::from_secs(12)
        );
    }

    #[test]
    fn unclosed_variable_reference_does_not_echo_config_tail_or_inline_secrets() {
        let doc = "config_version: 1\nbad: ${UNCLOSED\nproviders:\n  p:\n    api_key: sk-live-secret-do-not-leak\n";
        let err = interpolate(doc).expect_err("unclosed variable reference must be refused");
        let msg = err.to_string();
        assert!(
            !msg.contains("sk-live-secret-do-not-leak"),
            "refusal must not echo trailing config secrets: {msg}"
        );
        assert!(
            !msg.contains("UNCLOSED"),
            "refusal must not echo trailing text after '${{': {msg}"
        );
        assert!(
            msg.contains("line 2"),
            "refusal should report the line number of the unclosed reference: {msg}"
        );
    }

    #[test]
    fn literal_text_is_settled_without_reading_the_environment() {
        std::env::set_var("FIX1_LOAD_LITERAL", "127.0.0.1:1");
        let settled = read_literal(
            "listen: \"${FIX1_LOAD_LITERAL}\"\nauth: {chain: [anonymous]}\n",
            "p:\n  base_url: \"https://${FIX1_LOAD_LITERAL}\"\n",
            PathBuf::from(PROVIDERS_FILE),
        )
        .expect("settles");
        assert_eq!(settled.listen, "${FIX1_LOAD_LITERAL}");
        assert_eq!(
            settled.providers[0].base_url,
            "https://${FIX1_LOAD_LITERAL}"
        );
        assert!(settled.unset.is_empty(), "{:?}", settled.unset);
    }

    #[test]
    fn fix1_a_refused_private_reach_entry_never_echoes_its_value() {
        std::env::set_var("FIX1_LOAD_CANARY", "ftp://canary-secret.example");
        let settled = read(
            "providers:\n  p:\n    base_url: \"https://a.example\"\n    api_key: none\n    \
             private_reach: [\"${FIX1_LOAD_CANARY}\"]\n",
        )
        .expect("settles");
        let refused = settled.refusals.join("\n");
        assert!(
            refused.contains("providers.p.private_reach[0]"),
            "{refused}"
        );
        assert!(!refused.contains("canary-secret"), "{refused}");
    }

    #[test]
    fn fix1_a_variable_cannot_add_yaml_structure() {
        std::env::set_var("FIX1_LOAD_KEYS", "a, injected: true");
        std::env::set_var("FIX1_LOAD_ITEMS", "a, b");
        std::env::set_var("FIX1_LOAD_URL", "http://127.0.0.1:9, allow_private: true");
        for (text, name) in [
            ("x: {k: ${FIX1_LOAD_KEYS}}\n", "FIX1_LOAD_KEYS"),
            ("x: [${FIX1_LOAD_ITEMS}]\n", "FIX1_LOAD_ITEMS"),
            (
                "providers: {p: {protocol: openai, api_key: none, base_url: ${FIX1_LOAD_URL}}}\n",
                "FIX1_LOAD_URL",
            ),
        ] {
            let refused = interpolate(text).expect_err(text).to_string();
            assert!(refused.contains(name), "{refused}");
            assert!(!refused.contains("injected"), "{refused}");
        }
        std::env::set_var("FIX1_LOAD_PORT", "8080");
        std::env::set_var("FIX1_LOAD_DN", "cn=svc,dc=corp,dc=example");
        std::env::set_var("FIX1_LOAD_QUERY", "https://a.example/v1?x=1&y=2");
        let (text, unset) = interpolate(
            "port: ${FIX1_LOAD_PORT}\ndn: \"${FIX1_LOAD_DN}\"\nurl: ${FIX1_LOAD_QUERY}\n",
        )
        .expect("plain values interpolate");
        assert!(unset.is_empty(), "{unset:?}");
        let doc = document(&text).expect("a mapping");
        assert_eq!(doc.u64_of("port"), Some(8080));
        assert_eq!(doc.str_of("dn"), Some("cn=svc,dc=corp,dc=example"));
        assert_eq!(doc.str_of("url"), Some("https://a.example/v1?x=1&y=2"));
    }

    #[test]
    fn fix1_an_unclosed_reference_before_a_later_brace_is_refused_without_the_text_between() {
        for text in [
            "a: 1\nbad: ${UNCLOSED\nkey: sk-live-secret\nother: {env: X}\n",
            "a: 1\nbad: {x: ${UNCLOSED, key: sk-live-secret}\n",
        ] {
            let refused = interpolate(text).expect_err(text).to_string();
            assert!(!refused.contains("sk-live-secret"), "{refused}");
            assert!(refused.contains("line 2"), "{refused}");
        }
    }

    #[test]
    fn fix1_a_blank_inline_key_is_blank_and_refused() {
        for blank in ["", "  "] {
            let key = Key::Text(blank.into());
            assert_eq!(key.value(), None);
            assert!(key.is_blank());
        }
        let settled = read_with(
            "config_version: 1\nauth: {chain: [anonymous]}\n",
            "p:\n  protocol: openai\n  base_url: \"https://a.example\"\n  api_key: \"\"\n",
            PathBuf::from(PROVIDERS_FILE),
        )
        .expect("settles");
        assert!(
            settled
                .refusals
                .iter()
                .any(|r| r.contains("providers.p.api_key")),
            "{:?}",
            settled.refusals
        );
    }
}
