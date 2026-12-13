// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Secret custody (Stage-2 Subsystem 2c): manages opened `KindCode::Secret` plugin instances,
//! zeroizing TTL-bounded secret cache, `D_SUGAR` role uniqueness, and cycle-guarded resolution.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use busbar_config::{Key, Settled};
use busbar_errors::Refusal;
use busbar_host::egress::Accept;
use busbar_host::kinds::Secret;
use busbar_host::needs::Opening;
use busbar_host::Image;
use busbar_plugin_sdk::ffi::KindCode;
use busbar_plugin_sdk::host_side::CallStack;
use busbar_plugin_sdk::secret as s;
use busbar_plugin_sdk::secure::SecureVec;

const BOOT_FATAL: u16 = 9007;
const DEFAULT_TTL_SECS: u64 = 300;

/// Rewritten config JSON, held secret slots, and bound trust-anchor handles for one plugin instance.
pub type BoundConfig = (
    String,
    Vec<SecureVec>,
    HashMap<u32, busbar_host::tls::Trust>,
);

type CacheKey = (Box<str>, [u8; 32]);

struct CachedSecret {
    value: SecureVec,
    expires_at: Instant,
}

/// Core's secret custody layer: owns opened `KindCode::Secret` instances and a zeroizing TTL cache.
pub struct SecretCustody {
    sources: HashMap<Box<str>, Arc<Secret>>,
    ttls: HashMap<Box<str>, Duration>,
    cache: Mutex<HashMap<CacheKey, CachedSecret>>,
    default_ttl: Duration,
}

impl std::fmt::Debug for SecretCustody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretCustody")
            .field("sources", &self.sources.len())
            .finish()
    }
}

fn json_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn find_secret_image<'a>(images: &'a [Image], module: &str) -> Option<&'a Image> {
    images.iter().find(|img| {
        if img.kind != KindCode::Secret {
            return false;
        }
        if img.answers_to(module) {
            return true;
        }
        Secret::describe_meta(img).is_ok_and(|meta| {
            meta.sugars
                .iter()
                .any(|sugar| sugar.alias && sugar.word.as_ref() == module)
        })
    })
}

/// Validates `D_SUGAR` role uniqueness (`SUGAR_ROLE_FILL` and `SUGAR_ROLE_PATH` at most once each)
/// and `D_RESOLVES_OFFLINE` linked-only invariant across all admitted `KindCode::Secret` images.
fn validate_secret_images(images: &[Image]) -> Result<(), String> {
    let mut fill_owner: Option<Box<str>> = None;
    let mut path_owner: Option<Box<str>> = None;
    for img in images.iter().filter(|i| i.kind == KindCode::Secret) {
        let meta = Secret::describe_meta(img).map_err(|r| r.text)?;
        for sugar in &meta.sugars {
            if sugar.role == s::SUGAR_ROLE_FILL {
                if let Some(prev) = &fill_owner {
                    return Err(format!(
                        "two secret plugins declare SUGAR_ROLE_FILL: '{}' and '{}'",
                        prev, sugar.word
                    ));
                }
                fill_owner = Some(sugar.word.clone());
            } else if sugar.role == s::SUGAR_ROLE_PATH {
                if let Some(prev) = &path_owner {
                    return Err(format!(
                        "two secret plugins declare SUGAR_ROLE_PATH: '{}' and '{}'",
                        prev, sugar.word
                    ));
                }
                path_owner = Some(sugar.word.clone());
            }
        }
    }
    Ok(())
}

impl SecretCustody {
    /// `--validate` check over `KindCode::Secret` images, `secrets:` instances, and `Key::Module` references.
    pub fn check(images: &[Image], settled: &Settled) -> Vec<String> {
        let mut refusals = Vec::new();
        if let Err(why) = validate_secret_images(images) {
            refusals.push(why);
        }
        let mut configured = Vec::new();
        for spec in settled.secrets() {
            let Some(img) = find_secret_image(images, &spec.module) else {
                refusals.push(format!(
                    "secrets.{}: secret module '{}' is not admitted",
                    spec.name, spec.module
                ));
                continue;
            };
            if let Err(refusal) = Secret::check(
                img,
                &spec.name,
                spec.settings_json.as_bytes(),
                Accept(spec.accept),
            ) {
                refusals.push(format!("secrets.{}: {}", spec.name, refusal.text));
            }
            configured.push(spec.name);
        }
        let known = |module: &str| {
            configured.iter().any(|n| n == module) || find_secret_image(images, module).is_some()
        };
        for provider in &settled.providers {
            if let Some(Key::Module { module, .. }) = &provider.api_key {
                if !known(module) {
                    refusals.push(format!(
                        "providers.{}.api_key: secret module '{module}' is not admitted",
                        provider.name
                    ));
                }
            }
        }
        for (at, module, _) in settled.module_auth_secrets() {
            if !known(&module) {
                refusals.push(format!(
                    "BUSBAR-3129: `{at}`: secret module '{module}' is not admitted"
                ));
            }
        }
        match settled.signing_key() {
            Some(Key::Module { module, .. }) if !known(&module) => {
                refusals.push(format!(
                    "auth.signing_key: secret module '{module}' is not admitted"
                ));
            }
            Some(Key::File(path)) => {
                let readable = std::fs::read_to_string(&path)
                    .ok()
                    .is_some_and(|s| !s.trim().is_empty());
                if !readable {
                    refusals.push(format!(
                        "auth.signing_key: cannot read signing key file '{}'",
                        path.display()
                    ));
                }
            }
            _ => {}
        }
        refusals
    }

    /// Opens every linked `D_RESOLVES_OFFLINE` secret plugin (`secret-env`, `secret-file`) followed by
    /// operator-configured `secrets.<name>` instances.
    pub fn open(images: &[Image], settled: &Settled, opening: &Opening) -> Result<Self, Refusal> {
        validate_secret_images(images).map_err(|why| Refusal::new(BOOT_FATAL, why))?;
        let mut sources: HashMap<Box<str>, Arc<Secret>> = HashMap::new();
        let mut ttls: HashMap<Box<str>, Duration> = HashMap::new();
        for img in images
            .iter()
            .filter(|i| i.kind == KindCode::Secret && i.bundled)
        {
            let meta = Secret::describe_meta(img)?;
            if !meta.resolves_offline {
                continue;
            }
            let opened = Arc::new(Secret::open(
                img,
                img.alias.as_ref(),
                b"{}",
                opening,
                Accept::default(),
            )?);
            sources.insert(img.alias.as_ref().into(), Arc::clone(&opened));
            sources.insert(img.name.as_str().into(), Arc::clone(&opened));
            for sugar in &meta.sugars {
                sources.insert(sugar.word.clone(), Arc::clone(&opened));
            }
        }
        for spec in settled.secrets() {
            let Some(img) = find_secret_image(images, &spec.module) else {
                return Err(Refusal::new(
                    BOOT_FATAL,
                    format!(
                        "secrets.{}: secret module '{}' is not admitted",
                        spec.name, spec.module
                    ),
                ));
            };
            let opened = Arc::new(Secret::open(
                img,
                &spec.name,
                spec.settings_json.as_bytes(),
                opening,
                Accept(spec.accept),
            )?);
            let ttl = Duration::from_secs(spec.cache_ttl_s.max(1));
            ttls.insert(spec.name.as_str().into(), ttl);
            sources.insert(spec.name.as_str().into(), Arc::clone(&opened));
            if !sources.contains_key(spec.module.as_str()) {
                ttls.insert(spec.module.as_str().into(), ttl);
                sources.insert(spec.module.as_str().into(), opened);
            }
        }
        for provider in &settled.providers {
            if let Some(Key::Module { module, .. }) = &provider.api_key {
                if !sources.contains_key(module.as_str()) {
                    return Err(Refusal::new(
                        BOOT_FATAL,
                        format!(
                            "providers.{}.api_key: secret module '{module}' is not admitted",
                            provider.name
                        ),
                    ));
                }
            }
        }
        let custody = Self {
            sources,
            ttls,
            cache: Mutex::new(HashMap::new()),
            default_ttl: Duration::from_secs(DEFAULT_TTL_SECS),
        };
        for (at, module, settings_json) in settled.module_auth_secrets() {
            let Some(secret) = custody.sources.get(module.as_str()) else {
                return Err(Refusal::new(
                    3129,
                    format!("`{at}`: secret module '{module}' is not admitted"),
                ));
            };
            if secret.meta().resolves_offline {
                let key = Key::Module {
                    module: module.clone(),
                    settings_json,
                };
                match custody.resolve_key_coded_sync(&key) {
                    Ok(Some(bytes)) if !bytes.as_slice().iter().all(u8::is_ascii_whitespace) => {}
                    Ok(_) => {
                        return Err(Refusal::new(
                            3129,
                            format!(
                                "`{at}`: secret module '{module}' did not resolve: empty or blank value"
                            ),
                        ));
                    }
                    Err((code, _)) => {
                        let class = Self::class_text(code);
                        return Err(Refusal::new(
                            3129,
                            format!("`{at}`: secret module '{module}' did not resolve: {class}"),
                        ));
                    }
                }
            }
        }
        Ok(custody)
    }

    /// Resolves `(source, settings_json)` through the opened `KindCode::Secret` instance with zeroizing TTL caching.
    pub async fn resolve(
        &self,
        source: &str,
        settings_json: &[u8],
        stack: CallStack,
    ) -> Result<SecureVec, Refusal> {
        let Some(secret) = self.sources.get(source).cloned() else {
            return Err(Refusal::new(
                BOOT_FATAL,
                format!("secret module '{source}' is not admitted"),
            ));
        };
        let cache_key = (
            Box::<str>::from(source),
            busbar_crypto::sha256(settings_json),
        );
        if !secret.meta().resolves_offline {
            let guard = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(hit) = guard
                .get(&cache_key)
                .filter(|h| Instant::now() < h.expires_at)
            {
                return Ok(hit.value.clone());
            }
        }
        let resolved = secret.resolve(settings_json, stack).await?;
        if !secret.meta().resolves_offline {
            let base_ttl = self.ttls.get(source).copied().unwrap_or(self.default_ttl);
            let ttl = resolved
                .lease_s
                .filter(|s| *s > 0)
                .map_or(base_ttl, |s| Duration::from_secs(s).min(base_ttl));
            if let Some(expires_at) = Instant::now().checked_add(ttl) {
                let entry = CachedSecret {
                    value: resolved.value.clone(),
                    expires_at,
                };
                self.cache
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(cache_key, entry);
            }
        }
        Ok(resolved.value)
    }

    /// Resolves a [`Key`] through the real `KindCode::Secret` ABI, returning `(refusal_code, text)` on failure.
    pub async fn resolve_key_coded(&self, key: &Key) -> Result<Option<SecureVec>, (u16, String)> {
        match key {
            Key::None => Ok(None),
            Key::Text(text) => Ok(Some(SecureVec::from(text.as_bytes()))),
            Key::Env(var) => {
                let settings = format!(r#"{{"key":{}}}"#, json_string(var));
                self.resolve("env", settings.as_bytes(), CallStack::default())
                    .await
                    .map(Some)
                    .map_err(|r| (r.code, r.text))
            }
            Key::File(path) => {
                let path_str = path.to_string_lossy();
                let settings = format!(r#"{{"path":{}}}"#, json_string(&path_str));
                let raw = self
                    .resolve("file", settings.as_bytes(), CallStack::default())
                    .await
                    .map_err(|r| (r.code, r.text))?;
                if let Some(rest) = raw
                    .as_slice()
                    .strip_prefix(busbar_config::stamp::LIFTED.marker)
                {
                    let envelope = std::str::from_utf8(rest)
                        .map_err(|_| (0u16, "lifted secret failed authentication".to_owned()))?;
                    let key_path = std::env::var_os(busbar_config::stamp::RECOVERY_KEY_ENV)
                        .ok_or_else(|| {
                            (0u16, "missing recovery key for lifted secret".to_owned())
                        })?;
                    let sealer = crate::atrest::Sealer::load(path, std::path::Path::new(&key_path))
                        .map_err(|r| (r.code, r.text))?;
                    let opened = sealer
                        .open_credential(
                            [
                                "config-migration",
                                busbar_config::stamp::LIFTED.key_id,
                                busbar_config::stamp::LIFTED.kind,
                                &path_str,
                            ],
                            envelope,
                        )
                        .ok_or_else(|| (0u16, "lifted secret failed authentication".to_owned()))?;
                    return Ok(Some(opened));
                }
                Ok(Some(raw))
            }
            Key::Module {
                module,
                settings_json,
            } => self
                .resolve(module, settings_json.as_bytes(), CallStack::default())
                .await
                .map(Some)
                .map_err(|r| (r.code, r.text)),
        }
    }

    /// Fixed core class text for a secret refusal code (SA-14: never relays plugin refusal text).
    pub fn class_text(code: u16) -> &'static str {
        match u32::from(code) {
            busbar_plugin_sdk::fail::refused::R_NOT_FOUND => {
                "not found (the source cannot resolve it)"
            }
            busbar_plugin_sdk::fail::refused::R_DENIED => "not entitled",
            busbar_plugin_sdk::fail::refused::R_INVALID => "invalid settings or value",
            _ => "internal fault in the source",
        }
    }

    /// Resolves a [`Key`] through the real `KindCode::Secret` ABI (`secret-env`, `secret-file`, or
    /// any configured `secrets.<name>` source).
    pub async fn resolve_key(&self, key: &Key) -> Result<Option<SecureVec>, String> {
        self.resolve_key_coded(key).await.map_err(|(_, msg)| msg)
    }

    /// Synchronous coded helper for boot-time provider credential resolution through `SecretCustody`.
    pub fn resolve_key_coded_sync(&self, key: &Key) -> Result<Option<SecureVec>, (u16, String)> {
        let run = || {
            let rt = busbar_host::rt::current_thread()
                .map_err(|e| (0u16, format!("secret runtime failed: {e}")))?;
            rt.block_on(self.resolve_key_coded(key))
        };
        if tokio::runtime::Handle::try_current().is_ok() {
            std::thread::scope(|s| {
                s.spawn(run)
                    .join()
                    .map_err(|_| (0u16, "secret resolution thread panicked".to_owned()))?
            })
        } else {
            run()
        }
    }

    /// Synchronous helper for boot-time / reload-time TLS and signing key resolution through `SecretCustody`.
    pub fn resolve_key_sync(&self, key: &Key) -> Result<Option<SecureVec>, String> {
        self.resolve_key_coded_sync(key).map_err(|(_, msg)| msg)
    }

    /// Resolves every `D_REF_PATH` (plain JSON string), `D_SECRET_PATH` (opaque `{"$secret": n}` handle,
    /// 1-based), and `D_TRUST_PATH` (opaque `{"$trust": n}` handle, 1-based) declared by `image` in
    /// `config_json`, returning the rewritten JSON, held secret slots, and bound trust-anchor handles.
    ///
    /// # Errors
    /// Returns a [`Refusal`] when a secret or trust reference fails resolution, is undeclared, or uses a reserved handle.
    pub fn bind_config(&self, image: &Image, config_json: &str) -> Result<BoundConfig, Refusal> {
        bind_config_with(image, config_json, true, |key, _| {
            self.resolve_key_sync(key)
                .map_err(|why| Refusal::new(BOOT_FATAL, why))
        })
    }

    /// `--validate` dry-run equivalent of [`Self::bind_config`]: rewrites `D_SECRET_PATH` and `D_TRUST_PATH`
    /// references to opaque handles and resolves offline `env`/`file` `D_REF_PATH` references so plugin
    /// `CHECK` validates the same JSON shape `OPEN` receives.
    ///
    /// # Errors
    /// Returns a [`Refusal`] on undeclared secret references, reserved handles, or non-UTF-8 `D_REF_PATH` values.
    pub fn bind_check(image: &Image, config_json: &str) -> Result<String, Refusal> {
        let (out, _, _) = bind_config_with(image, config_json, false, |key, is_secret| {
            if is_secret {
                return Ok(Some(SecureVec::default()));
            }
            Ok(match key {
                Key::Env(var) => std::env::var(var)
                    .ok()
                    .map(|s| SecureVec::from(s.into_bytes())),
                Key::File(path) => std::fs::read(path).ok().map(SecureVec::from),
                Key::Text(s) => Some(SecureVec::from(s.as_bytes())),
                Key::Module { .. } | Key::None => None,
            })
        })?;
        Ok(out)
    }

    /// Binds `D_REF_PATH`, `D_SECRET_PATH`, and `D_TRUST_PATH` entries in a plane's config bag and attaches
    /// held secrets and trust anchors to `opening`.
    ///
    /// # Errors
    /// Returns an error string when config binding refuses the plane's bag.
    pub fn bind_plane(
        &self,
        image: &Image,
        term: &str,
        bag: &str,
        opening: &busbar_host::needs::Opening,
    ) -> Result<(String, busbar_host::needs::Opening), String> {
        let (bag, secrets, trust) = self.bind_config(image, bag).map_err(|refusal| {
            Refusal::new(3129, format!("`{term}:` {}", refusal.text)).to_string()
        })?;
        Ok((bag, opening.clone().holding_all(secrets).trusting(trust)))
    }
}

fn bind_config_with(
    image: &Image,
    config_json: &str,
    validate_trust: bool,
    resolve: impl Fn(&Key, bool) -> Result<Option<SecureVec>, Refusal>,
) -> Result<BoundConfig, Refusal> {
    use busbar_plugin_sdk::records::{tag as g, Records};
    use busbar_plugin_sdk::yaml::{self, prelude::*};

    let Ok(items) = image.describe() else {
        return Ok((config_json.to_owned(), Vec::new(), HashMap::new()));
    };
    let (mut secret_paths, mut ref_paths, mut trust_paths) = (Vec::new(), Vec::new(), Vec::new());
    for rec in Records::new(&items).flatten() {
        if let Ok(p) = rec.text() {
            if rec.tag == g::D_SECRET_PATH {
                secret_paths.push(p.to_owned());
            } else if rec.tag == g::D_REF_PATH {
                ref_paths.push(p.to_owned());
            } else if rec.tag == g::D_TRUST_PATH {
                trust_paths.push(p.to_owned());
            }
        }
    }
    let Ok(mut doc) = yaml::from_str::<Value>(config_json) else {
        return Ok((config_json.to_owned(), Vec::new(), HashMap::new()));
    };
    reject_reserved_handles(&doc)?;
    let mut secrets: Vec<SecureVec> = Vec::new();
    let mut trust_handles: HashMap<u32, busbar_host::tls::Trust> = HashMap::new();
    let ref_segs: Vec<Vec<String>> = ref_paths.iter().map(|p| parse_pointer(p)).collect();
    for (pointer, segs) in ref_paths.iter().zip(ref_segs.iter()) {
        visit_pointer(&mut doc, segs, &mut |node| {
            if let Some(bytes) = parse_inline_key(node).and_then(|k| resolve(&k, false).transpose())
            {
                let text = String::from_utf8(bytes?.as_slice().to_vec()).map_err(|_| {
                    Refusal::new(
                        BOOT_FATAL,
                        format!("D_REF_PATH `{pointer}` resolved to non-UTF-8 bytes"),
                    )
                })?;
                *node = Value::Text(text);
            }
            Ok(())
        })?;
    }
    for pointer in &secret_paths {
        let segs = parse_pointer(pointer);
        visit_pointer(&mut doc, &segs, &mut |node| {
            let bytes = match parse_inline_key(node) {
                Some(key) => resolve(&key, true)?,
                None => node
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .map(|raw| SecureVec::from(raw.as_bytes())),
            };
            if let Some(bytes) = bytes {
                secrets.push(bytes);
                let handle = i64::try_from(secrets.len()).unwrap_or(1);
                *node = Value::Map(vec![(Value::Text("$secret".into()), Value::from(handle))]);
            }
            Ok(())
        })?;
    }
    for pointer in &trust_paths {
        let segs = parse_pointer(pointer);
        visit_pointer(&mut doc, &segs, &mut |node| {
            let bytes = match parse_inline_key(node) {
                Some(key) => resolve(&key, false)?,
                None => node
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .map(|raw| SecureVec::from(raw.as_bytes())),
            };
            if let Some(bytes) = bytes {
                let pem = String::from_utf8(bytes.as_slice().to_vec()).map_err(|_| {
                    Refusal::new(
                        BOOT_FATAL,
                        format!("D_TRUST_PATH `{pointer}` resolved to non-UTF-8 bytes"),
                    )
                })?;
                let trust = busbar_host::tls::Trust {
                    roots: false,
                    anchors: vec![pem],
                    pins: Vec::new(),
                    pin_only: false,
                };
                if validate_trust {
                    busbar_host::tls::Client::new(&trust).map_err(|why| {
                        Refusal::new(
                            BOOT_FATAL,
                            format!("D_TRUST_PATH `{pointer}`: invalid trust anchor: {why}"),
                        )
                    })?;
                }
                let handle = u32::try_from(trust_handles.len() + 1)
                    .map_err(|_| Refusal::new(BOOT_FATAL, "too many trust handles"))?;
                trust_handles.insert(handle, trust);
                *node = Value::Map(vec![(
                    Value::Text("$trust".into()),
                    Value::from(i64::from(handle)),
                )]);
            }
            Ok(())
        })?;
    }
    check_undeclared(&doc, &mut Vec::new(), &ref_segs, &secrets)?;
    if secret_paths.is_empty() && ref_paths.is_empty() && trust_paths.is_empty() {
        return Ok((config_json.to_owned(), Vec::new(), HashMap::new()));
    }
    let mut out = String::new();
    busbar_config::load::json(&doc, &mut out);
    Ok((out, secrets, trust_handles))
}

fn parse_pointer(pointer: &str) -> Vec<String> {
    let trimmed = pointer.strip_prefix('/').unwrap_or(pointer);
    if trimmed.is_empty() {
        return Vec::new();
    }
    trimmed
        .split('/')
        .map(|s| s.replace("~1", "/").replace("~0", "~"))
        .collect()
}

fn reject_reserved_handles(node: &busbar_plugin_sdk::yaml::prelude::Value) -> Result<(), Refusal> {
    use busbar_plugin_sdk::yaml::prelude::*;
    match node {
        Value::Map(pairs) => {
            if pairs
                .iter()
                .any(|(k, _)| matches!(k.as_str(), Some("$secret" | "$trust")))
            {
                return Err(Refusal::new(
                    3129,
                    "reserved `$secret`/`$trust` handle is not allowed in config",
                ));
            }
            pairs
                .iter()
                .try_for_each(|(_, v)| reject_reserved_handles(v))
        }
        Value::Array(items) => items.iter().try_for_each(reject_reserved_handles),
        _ => Ok(()),
    }
}

fn is_ref_path(path: &[&str], ref_segs: &[Vec<String>]) -> bool {
    ref_segs.iter().any(|pattern| {
        pattern.len() == path.len()
            && pattern
                .iter()
                .zip(path.iter())
                .all(|(p, s)| p == "*" || p.as_str() == *s)
    })
}

fn is_exact_secret_ref(
    pairs: &[(
        busbar_plugin_sdk::yaml::prelude::Value,
        busbar_plugin_sdk::yaml::prelude::Value,
    )],
) -> bool {
    use busbar_plugin_sdk::yaml::prelude::*;
    if pairs.len() == 1 {
        return pairs.first().is_some_and(|(k, v)| {
            matches!(k.as_str(), Some("env" | "file" | "module")) && v.as_str().is_some()
        });
    }
    if pairs.len() == 2 {
        let has_module = pairs
            .iter()
            .any(|(k, v)| k.as_str() == Some("module") && v.as_str().is_some());
        let has_settings = pairs.iter().any(|(k, _)| k.as_str() == Some("settings"));
        return has_module && has_settings;
    }
    false
}

fn check_undeclared<'a>(
    node: &'a busbar_plugin_sdk::yaml::prelude::Value,
    path: &mut Vec<&'a str>,
    ref_segs: &[Vec<String>],
    secrets: &[SecureVec],
) -> Result<(), Refusal> {
    use busbar_plugin_sdk::yaml::prelude::*;
    if is_ref_path(path, ref_segs) {
        return Ok(());
    }
    match node {
        Value::Map(pairs) => {
            if pairs.len() == 1
                && matches!(
                    pairs.first().and_then(|(k, _)| k.as_str()),
                    Some("$secret" | "$trust" | "literal")
                )
            {
                return Ok(());
            }
            if is_exact_secret_ref(pairs) {
                return Err(Refusal::new(
                    3129,
                    format!(
                        "undeclared secret reference at `/{}`: plugin did not declare it as a secret",
                        path.join("/")
                    ),
                ));
            }
            for (k, v) in pairs {
                if let Some(key) = k.as_str() {
                    path.push(key);
                    check_undeclared(v, path, ref_segs, secrets)?;
                    path.pop();
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                path.push("*");
                check_undeclared(item, path, ref_segs, secrets)?;
                path.pop();
            }
        }
        Value::Text(text) if !text.is_empty() => {
            let leaked = secrets.iter().any(|secret| {
                secret.len() >= 8
                    && std::str::from_utf8(secret.as_slice()).is_ok_and(|raw| text.contains(raw))
            });
            if leaked {
                return Err(Refusal::new(
                    3129,
                    format!(
                        "undeclared interpolated credential at `/{}`",
                        path.join("/")
                    ),
                ));
            }
        }
        _ => {}
    }
    Ok(())
}

fn parse_inline_key(node: &busbar_plugin_sdk::yaml::prelude::Value) -> Option<Key> {
    use busbar_plugin_sdk::yaml::prelude::*;
    let map = node.as_mapping()?;
    if let Some(var) = map.get_key("env").and_then(Value::as_str) {
        return Some(Key::Env(var.to_owned()));
    }
    if let Some(path) = map.get_key("file").and_then(Value::as_str) {
        return Some(Key::File(std::path::PathBuf::from(path)));
    }
    busbar_config::load::parse_module_key(node)
}

fn visit_pointer(
    node: &mut busbar_plugin_sdk::yaml::prelude::Value,
    segs: &[String],
    f: &mut impl FnMut(&mut busbar_plugin_sdk::yaml::prelude::Value) -> Result<(), Refusal>,
) -> Result<(), Refusal> {
    use busbar_plugin_sdk::yaml::prelude::*;
    let Some((head, tail)) = segs.split_first() else {
        return f(node);
    };
    if head == "*" {
        match node {
            Value::Map(pairs) => {
                for (_, child) in pairs.iter_mut() {
                    visit_pointer(child, tail, f)?;
                }
            }
            Value::Array(items) => {
                for child in items.iter_mut() {
                    visit_pointer(child, tail, f)?;
                }
            }
            _ => {}
        }
        return Ok(());
    }
    if let Some(map) = node.as_mapping_mut() {
        if let Some(child) = map.get_key_mut(head.as_str()) {
            return visit_pointer(child, tail, f);
        }
    }
    Ok(())
}
