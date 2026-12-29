// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Secret custody: opened `KindCode::Secret` instances, zeroizing TTL cache, `D_SUGAR` role uniqueness,
//! and cycle-guarded resolution.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use busbar_config::{Key, Settled};
use busbar_host::egress::Accept;
use busbar_host::errors::Refusal;
use busbar_host::kinds::Secret;
use busbar_host::needs::Opening;
use busbar_host::tls;
use busbar_host::Image;
use busbar_plugin_sdk::fail::refused;
use busbar_plugin_sdk::ffi::KindCode;
use busbar_plugin_sdk::host_side::CallStack;
use busbar_plugin_sdk::records::{tag as g, Records};
use busbar_plugin_sdk::secret as s;
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::yaml::{self, prelude::*};

const BOOT_FATAL: u16 = 9007;
const DEFAULT_TTL_SECS: u64 = 300;
const MAX_CACHE_ENTRIES: usize = 1024;

/// Rewritten config JSON, held secret slots, and bound trust-anchor handles for one plugin instance.
pub type BoundConfig = (String, Vec<SecureVec>, HashMap<u32, tls::Trust>);

type CacheKey = (Box<str>, [u8; 32]);

struct CachedSecret {
    value: SecureVec,
    expires_at: Instant,
}

impl_one! {
    fn fatal(msg: impl Into<String>) -> Refusal { Refusal::new(BOOT_FATAL, msg.into()) }
    fn cfg_err(msg: impl Into<String>) -> Refusal { Refusal::new(3129, msg.into()) }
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

pub(crate) fn find_secret_image<'a>(images: &'a [Image], module: &str) -> Option<&'a Image> {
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
    let (mut fill_owner, mut path_owner): (Option<Box<str>>, Option<Box<str>>) = (None, None);
    let claim = |slot: &mut Option<Box<str>>, label: &str, word: &str| {
        if let Some(prev) = slot.as_ref() {
            let why = format!("two secret plugins declare {label}: '{prev}' and '{word}'");
            return Err(why);
        }
        *slot = Some(Box::from(word));
        Ok(())
    };
    for img in images.iter().filter(|i| i.kind == KindCode::Secret) {
        for sugar in &Secret::describe_meta(img).map_err(|r| r.text)?.sugars {
            match sugar.role {
                s::SUGAR_ROLE_FILL => claim(&mut fill_owner, "SUGAR_ROLE_FILL", &sugar.word)?,
                s::SUGAR_ROLE_PATH => claim(&mut path_owner, "SUGAR_ROLE_PATH", &sugar.word)?,
                _ => {}
            }
        }
    }
    Ok(())
}

impl SecretCustody {
    /// `--validate` check over `KindCode::Secret` images, `secrets:` instances, and `Key::Module` references.
    pub fn check(images: &[Image], settled: &Settled) -> Vec<String> {
        let mut refusals = validate_secret_images(images)
            .err()
            .into_iter()
            .collect::<Vec<_>>();
        let mut configured = Vec::new();
        for spec in settled.secrets() {
            let Some(img) = find_secret_image(images, &spec.module) else {
                refusals.push(format!(
                    "secrets.{}: secret module '{}' is not admitted",
                    spec.name, spec.module
                ));
                continue;
            };
            if let Err(r) = Self::check_own(img, &spec) {
                refusals.push(format!("secrets.{}: {}", spec.name, r.text));
            }
            configured.extend([spec.name, spec.module]);
        }
        // A module no `secrets:` entry configures is opened at boot only when compiled in and offline.
        let opened = |img: &Image| {
            let offline = || Secret::describe_meta(img).is_ok_and(|meta| meta.resolves_offline);
            (img.bundled || img.first_party) && offline()
        };
        let known = |m: &str| {
            configured.iter().any(|n| n == m) || find_secret_image(images, m).is_some_and(opened)
        };
        for p in &settled.providers {
            if let Some(Key::Module { module, .. }) = &p.api_key {
                if !known(module) {
                    refusals.push(format!(
                        "providers.{}.api_key: secret module '{module}' is not admitted",
                        p.name
                    ));
                }
            }
        }
        for (at, m, _) in settled.module_auth_secrets() {
            if !known(&m) {
                let said = format!("BUSBAR-3129: `{at}`: secret module '{m}' is not admitted");
                refusals.push(said);
            }
        }
        refusals.extend(Self::unserved_signing(settled, known));
        match settled.signing_key() {
            Some(Key::File(path))
                if !busbar_config::read_secret_bytes(&path)
                    .map(SecureVec::from)
                    .is_some_and(|key| !key.as_slice().trim_ascii().is_empty()) =>
            {
                refusals.push(format!(
                    "auth.signing_key: cannot read signing key file '{}'",
                    path.display()
                ));
            }
            _ => {}
        }
        refusals
    }

    pub fn open(images: &[Image], settled: &Settled, opening: &Opening) -> Result<Self, Refusal> {
        validate_secret_images(images).map_err(fatal)?;
        let (mut sources, mut ttls) = (HashMap::new(), HashMap::new());
        let referenced =
            |w: &str| settled.source.0.contains(w) || settled.providers_source.0.contains(w);
        for img in images
            .iter()
            .filter(|i| i.kind == KindCode::Secret && (i.bundled || i.first_party))
        {
            let meta = Secret::describe_meta(img)?;
            if !meta.resolves_offline
                || !(settled.source.0.is_empty()
                    || referenced(img.alias.as_ref())
                    || referenced(&img.name)
                    || (img.alias.as_ref() == "env" && referenced("${"))
                    || meta.sugars.iter().any(|s| referenced(&s.word))
                    || settled.secrets().iter().any(|s| img.answers_to(&s.module))
                    || settled
                        .module_auth_secrets()
                        .iter()
                        .any(|(_, m, _)| img.answers_to(m)))
            {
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
                return Err(fatal(format!(
                    "secrets.{}: secret module '{}' is not admitted",
                    spec.name, spec.module
                )));
            };
            let (config, held) = Self::bind_own(img, &spec, opening)?;
            let held = held.reaching(settled.private_reach(&["secrets", &spec.name]));
            let opened = Arc::new(Secret::open(
                img,
                &spec.name,
                config.as_bytes(),
                &held,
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
        for p in &settled.providers {
            if let Some(Key::Module { module, .. }) = &p.api_key {
                if !sources.contains_key(module.as_str()) {
                    return Err(fatal(format!(
                        "providers.{}.api_key: secret module '{module}' is not admitted",
                        p.name
                    )));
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
                let why = format!("`{at}`: secret module '{module}' is not admitted");
                return Err(cfg_err(why));
            };
            if secret.meta().resolves_offline {
                match custody.resolve_key_coded_sync(&Key::Module {
                    module: module.clone(),
                    settings_json,
                }) {
                    Ok(Some(b)) if !b.as_slice().iter().all(u8::is_ascii_whitespace) => {}
                    Ok(_) => {
                        return Err(cfg_err(format!(
                        "`{at}`: secret module '{module}' did not resolve: empty or blank value"
                    )))
                    }
                    Err((code, _)) => {
                        return Err(cfg_err(format!(
                            "`{at}`: secret module '{module}' did not resolve: {}",
                            Self::class_text(code)
                        )))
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
            return Err(fatal(format!("secret module '{source}' is not admitted")));
        };
        let named = Box::<str>::from(source);
        let cache_key = (named, busbar_crypto::sha256(settings_json));
        if !secret.meta().resolves_offline {
            let guard = crate::lock_of(&self.cache);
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
            let now = Instant::now();
            if let Some(expires_at) = now.checked_add(ttl) {
                let entry = CachedSecret {
                    value: resolved.value.clone(),
                    expires_at,
                };
                let mut guard = crate::lock_of(&self.cache);
                guard.retain(|_, v| now < v.expires_at);
                if guard.len() >= MAX_CACHE_ENTRIES && !guard.contains_key(&cache_key) {
                    if let Some(evict) = guard
                        .iter()
                        .min_by_key(|(_, v)| v.expires_at)
                        .map(|(k, _)| k.clone())
                    {
                        guard.remove(&evict);
                    }
                }
                guard.insert(cache_key, entry);
            }
        }
        Ok(resolved.value)
    }

    /// Resolves a [`Key`] through the real `KindCode::Secret` ABI, returning `(refusal_code, text)` on failure.
    pub async fn resolve_key_coded(&self, key: &Key) -> Result<Option<SecureVec>, (u16, String)> {
        let (src, body): (&str, String) = match key {
            Key::None => return Ok(None),
            Key::Text(text) => return Ok(Some(SecureVec::from(text.as_bytes()))),
            Key::Env(var) => (
                "env",
                format!(r#"{{"key":{}}}"#, busbar_host::errors::quote(var)),
            ),
            Key::Module {
                module,
                settings_json,
            } => (module.as_str(), settings_json.clone()),
            Key::File(path) => {
                let path_str = path.to_string_lossy();
                let settings = format!(r#"{{"path":{}}}"#, busbar_host::errors::quote(&path_str));
                let raw = self
                    .resolve("file", settings.as_bytes(), CallStack::default())
                    .await
                    .map_err(|r| (r.code, r.text))?;
                return Self::unsealed(path, raw).map(Some);
            }
        };
        self.resolve(src, body.as_bytes(), CallStack::default())
            .await
            .map(Some)
            .map_err(|r| (r.code, r.text))
    }

    /// Whether an opened instance answers `source`.
    pub(crate) fn admits(&self, source: &str) -> bool {
        self.sources.contains_key(source)
    }

    /// Shares the opened secret sources with caching disabled, for lease-managed renewal (`BearerLease`).
    pub(crate) fn for_lease(&self) -> Self {
        Self {
            sources: self.sources.clone(),
            ttls: HashMap::new(),
            cache: Mutex::default(),
            default_ttl: Duration::ZERO,
        }
    }

    /// Fixed core class text for a secret refusal code (never relays plugin refusal text).
    pub fn class_text(code: u16) -> &'static str {
        match u32::from(code) {
            refused::R_NOT_FOUND => "not found (the source cannot resolve it)",
            refused::R_DENIED => "not entitled",
            refused::R_INVALID => "invalid settings or value",
            _ => "internal fault in the source",
        }
    }

    /// Synchronous coded helper for boot-time provider credential resolution through `SecretCustody`.
    pub fn resolve_key_coded_sync(&self, key: &Key) -> Result<Option<SecureVec>, (u16, String)> {
        let run = || {
            let rt = busbar_host::rt::current_thread()
                .map_err(|e| (0u16, format!("secret runtime failed: {e}")))?;
            rt.block_on(self.resolve_key_coded(key))
        };
        busbar_host::off_runtime(run)
            .unwrap_or_else(|| Err((0u16, "secret resolution thread panicked".to_owned())))
    }

    /// Synchronous helper for boot-time / reload-time TLS and signing key resolution through `SecretCustody`.
    pub fn resolve_key_sync(&self, key: &Key) -> Result<Option<SecureVec>, String> {
        self.resolve_key_coded_sync(key).map_err(|(_, msg)| msg)
    }

    /// Resolves `D_REF_PATH`, `D_SECRET_PATH` (`{"$secret": n}`), and `D_TRUST_PATH` (`{"$trust": n}`)
    /// entries declared by `image` in `config_json`.
    pub fn bind_config(&self, image: &Image, config_json: &str) -> Result<BoundConfig, Refusal> {
        bind_config_with(image, config_json, |key, _| {
            self.resolve_key_sync(key)
                .map_err(|why| Refusal::new(BOOT_FATAL, why))
        })
    }

    /// Whether `image` declares any `D_SECRET_PATH`, `D_REF_PATH`, or `D_TRUST_PATH` config bindings.
    pub fn declares_bindings(image: &Image) -> bool {
        image.describe().is_ok_and(|items| {
            Records::new(&items)
                .flatten()
                .any(|rec| matches!(rec.tag, g::D_SECRET_PATH | g::D_REF_PATH | g::D_TRUST_PATH))
        })
    }

    crate::impl_one! {
        /// A secret plugin's own settings with the `env`, `file` and inline values at the positions it declares held on `opening`,
        /// as for every other kind. A plugin that declares none reads its settings as they are written.
        fn bind_own(img: &Image, spec: &busbar_config::load::SecretInstanceConfig, opening: &Opening) -> Result<(String, Opening), Refusal> { if !Self::declares_bindings(img) { return Ok((spec.settings_json.clone(), opening.clone())); } let read = |key: &Key, _: bool| -> Result<Option<SecureVec>, Refusal> { let raw = Self::read_static(key).ok_or_else(|| cfg_err(match key { Key::Env(var) => format!("environment variable `{var}` is not set"), Key::File(path) => format!("cannot read `{}`", path.display()), _ => "a secret reference does not resolve".to_owned() }))?; let value = match key { Key::File(path) => Self::unsealed(path, raw).map_err(|(_, why)| cfg_err(why))?, _ => raw }; Ok(Some(value)) }; let bound = Self::own_offline(img, spec).and_then(|()| bind_config_with(img, &spec.settings_json, read)); let (config, secrets, trust) = bound.map_err(|r| cfg_err(format!("secrets.{}: {}", spec.name, r.text)))?; Ok((config, opening.clone().holding_all(secrets).trusting(trust))) }
        /// What the file at `path` holds, opened with the recovery key when the migration sealed a credential in it.
        fn unsealed(path: &std::path::Path, raw: SecureVec) -> Result<SecureVec, (u16, String)> { let lifted = busbar_config::stamp::LIFTED; let Some(rest) = raw.as_slice().strip_prefix(lifted.marker) else { return Ok(raw); }; let bad = || (0u16, "lifted secret failed authentication".to_owned()); let env = std::str::from_utf8(rest).map_err(|_| bad())?; let key_path = std::env::var_os(busbar_config::stamp::RECOVERY_KEY_ENV).ok_or_else(|| (0u16, "missing recovery key for lifted secret".to_owned()))?; let sealer = crate::atrest::Sealer::load(path, std::path::Path::new(&key_path)).map_err(|r| (r.code, r.text))?; let path_str = path.to_string_lossy(); let ctx = ["config-migration", lifted.key_id, lifted.kind, &path_str]; sealer.open_credential(ctx, env).ok_or_else(bad) }
        /// Refuses another secret plugin's reference in a secret plugin's own settings: none is open yet to serve it.
        fn own_offline(img: &Image, spec: &busbar_config::load::SecretInstanceConfig) -> Result<(), Refusal> { Self::module_binding_names(img, &spec.settings_json).first().map_or(Ok(()), |m| Err(cfg_err(format!("secret module '{m}' cannot serve a secret plugin's own settings; use `env` or `file`")))) }
        fn check_own(img: &Image, spec: &busbar_config::load::SecretInstanceConfig) -> Result<Vec<String>, Refusal> { let bound = if Self::declares_bindings(img) { Self::own_offline(img, spec)?; Self::bind_check(img, &spec.settings_json)? } else { spec.settings_json.clone() }; Secret::check(img, &spec.name, bound.as_bytes(), Accept(spec.accept)) }
        /// Refuses each signing key that names a secret module which is not `known`.
        fn unserved_signing(settled: &Settled, known: impl Fn(&str) -> bool) -> Vec<String> { let older = settled.signing_keys_verify_only().into_iter().map(|key| ("auth.signing_keys_verify_only", key)); settled.signing_key().map(|key| ("auth.signing_key", key)).into_iter().chain(older).filter_map(|(at, key)| match key { Key::Module { module, .. } if !known(&module) => Some(format!("{at}: secret module '{module}' is not admitted")), _ => None }).collect() }
        /// Secret module names referenced via `Key::Module` at declared binding paths of `image` in `config_json`.
        pub fn module_binding_names(image: &Image, config_json: &str) -> Vec<String> { let Ok(items) = image.describe() else { return Vec::new(); }; let Ok(mut doc) = yaml::from_str::<Value>(config_json) else { return Vec::new(); }; let mut names = Vec::new(); for rec in Records::new(&items).flatten() { if let Some(pointer) = rec.text().ok().filter(|_| matches!(rec.tag, g::D_SECRET_PATH | g::D_REF_PATH | g::D_TRUST_PATH)) { let _ = visit_pointer(&mut doc, &parse_pointer(pointer), &mut |node| { if let Some(Key::Module { module, .. }) = parse_inline_key(node) { names.push(module); } Ok(()) }); } } names }
        /// Resolves offline (`env`, `file`, inline `text`) secret/ref/trust bindings without opening secret plugins; one that cannot be read refuses.
        pub fn bind_static(image: &Image, config_json: &str) -> Result<BoundConfig, Refusal> { bind_config_with(image, config_json, |key, _| match (Self::read_static(key), key) { (None, Key::Env(name)) => Err(fatal(format!("environment variable `{name}` is not set"))), (None, Key::File(path)) => Err(fatal(format!("secret file `{}` cannot be read", path.display()))), (read, _) => Ok(read) }) }
    }

    /// Reads an offline `env`, `file`, or inline `text` key into a wiping `SecureVec`.
    pub(crate) fn read_static(key: &Key) -> Option<SecureVec> {
        match key {
            Key::Env(var) => std::env::var(var)
                .ok()
                .map(|s| SecureVec::from(s.into_bytes())),
            Key::File(path) => busbar_config::read_secret_bytes(path).map(SecureVec::from),
            Key::Text(s) => Some(SecureVec::from(s.as_bytes())),
            Key::Module { .. } | Key::None => None,
        }
    }

    /// `--validate` dry-run equivalent of [`Self::bind_config`] so plugin `CHECK` sees the same JSON shape as `OPEN`.
    pub fn bind_check(image: &Image, config_json: &str) -> Result<String, Refusal> {
        let (out, _, _) = bind_config_with(image, config_json, |key, is_secret| {
            Ok(if is_secret {
                Some(SecureVec::default())
            } else {
                Self::read_static(key)
            })
        })?;
        Ok(out)
    }

    /// Binds `D_REF_PATH`, `D_SECRET_PATH`, and `D_TRUST_PATH` entries in a plane's config bag onto `opening`.
    pub fn bind_plane(
        &self,
        image: &Image,
        term: &str,
        bag: &str,
        opening: &Opening,
    ) -> Result<(String, Opening), String> {
        let (bag, secrets, trust) = self.bind_config(image, bag).map_err(|refusal| {
            Refusal::new(3129, format!("`{term}:` {}", refusal.text)).to_string()
        })?;
        Ok((bag, opening.clone().holding_all(secrets).trusting(trust)))
    }
}

fn bind_config_with(
    image: &Image,
    config_json: &str,
    resolve: impl Fn(&Key, bool) -> Result<Option<SecureVec>, Refusal>,
) -> Result<BoundConfig, Refusal> {
    let Ok(items) = image.describe() else {
        return Ok((config_json.to_owned(), Vec::new(), HashMap::new()));
    };
    let (mut secret_paths, mut ref_paths, mut trust_paths) = (Vec::new(), Vec::new(), Vec::new());
    for rec in Records::new(&items).flatten() {
        if let Ok(p) = rec.text() {
            match rec.tag {
                g::D_SECRET_PATH => secret_paths.push(p.to_owned()),
                g::D_REF_PATH => ref_paths.push(p.to_owned()),
                g::D_TRUST_PATH => trust_paths.push(p.to_owned()),
                _ => {}
            }
        }
    }
    let Ok(mut doc) = yaml::from_str::<Value>(config_json) else {
        return Ok((config_json.to_owned(), Vec::new(), HashMap::new()));
    };
    reject_reserved_handles(&doc)?;
    let (mut secrets, mut trust_handles) = (Vec::new(), HashMap::new());
    let ref_segs: Vec<Vec<String>> = ref_paths.iter().map(|p| parse_pointer(p)).collect();
    for (pointer, segs) in ref_paths.iter().zip(&ref_segs) {
        visit_pointer(&mut doc, segs, &mut |node| {
            if let Some(bytes) = parse_inline_key(node).and_then(|k| resolve(&k, false).transpose())
            {
                let text = String::from_utf8(bytes?.as_slice().to_vec()).map_err(|_| {
                    let why = format!("D_REF_PATH `{pointer}` resolved to non-UTF-8 bytes");
                    fatal(why)
                })?;
                *node = Value::Text(text);
            }
            Ok(())
        })?;
    }
    let resolve_or_str = |node: &Value, is_secret: bool| -> Result<Option<SecureVec>, Refusal> {
        match parse_inline_key(node) {
            Some(key) => resolve(&key, is_secret),
            None => Ok(node
                .as_str()
                .filter(|s| !s.is_empty())
                .map(|r| SecureVec::from(r.as_bytes()))),
        }
    };
    for pointer in &secret_paths {
        visit_pointer(&mut doc, &parse_pointer(pointer), &mut |node| {
            if let Some(bytes) = resolve_or_str(node, true)? {
                secrets.push(bytes);
                let h = i64::try_from(secrets.len()).unwrap_or(1);
                *node = Value::Map(vec![(Value::Text("$secret".into()), Value::from(h))]);
            }
            Ok(())
        })?;
    }
    let mut handles = 0u32;
    for pointer in &trust_paths {
        visit_pointer(&mut doc, &parse_pointer(pointer), &mut |node| {
            let bytes = resolve_or_str(node, false)?;
            // `--validate` resolves no module reference; its node still takes the handle it has at boot.
            if bytes.is_none() && !matches!(parse_inline_key(node), Some(Key::Module { .. })) {
                return Ok(());
            }
            handles += 1;
            if let Some(bytes) = bytes {
                let pem = String::from_utf8(bytes.as_slice().to_vec()).map_err(|_| {
                    let why = format!("D_TRUST_PATH `{pointer}` resolved to non-UTF-8 bytes");
                    fatal(why)
                })?;
                let trust = tls::Trust {
                    roots: tls::Roots::None,
                    anchors: vec![pem],
                    pins: Vec::new(),
                    pin_only: false,
                    client_identity: None,
                };
                tls::Client::new(&trust).map_err(|w| {
                    let why = format!("D_TRUST_PATH `{pointer}`: invalid trust anchor: {w}");
                    fatal(why)
                })?;
                trust_handles.insert(handles, trust);
            }
            let handle = Value::from(i64::from(handles));
            *node = Value::Map(vec![(Value::Text("$trust".into()), handle)]);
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

fn reject_reserved_handles(node: &Value) -> Result<(), Refusal> {
    match node {
        Value::Map(pairs) => {
            if pairs
                .iter()
                .any(|(k, _)| matches!(k.as_str(), Some("$secret" | "$trust")))
            {
                let why = "reserved `$secret`/`$trust` handle is not allowed in config";
                return Err(cfg_err(why));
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
    ref_segs
        .iter()
        .any(|p| p.len() == path.len() && p.iter().zip(path).all(|(a, b)| a == "*" || a == b))
}

fn is_exact_secret_ref(pairs: &[(Value, Value)]) -> bool {
    match pairs {
        [(k, v)] => matches!(k.as_str(), Some("env" | "file" | "module")) && v.as_str().is_some(),
        [_, _] => {
            pairs
                .iter()
                .any(|(k, v)| k.as_str() == Some("module") && v.as_str().is_some())
                && pairs.iter().any(|(k, _)| k.as_str() == Some("settings"))
        }
        _ => false,
    }
}

fn check_undeclared<'a>(
    node: &'a Value,
    path: &mut Vec<&'a str>,
    ref_segs: &[Vec<String>],
    secrets: &[SecureVec],
) -> Result<(), Refusal> {
    if is_ref_path(path, ref_segs) {
        return Ok(());
    }
    match node {
        Value::Map(pairs) => {
            if matches!(pairs.as_slice(), [(k, _)] if matches!(k.as_str(), Some("$secret" | "$trust" | "literal")))
            {
                return Ok(());
            }
            if is_exact_secret_ref(pairs) {
                return Err(cfg_err(format!(
                    "undeclared secret reference at `/{}`: plugin did not declare it as a secret, or the variable or file it names cannot be read here",
                    path.join("/")
                )));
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
        Value::Text(text)
            if !text.is_empty()
                && secrets.iter().any(|s| {
                    s.len() >= 8
                        && std::str::from_utf8(s.as_slice()).is_ok_and(|r| text.contains(r))
                }) =>
        {
            return Err(cfg_err(format!(
                "undeclared interpolated credential at `/{}`",
                path.join("/")
            )));
        }
        _ => {}
    }
    Ok(())
}

fn parse_inline_key(node: &Value) -> Option<Key> {
    let map = node.as_mapping()?;
    if let Some(var) = map.get_key("env").and_then(Value::as_str) {
        return Some(Key::Env(var.to_owned()));
    }
    if let Some(p) = map.get_key("file").and_then(Value::as_str) {
        return Some(Key::File(std::path::PathBuf::from(p)));
    }
    busbar_config::load::parse_module_key(node)
}

fn visit_pointer(
    node: &mut Value,
    segs: &[String],
    f: &mut impl FnMut(&mut Value) -> Result<(), Refusal>,
) -> Result<(), Refusal> {
    let Some((head, tail)) = segs.split_first() else {
        return f(node);
    };
    if head == "*" {
        match node {
            Value::Map(pairs) => pairs
                .iter_mut()
                .try_for_each(|(_, c)| visit_pointer(c, tail, f)),
            Value::Array(items) => items.iter_mut().try_for_each(|c| visit_pointer(c, tail, f)),
            _ => Ok(()),
        }
    } else if let Some(child) = node
        .as_mapping_mut()
        .and_then(|m| m.get_key_mut(head.as_str()))
    {
        visit_pointer(child, tail, f)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    mod fix1 {
        use busbar_plugin_sdk::fail::{failed, Fail};
        use busbar_plugin_sdk::host::Host;
        use busbar_plugin_sdk::need::ChainBytes;
        use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
        use busbar_plugin_sdk::records::Reply;

        use super::super::*;

        /// A secret source that does not resolve offline, with a trust anchor of its own at `/ca`.
        struct Remote;

        impl Open for Remote {
            async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
                Ok(Self)
            }
            fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
                Ok(())
            }
            fn describe(d: &mut Describe<'_>) {
                d.schema(r#"{"type":"object"}"#);
                d.trust_path("/ca");
            }
        }

        impl busbar_plugin_sdk::Secret for Remote {
            async fn resolve(&self, _h: &'static Host, _r: ChainBytes) -> Result<Reply, Fail> {
                Err(Fail::failed_because(failed::F_UNAVAILABLE, "never asked"))
            }
        }

        mod remote_fx {
            use super::*;
            busbar_plugin_sdk::plugin!(Secret, Remote, name: "fix1-remote-secret");
        }

        fn image() -> Image {
            let linked = busbar_host::Linked {
                alias: "fix1-remote-secret",
                plugin: &remote_fx::PLUGIN,
            };
            busbar_host::admit(linked, 0).expect("admitted")
        }

        fn signed_by(key: &str) -> Settled {
            let auth = format!("auth:\n  chain: [anonymous]\n  signing_key: {key}\n");
            busbar_config::load::read(&format!("config_version: 1\n{auth}")).expect("settles")
        }

        #[test]
        fn fix1_check_refuses_a_module_boot_opens_no_source_for() {
            let settled = signed_by("{ module: fix1-remote-secret, settings: { path: a } }");
            let refusals = SecretCustody::check(&[image()], &settled);
            assert!(
                refusals.iter().any(|r| r.contains("auth.signing_key")),
                "{refusals:?}"
            );
        }

        #[test]
        fn fix1_check_reads_a_signing_key_file_as_bytes() {
            let name = format!("busbar-fix1-signing-{}", std::process::id());
            let path = std::env::temp_dir().join(name);
            let settled = signed_by(&format!("{{ file: \"{}\" }}", path.display()));
            std::fs::write(&path, [0xFFu8; 32]).expect("a raw key");
            let raw = SecretCustody::check(&[], &settled);
            std::fs::write(&path, b" \n").expect("a blank key");
            let blank = SecretCustody::check(&[], &settled);
            let _ = std::fs::remove_file(&path);
            assert_eq!(raw, Vec::<String>::new());
            assert_eq!(blank.len(), 1, "a blank file is still refused");
        }

        #[test]
        fn fix1_validate_binds_a_module_trust_anchor() {
            let config = r#"{"ca":{"module":"fix1-remote-secret","settings":{"path":"a"}}}"#;
            let bound = SecretCustody::bind_check(&image(), config).map_err(|r| r.text);
            assert!(
                bound.as_ref().is_ok_and(|bag| bag.contains("$trust")),
                "{bound:?}"
            );
        }
    }
}
