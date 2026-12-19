// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugins directory (RC3-DESIGN §1.1 `image/dir.rs`): the `plugins:` policy, the scan of the dropped-in
//! tarballs, rc1's three phases over each (structure, trust, conflict) and the two reports that read them without
//! opening an image: `--validate`'s plugin pre-flight and `--list-plugins`'s inventory. Unpacking, the manifest,
//! its digest and the trust evaluation are busbar-artifact-verifier's, reused byte-identical; every text here is
//! rc1's.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use busbar_artifact_verifier::release_trust::wire::read_seal;
use busbar_artifact_verifier::sign::{
    self, Manifest, RejectKind, TrustInput, TrustPolicy, Verdict,
};
use busbar_artifact_verifier::{supported_abi, tarball};
use busbar_plugin_sdk::json::{self, JsonValueTrait as _};

/// `plugins.dir` when the block names none.
pub const DEFAULT_DIR: &str = "plugins";
/// The `--validate` line of a deployment that loads no plugin.
const DISABLED: &str = "  plugins:   disabled (plugins.enabled is false; no plugin will load)";
const STORE_REMEDY: &str =
    "install a signed plugin of kind store and select it with store.module set to its name";
const LIST_HEADER: &str = "FILE                               NAME                     ALIAS        KIND   VERSION   SIGNATURE                STATUS";

use crate::image::{kind_str as ks, Image};
use busbar_plugin_sdk::ffi::KindCode;

/// Built-in non-plugin auth chain words owned by core (`anonymous` open relay, `keys` virtual keys).
const CORE_CHAIN_WORDS: [&str; 2] = ["anonymous", "keys"];

impl_one! {
    fn has_linked(linked: &[Image], kind: KindCode, word: &str) -> bool { linked.iter().any(|i| i.kind == kind && i.answers_to(word)) }
    fn is_operator(i: &Image) -> bool { i.kind == KindCode::Auth && i.masks().1 & busbar_plugin_sdk::auth::FB_OPERATOR != 0 }
    /// The trust policy the block states (rc1's `TrustPolicy::from_config` with no rollback pin).
    fn policy(p: &Plugins) -> Result<TrustPolicy, String> { policy_with(p, &BTreeMap::new(), 0, false) }
}

fn builtin_identity_words(linked: &[Image]) -> Vec<String> {
    let mut out = vec!["keys".to_owned()];
    for i in linked.iter().filter(|i| is_operator(i)) {
        let w = i.alias.strip_prefix("auth-").unwrap_or(&i.alias);
        if !out.iter().any(|x| x == w) {
            out.push(w.to_owned());
        }
    }
    out
}

/// The words by which each admitted operator auth image can be configured.
pub fn operator_modules(images: &[Image]) -> Vec<String> {
    let mut out = Vec::new();
    for img in images.iter().filter(|i| is_operator(i)) {
        out.extend(img.name.strip_prefix("busbar-auth-").map(str::to_owned));
        out.extend([img.name.clone(), img.alias.to_string()]);
        out.extend(img.former_names.iter().cloned());
    }
    out
}

/// Whether `p.store` names a store module that is not yet in `admitted` (requires bootstrap load before Store opens).
pub fn needs_store_image(p: &Plugins, admitted: &[Image]) -> bool {
    p.store
        .as_deref()
        .is_some_and(|m| !has_linked(admitted, KindCode::Store, m))
}

/// Whether `module` resolves to an admitted `KindCode::Store` image declaring `FB_EPHEMERAL`.
pub fn is_ephemeral_store(images: &[Image], module: &str) -> bool {
    images
        .iter()
        .find(|i| i.kind == KindCode::Store && i.answers_to(module))
        .is_some_and(|i| i.masks().1 & busbar_plugin_sdk::store::FB_EPHEMERAL != 0)
}

/// One `plugins.trust.publishers` entry: its name, the plugins it may sign, and its `(public_key, revoked)` keys.
pub type Publisher = (String, Vec<String>, Vec<(String, bool)>);

/// The `plugins:` block, and the module words the document names that a dropped-in plugin may have to supply.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plugins {
    /// `plugins.enabled` (default false: every tarball is inert).
    pub enabled: bool,
    /// `plugins.dir`.
    pub dir: String,
    /// `plugins.trust.allow_untrusted` (or 1.5.5's two opt-ins, both true).
    pub allow_untrusted: bool,
    /// `plugins.trust.fips_strict`: refuse non-FIPS and unverified plugins under a FIPS backend.
    pub fips_strict: bool,
    /// `plugins.trust.publishers`.
    pub publishers: Vec<Publisher>,
    /// `plugins.min_versions`: per-name anti-downgrade floors.
    pub min_versions: BTreeMap<String, String>,
    /// `store.module`, when a `store:` block names one.
    pub store: Option<String>,
    /// `auth.chain`'s modules, in order.
    pub chain: Vec<String>,
    /// `identity-providers`: each provider's name and module.
    pub identity: Vec<(String, String)>,
    /// The `hooks:` registry's modules.
    pub hooks: Vec<String>,
    /// `plugins.fetch`: tarballs to fetch & SHA-256 verify into `dir` before preflight.
    pub fetch: Vec<crate::image::fetch::FetchSpec>,
}

/// Why a tarball is not ready.
enum Refused {
    /// Phase 2: the trust policy skips it.
    Skipped(RejectKind, String),
    /// Phase 1: its library is not the one its manifest seals.
    Tampered(String),
    /// Phase 1: it does not unpack, or its manifest is malformed.
    Invalid(String),
}

/// One tarball of the directory, judged.
struct Found {
    file: String,
    archive_sha256: String,
    manifest: Option<Manifest>,
    lib: Vec<u8>,
    verdict: Result<Verdict, Refused>,
    /// The FIPS backend's tier for a ready tarball (none off a FIPS backend).
    fips: Option<crate::image::FipsTier>,
}

impl Found {
    impl_one! {
        /// The manifest of a ready tarball.
        fn ready(&self) -> Option<&Manifest> { self.manifest.as_ref().filter(|_| self.verdict.is_ok()) }
        fn invalid(file: String, why: String) -> Self { Self { file, archive_sha256: String::new(), manifest: None, lib: Vec::new(), verdict: Err(Refused::Invalid(why)), fips: None } }
        /// BUSBAR-6022: a ready tarball a FIPS backend does not verify still loads under `plugins.trust.fips_strict:
        /// false`, called out (indented as `--validate` lists it) in `--validate`, `--list-plugins` and the boot log.
        fn callout(&self) -> Option<String> { let (m, (s, why)) = (self.ready()?, self.fips.as_ref().filter(|t| t.0 != "fips_verified")?); Some(format!("    BUSBAR-6022: plugin '{}' (alias '{}', file '{}', status={s}): {}", m.name, m.alias, self.file, why.as_deref().unwrap_or("not verified as FIPS-compliant"))) }
        /// A ready tarball just admitted: its BUSBAR-6022 warning in the boot log, and its tier for the admin answers.
        fn admitted(&self, name: &str) { if let Some(c) = self.callout() { eprintln!(" WARN busbar: {}", c.trim_start()); } crate::image::note_fips(name, self.fips.clone()); }
    }
}

/// Persisted anti-downgrade floors and bootstrap filter passed into [`load_ready`].
#[derive(Clone, Debug, Default)]
pub struct LoadFloors {
    pub high_water: BTreeMap<String, String>,
    pub release_keys_floor: u64,
    pub kind_only: Option<&'static str>,
    pub require_fetch_pin: bool,
}

/// The trust policy the block states, optionally with persisted floors and fetch expiry enforcement.
pub(crate) fn policy_with(
    p: &Plugins,
    high_water: &BTreeMap<String, String>,
    release_keys_floor: u64,
    enforce_expiry: bool,
) -> Result<TrustPolicy, String> {
    let publishers: Vec<sign::PublisherInput<'_>> = p
        .publishers
        .iter()
        .map(|(n, ps, ks)| {
            let ks = ks.iter().map(|(k, r)| (k.as_str(), *r)).collect();
            (n.as_str(), ps.as_slice(), ks)
        })
        .collect();
    let mut pol = TrustPolicy::from_config(TrustInput {
        publishers: &publishers,
        allow_untrusted: p.allow_untrusted,
        min_versions: &p.min_versions,
        first_party_floors: &BTreeMap::new(),
        binary_version: env!("CARGO_PKG_VERSION"),
    })?;
    pol.fips_strict = p.fips_strict;
    pol.first_party_high_water.clone_from(high_water);
    pol.release_keys_floor = release_keys_floor;
    pol.release_enforce_expiry = enforce_expiry;
    #[cfg(feature = "test-harness")]
    let pol = harness_key(pol)?;
    Ok(pol)
}

#[cfg(feature = "test-harness")]
fn harness_key(mut pol: TrustPolicy) -> Result<TrustPolicy, String> {
    let Ok(hex) = std::env::var("BUSBAR_TEST_HARNESS_FIRST_PARTY_KEY") else {
        return Ok(pol);
    };
    if !hex.trim().is_empty() {
        let key = sign::public_key_from_hex(hex.trim())?;
        pol.first_party_key = Some(key);
        pol.first_party_keys = vec![sign::FirstPartyKey::unnamed(key)];
    }
    Ok(pol)
}

/// The tarballs in `dir`, sorted; a missing directory holds none.
fn discover(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("cannot read plugins dir {}: {e}", dir.display())),
    };
    let mut out = Vec::new();
    for entry in entries {
        let path = entry
            .map_err(|e| format!("error reading plugins dir {}: {e}", dir.display()))?
            .path();
        let leaf = path.file_name().and_then(|n| n.to_str());
        let named = leaf.is_some_and(tarball::is_plugin_tarball);
        if named && path.is_file() {
            out.push(path);
        }
    }
    out.sort();
    Ok(out)
}

/// The file's bytes, refused past the tarball cap (a file swapped in after a size check cannot pass it).
fn read_capped(path: &Path) -> Result<Vec<u8>, String> {
    use std::io::Read as _;
    let cap = tarball::MAX_TARBALL_FILE_BYTES;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(cap + 1).read_to_end(&mut bytes))
        .map_err(|e| format!("cannot read: {e}"))?;
    if bytes.len() as u64 > cap {
        return Err(format!("tarball exceeds the {cap}-byte cap"));
    }
    Ok(bytes)
}

/// Phases 1 and 2 over one tarball, in memory: nothing is opened.
fn examine(path: &Path, policy: &TrustPolicy) -> Found {
    let leaf = path.file_name().and_then(|f| f.to_str());
    let file = leaf.unwrap_or("plugin").to_owned();
    let raw = match read_capped(path) {
        Ok(b) => b,
        Err(reason) => return Found::invalid(file, reason),
    };
    let archive_sha256 = sign::sha256_hex(&raw);
    let unpacked = match tarball::unpack(&raw) {
        Ok(u) => u,
        Err(reason) => return Found::invalid(file, reason),
    };
    let (manifest, lib) = (unpacked.manifest, unpacked.lib_bytes);
    let (verdict, fips) =
        match sign::validate_structure(&manifest, &lib, &supported_abi, sign::HOST_IDENTITY) {
            Err(r) if digest_mismatch(&manifest, &lib) => (Err(Refused::Tampered(r)), None),
            Err(r) => (Err(Refused::Invalid(r)), None),
            Ok(()) => match sign::evaluate_with_fips(&lib, &manifest, policy, false) {
                Ok((v, _, f)) => (Ok(v), f.map(|f| (f.status.as_str(), f.reason))),
                Err(rej) => (Err(Refused::Skipped(rej.kind, rej.reason)), None),
            },
        };
    Found {
        file,
        archive_sha256,
        manifest: Some(manifest),
        lib,
        verdict,
        fips,
    }
}

/// The manifest names a well-formed digest the library bytes do not hash to.
fn digest_mismatch(m: &Manifest, lib: &[u8]) -> bool {
    m.sha256.len() == 64
        && m.sha256.bytes().all(|b| b.is_ascii_hexdigit())
        && sign::sha256_hex(lib) != m.sha256.to_ascii_lowercase()
}

fn scan(dir: &str, policy: &TrustPolicy) -> Result<Vec<Found>, String> {
    let files = discover(Path::new(dir))?;
    Ok(files.iter().map(|path| examine(path, policy)).collect())
}

fn claimed_words(m: &Manifest) -> Vec<&str> {
    let prefixes = crate::image::kind_prefixes(&m.kind);
    let mut words = Vec::new();
    for cand in m.identities() {
        words.push(cand);
        words.extend(cand.strip_prefix("busbar-").filter(|s| !s.is_empty()));
        for p in prefixes {
            words.extend(cand.strip_prefix(p).filter(|s| !s.is_empty()));
        }
    }
    words
}

/// Phase 3 over the ready tarballs: no two share a name, alias, former name, or prefix-stripped word.
fn conflicts(found: &[Found]) -> Vec<(String, [String; 2])> {
    let ready: Vec<_> = found
        .iter()
        .filter_map(|f| f.ready().map(|m| (f.file.as_str(), m, claimed_words(m))))
        .collect();
    let mut out = Vec::new();
    for (i, (f, m, mw)) in ready.iter().enumerate() {
        for (a, q, qw) in &ready[..i] {
            let (qn, mn, ma) = (&q.name, &m.name, &m.alias);
            let msg = if qn == mn {
                Some(format!(
                    "plugin name conflict: '{mn}' is claimed by both {a} and {f} - remove one"
                ))
            } else if q.alias == *ma {
                Some(format!("plugin alias conflict: '{ma}' is claimed by both {a} ({qn}) and {f} ({mn}) - remove one"))
            } else if qn == ma || mn == &q.alias {
                Some(format!("plugin alias/name conflict: alias '{ma}' of {f} ({mn}) collides with the canonical name of {a} ({qn}) - remove one"))
            } else if m.kind == q.kind {
                mw.iter().find(|w| qw.contains(w)).map(|w| format!("plugin name conflict: '{w}' is claimed by both {a} ({qn}) and {f} ({mn}) - remove one"))
            } else {
                None
            };
            if let Some(text) = msg {
                out.push((text, [(*a).to_owned(), (*f).to_owned()]));
            }
        }
    }
    out
}

/// The ready plugin `word` names (its name first, then an alias or former name), of the wanted kind, an image
/// this host admits; else rc1's refusal naming why.
fn require(
    found: &[Found],
    dir: &str,
    word: &str,
    want: (&str, &str, &str, &str, &str),
) -> Result<(), String> {
    let (kind, subject, must_be, label, remedy) = want;
    let ready = || found.iter().filter(|f| f.ready().is_some());
    let of_kind = || ready().filter(|f| f.ready().is_some_and(|m| m.kind == kind));
    let by_name = of_kind()
        .find(|f| f.ready().is_some_and(|m| m.name == word))
        .or_else(|| of_kind().find(|f| f.ready().is_some_and(|m| m.answers_to(word))))
        .or_else(|| ready().find(|f| f.ready().is_some_and(|m| m.name == word)));
    let named = by_name.or_else(|| ready().find(|f| f.ready().is_some_and(|m| m.answers_to(word))));
    if let Some((f, m)) = named.and_then(|f| f.ready().map(|m| (f, m))) {
        if m.kind != kind {
            return Err(format!(
                "{subject} resolves to plugin '{}' of kind '{}', not {must_be}",
                m.name, m.kind
            ));
        }
        // An image with no stamp is no 1.6.0 library: boot would not admit it.
        return match sign::native_stamp(&f.lib) {
            Ok(Some(_)) => Ok(()),
            Ok(None) => Err(format!(
                "plugin '{}': it speaks the 1.5.5 JSON {} contract, which this host does not load \u{2014} \
                 rebuild the plugin against the 1.6.0 SDK",
                m.name, m.kind
            )),
            Err(why) => Err(format!("plugin '{}': {why}", m.name)),
        };
    }
    let skipped = found.iter().find_map(|f| match (&f.verdict, &f.manifest) {
        (Err(Refused::Tampered(reason)), Some(m)) if m.answers_to(word) => {
            Some((f, m, reason, true))
        }
        (Err(Refused::Skipped(_, reason)), Some(m)) if m.answers_to(word) => {
            Some((f, m, reason, reason.contains("signature")))
        }
        _ => None,
    });
    if let Some((f, m, reason, tampered)) = skipped {
        let tag = if tampered { " (tampered)" } else { "" };
        return Err(format!(
            "{subject} matches plugin '{}' (\"{}\") but it was not loaded{tag}: {reason}",
            m.name, f.file
        ));
    }
    let ready = found.iter().filter_map(|f| f.ready());
    let loadable: Vec<&str> = ready.map(|m| m.name.as_str()).collect();
    Err(format!(
        "no plugin matching {subject} is installed in '{dir}' (plugins ARE enabled; loadable: [{}]). Two things \
         to check: is the plugin subsystem enabled? (it is) \u{2014} and is the signed {label}tarball actually IN the \
         folder? Add it to plugins.fetch or drop the signed tarball in the directory, or {remedy}.",
        loadable.join(", "),
    ))
}

/// rc1's plugin pre-flight, the one boot and `--validate` run: a module no linked image answers needs the plugin
/// subsystem; the trust policy compiles; with plugins on, every tarball passes phases 1 and 3 and each selected
/// module resolves to a ready plugin of its kind. Answers `--validate`'s plugin summary lines.
pub fn preflight(p: &Plugins, linked: &[Image]) -> Result<Vec<String>, String> {
    let dir = &p.dir;
    let store = p
        .store
        .as_deref()
        .filter(|s| !has_linked(linked, KindCode::Store, s));
    let is_auth = |m: &str| CORE_CHAIN_WORDS.contains(&m) || has_linked(linked, KindCode::Auth, m);
    let words = p.chain.iter().map(String::as_str);
    let chain: Vec<&str> = words.filter(|m| !is_auth(m)).collect();
    let mut hooks: Vec<&str> = p
        .hooks
        .iter()
        .map(String::as_str)
        .filter(|w| {
            !linked.iter().any(|i| {
                i.kind == KindCode::Hook
                    && (i.answers_to(w) || i.declared().words.iter().any(|x| x == w))
            })
        })
        .collect();
    hooks.sort();
    hooks.dedup();
    let identity: Vec<String> = p
        .identity
        .iter()
        .filter(|(_, m)| !m.is_empty() && !is_auth(m))
        .map(|(n, m)| format!("identity-providers.{n} (module '{m}')"))
        .collect();
    let off =
        "plugins.enabled is false (the default). Set plugins.enabled: true and place the signed";
    if !p.enabled {
        if let Some(s) = store {
            return Err(format!(
                "store.module: '{s}' requires the plugin subsystem, but {off} '{s}' store plugin tarball in the \
                 plugins directory ('{dir}'). The published binary links no store of its own: store.module \
                 selects a plugin of kind store by name."
            ));
        }
        if !chain.is_empty() {
            return Err(format!(
                "auth.chain names plugin module(s) [{}], which require the plugin subsystem, but {off} auth \
                 plugin tarball(s) in the plugins directory ('{dir}').",
                chain.join(", ")
            ));
        }
        if !hooks.is_empty() {
            return Err(format!(
                "the hooks registry names plugin module(s) [{}], which require the plugin subsystem, but {off} \
                 `kind: hook` plugin tarball(s) in the plugins directory ('{dir}').",
                hooks.join(", ")
            ));
        }
        if !identity.is_empty() {
            return Err(format!(
                "{} require(s) the plugin subsystem, but plugins.enabled is false (the default). With plugins \
                 off, a provider's `module:` must be one of the built-ins: {}. Set plugins.enabled: true and \
                 place the signed `kind: auth` plugin tarball(s) in the plugins directory ('{dir}'), or name a \
                 built-in.",
                identity.join(", "),
                builtin_identity_words(linked).join(" | ")
            ));
        }
    }
    let policy = policy(p)?;
    if !p.enabled {
        return Ok(vec![DISABLED.to_owned()]);
    }
    let found = scan(dir, &policy)?;
    let mut errors: Vec<String> = found
        .iter()
        .filter_map(|f| match &f.verdict {
            Err(Refused::Invalid(why) | Refused::Tampered(why)) => Some(format!(
                "invalid plugin '{}': {why}",
                Path::new(dir).join(&f.file).display()
            )),
            _ => None,
        })
        .collect();
    errors.extend(conflicts(&found).into_iter().map(|(text, _)| text));
    if !errors.is_empty() {
        let tail = errors.join("\n  - ");
        return Err(format!("plugin validation failed:\n  - {tail}"));
    }
    if let Some(s) = store {
        let subj = format!("store.module: '{s}'");
        let what = ("store", subj.as_str(), "a store plugin", "", STORE_REMEDY);
        require(&found, dir, s, what)?;
    }
    for a in &chain {
        let subj = format!("auth.chain module '{a}'");
        let spec = (
            "auth",
            subj.as_str(),
            "an `auth` plugin",
            "`kind: auth` ",
            "remove it from auth.chain",
        );
        require(&found, dir, a, spec)?;
    }
    for (name, module) in &p.identity {
        let ready = found.iter().any(|f| {
            f.ready()
                .is_some_and(|m| m.kind == "auth" && m.answers_to(module))
        });
        if !module.is_empty() && !is_auth(module) && !ready {
            return Err(not_admitted(p, linked, name, module));
        }
    }
    let skipped: Vec<String> = found
        .iter()
        .filter_map(|f| match (&f.verdict, &f.manifest) {
            (Err(Refused::Skipped(_, r)), Some(m)) => {
                Some(format!("    skipped: {} ({}) \u{2014} {r}", m.name, f.file))
            }
            _ => None,
        })
        .collect();
    let ready = found.iter().filter(|f| f.verdict.is_ok()).count();
    let mut lines = vec![format!(
        "  plugins:   enabled \u{2014} {ready} validated, {} skipped (untrusted) in '{dir}'",
        skipped.len()
    )];
    lines.extend(skipped);
    lines.extend(found.iter().filter_map(Found::callout));
    Ok(lines)
}

/// The signature column and structured skip-line reason for a skipped tarball.
fn skip_info(kind: RejectKind) -> (&'static str, &'static str) {
    use RejectKind as R;
    match kind {
        R::AntiDowngrade => (
            "trusted (below floor)",
            "below its version floor (anti-downgrade)",
        ),
        R::UntrustedFloored => ("untrusted (below floor)", "untrusted below floor"),
        R::UnknownPublisher => ("unknown-publisher", "unknown publisher"),
        R::PublisherScope => (
            "publisher-scope",
            "publisher not authorized for this plugin",
        ),
        R::Tampered => ("tampered", "tampered"),
        R::VerificationUnavailable => ("verification unavailable", "verification unavailable"),
        R::Unsigned => ("unsigned", "unsigned"),
        R::ExternalCrypto => (
            "not first-party (FIPS backend)",
            "not busbar's own release, on a FIPS crypto backend",
        ),
        R::CryptoUnattested => (
            "first-party (crypto unattested)",
            "first-party, but its release does not attest the FIPS gates",
        ),
        R::Superseded => ("superseded", "superseded"),
        R::RetiredKey => ("retired-key", "retired key"),
        R::Revoked => ("revoked", "revoked"),
    }
}

/// `--list-plugins`: the directory's tarballs from their manifests alone (nothing is opened), each with its
/// signature and status, the row `store.module` selects marked `LOADS`. `Err`: the trust block does not compile.
pub fn inventory(p: &Plugins) -> Result<String, String> {
    let policy = policy(p).map_err(|e| format!("plugins.trust is invalid: {e}"))?;
    let mut out = format!("plugins dir: {} (plugins.enabled: {})\n", p.dir, p.enabled);
    let found =
        scan(&p.dir, &policy).unwrap_or_else(|why| vec![Found::invalid(p.dir.clone(), why)]);
    if found.is_empty() {
        out.push_str("no plugin tarballs found\n");
        return Ok(out);
    }
    use RejectKind as R;
    let mut rows: Vec<(&Found, String, String)> = found
        .iter()
        .map(|f| {
            let (sig, st) = match &f.verdict {
                Ok(Verdict::Trusted {
                    first_party: true, ..
                }) => ("first-party".into(), "ready".into()),
                Ok(Verdict::Trusted { publisher, .. }) => {
                    (format!("publisher:{publisher}"), "ready".into())
                }
                Ok(Verdict::Allowed { .. }) => {
                    ("unverified (allow_untrusted)".into(), "ready".into())
                }
                Err(Refused::Skipped(k, r)) => {
                    let v = if matches!(
                        k,
                        R::AntiDowngrade | R::Revoked | R::ExternalCrypto | R::CryptoUnattested
                    ) {
                        "REJECTED"
                    } else {
                        "SKIPPED"
                    };
                    (skip_info(*k).0.into(), format!("{v}: {r}"))
                }
                Err(Refused::Tampered(w)) => ("tampered".into(), format!("REJECTED: {w}")),
                Err(Refused::Invalid(w)) => ("INVALID".into(), format!("INVALID: {w}")),
            };
            (f, sig, st)
        })
        .collect();
    for (text, files) in conflicts(&found) {
        for row in rows.iter_mut().filter(|row| files.contains(&row.0.file)) {
            row.2 = match row.2.strip_prefix("CONFLICT: ") {
                Some(earlier) => format!("CONFLICT: {earlier}; {text}"),
                None => format!("CONFLICT: {text}"),
            };
        }
    }
    out.push_str(LIST_HEADER);
    out.push('\n');
    for (f, sig, status) in rows {
        let m = f
            .manifest
            .as_ref()
            .filter(|_| matches!(f.verdict, Ok(_) | Err(Refused::Skipped(..))));
        let (n, a, k, v) = m.map_or(("-", "-", "-", "-"), |m| {
            (&m.name, &m.alias, &m.kind, &m.version)
        });
        let ok = status == "ready";
        let st = match p
            .store
            .as_deref()
            .filter(|s| p.enabled && ok && m.is_some_and(|m| m.answers_to(s)))
        {
            Some(s) => format!("LOADS (store.module: {s})"),
            None if !p.enabled && ok => "ready (inert: plugins.enabled is false)".into(),
            None => status,
        };
        let file = &f.file;
        let line = format!("{file:<34} {n:<24} {a:<12} {k:<6} {v:<9} {sig:<24} {st}\n");
        out.push_str(&line);
        out.extend(f.callout().map(|c| c + "\n"));
    }
    Ok(out)
}

/// rc1's refusal for an authored auth instance `identity-providers.<name>` whose `module` no admitted auth image
/// answers (`unadmitted_auth_refusal`): with plugins off, the need for the plugin subsystem; with them on, the
/// directory's skipped `kind: auth` archive answering `module` (which file and the fixed reason class, never the
/// plugin-controlled text), else the bare line.
pub fn not_admitted(p: &Plugins, linked: &[Image], name: &str, module: &str) -> String {
    let module = module.trim();
    if !p.enabled {
        return format!(
            "identity-providers.{name} (module '{module}') require(s) the plugin subsystem, but plugins.enabled is \
             false (the default). With plugins off, a provider's `module:` must be one of the built-ins: {}. Set \
             plugins.enabled: true and place the signed `kind: auth` plugin tarball(s) in the plugins directory \
             ('{}'), or name a built-in.",
            builtin_identity_words(linked).join(" | "),
            p.dir
        );
    }
    let line = policy(p)
        .ok()
        .and_then(|policy| scan(&p.dir, &policy).ok())
        .and_then(|found| {
            found.iter().find_map(|f| match (&f.verdict, &f.manifest) {
                (Err(Refused::Skipped(kind, _)), Some(m))
                    if m.kind == "auth" && m.answers_to(module) =>
                {
                    Some(skip_line(&f.file, &m.kind, *kind))
                }
                _ => None,
            })
        });
    match line {
        Some(line) => format!(
            "configured auth image is not admitted (identity-providers.{name}):\n  - {line} (refused by its \
             signature and trust check: install an archive signed by a publisher plugins.trust.publishers trusts \
             for it; busbar --list-plugins shows each archive's standing)"
        ),
        None => "configured auth image is not admitted".to_owned(),
    }
}

/// rc1's `SkippedPlugin::skip_line`: the file (escaped, cut at 96 characters), its kind, and the fixed reason class
/// keyed by the structured reject kind.
fn skip_line(file: &str, kind: &str, reject: RejectKind) -> String {
    let why = skip_info(reject).1;
    let mut escaped = file.escape_debug();
    let mut cut: String = escaped.by_ref().take(96).collect();
    if escaped.next().is_some() {
        cut.push('\u{2026}');
    }
    format!("\"{cut}\" (kind {kind}) was not admitted: {why}")
}

/// Scans `p.dir` under `p`'s trust policy, enforces Store-persisted anti-downgrade floors (`high_water`,
/// `release_keys_floor`), optional kind filtering, and bootstrap `plugins.fetch[].sha256` pins BEFORE `dlopen`,
/// checks for conflicts against other dropped-in plugins and `admitted`, and stages + `dlopen`-admits every
/// ready tarball starting at host slot `start_slot`.
pub fn load_ready(
    p: &Plugins,
    start_slot: u32,
    admitted: &[Image],
    floors: &LoadFloors,
) -> Result<Vec<Image>, busbar_errors::Refusal> {
    admit_ready(
        p,
        start_slot,
        admitted,
        floors,
        Some(crate::image::stage::open_and_admit),
    )
    .map(|(imgs, _)| imgs)
}

/// Non-executing dry-run counterpart of [`load_ready`]: runs every manifest, signature, conflict, fetch-pin,
/// bootstrap-pin, persisted-floor, and collision check WITHOUT calling `dlopen` (`H43`/`M26`).
pub fn check_ready(
    p: &Plugins,
    admitted: &[Image],
    floors: &LoadFloors,
) -> Result<Vec<Manifest>, busbar_errors::Refusal> {
    admit_ready(p, 0, admitted, floors, None).map(|(_, mans)| mans)
}

impl_one! {
    type AdmitImage = fn(&[u8], &Manifest, u32, bool, bool, Option<u64>) -> Result<Image, busbar_errors::Refusal>;
    fn admit_ready(p: &Plugins, start_slot: u32, admitted: &[Image], floors: &LoadFloors, admit: Option<AdmitImage>) -> Result<(Vec<Image>, Vec<Manifest>), busbar_errors::Refusal> {
        if !p.enabled { return Ok((Vec::new(), Vec::new())); }
        let fail = |why: String| busbar_errors::Refusal::new(crate::image::PLUGIN_REFUSED, why);
        let pol = policy_with(p, &floors.high_water, floors.release_keys_floor, false).map_err(&fail)?;
        let found = scan(&p.dir, &pol).map_err(&fail)?;
        let conflict_msgs: Vec<String> = conflicts(&found).into_iter().map(|(msg, _)| msg).collect();
        if !conflict_msgs.is_empty() { return Err(fail(conflict_msgs.join("\n"))); }
        let (mut loaded, mut mans, mut slot) = (Vec::new(), Vec::new(), start_slot);
        for f in &found {
            if let Err(Refused::Skipped(k, r)) = &f.verdict {
                if matches!(k, RejectKind::AntiDowngrade | RejectKind::UntrustedFloored | RejectKind::ExternalCrypto | RejectKind::CryptoUnattested) || r.contains("keys-rollback") {
                    return Err(fail(format!("plugin `{}` refused: {r}", f.file)));
                }
                continue;
            }
            let (Ok(verdict), Some(manifest)) = (&f.verdict, &f.manifest) else { continue; };
            if floors.kind_only.is_some_and(|only| manifest.kind != only) { continue; }
            let pin = p.fetch.iter().find(|s| s.filename == f.file).and_then(|s| s.sha256.as_deref());
            if let Some(pin) = pin {
                if !f.archive_sha256.eq_ignore_ascii_case(pin) {
                    return Err(fail(format!("plugin `{}` archive sha256 {} does not match plugins.fetch pin {pin}", f.file, f.archive_sha256)));
                }
            } else if floors.require_fetch_pin {
                return Err(fail(format!("bootstrap plugin `{}` ({}) requires an exact plugins.fetch[].sha256 pin before Store recovery", manifest.name, f.file)));
            }
            if floors.kind_only.is_none() && admitted.iter().any(|i| !i.bundled && ks(i.kind) == manifest.kind && i.name == manifest.name) { continue; }
            if claimed_words(manifest).iter().any(|w| admitted.iter().any(|i| ks(i.kind) == manifest.kind && i.answers_to(w))) {
                return Err(fail(format!("dropped-in plugin '{}' ({}) collides with a linked built-in plugin - remove it from '{}'", manifest.name, f.file, p.dir)));
            }
            let Some(open) = admit else { mans.push(manifest.clone()); continue; };
            let (trusted, first_party) = match verdict {
                Verdict::Trusted { first_party, .. } => (true, *first_party),
                Verdict::Allowed { .. } => (false, false),
            };
            let keys_version = first_party.then(|| { let (k, _) = read_seal(&manifest.signature)?.ok()?; json::parse_value(&k).ok()?.get("signed")?.get("version")?.as_u64() }).flatten();
            let img = open(&f.lib, manifest, slot, first_party, trusted, keys_version)?;
            f.admitted(&manifest.name);
            loaded.push(img);
            slot = slot.saturating_add(1);
        }
        Ok((loaded, mans))
    }
}

#[cfg(test)]
mod fips_callout_tests {
    use super::{Found, Manifest, Verdict};
    use busbar_artifact_verifier::sign::AllowReason;

    fn found(fips: Option<crate::image::FipsTier>) -> Found {
        let manifest = Manifest {
            name: "acme-store-x".into(),
            alias: "x".into(),
            ..Manifest::default()
        };
        let allow = AllowReason::Untrusted;
        Found {
            file: "acme-store-x.tar.gz".into(),
            archive_sha256: String::new(),
            manifest: Some(manifest),
            lib: Vec::new(),
            verdict: Ok(Verdict::Allowed {
                reason: "unsigned".into(),
                allow,
            }),
            fips,
        }
    }

    /// BUSBAR-6022: a ready tarball a FIPS backend does not verify (admitted under `fips_strict: false`) is called
    /// out by name, alias, file and tier in `--validate`'s indentation; a verified one, one off a FIPS backend and
    /// a refused one are not. Admitting it records its tier for the admin answers and the audit rows.
    #[test]
    fn an_unverified_ready_tarball_is_called_out_and_its_tier_recorded_when_admitted() {
        let why = Some("cannot be verified as FIPS-compliant".to_owned());
        let unverified = found(Some(("unverified", why)));
        assert_eq!(
            unverified.callout().as_deref(),
            Some(
                "    BUSBAR-6022: plugin 'acme-store-x' (alias 'x', file 'acme-store-x.tar.gz', \
                 status=unverified): cannot be verified as FIPS-compliant"
            )
        );
        let known = found(Some(("known_non_fips", None))).callout();
        assert!(
            known.is_some_and(
                |c| c.ends_with("status=known_non_fips): not verified as FIPS-compliant")
            ),
            "a tier without a notice still names why"
        );
        assert_eq!(found(Some(("fips_verified", None))).callout(), None);
        assert_eq!(found(None).callout(), None, "off a FIPS backend");
        let refused = Found::invalid("bad.tar.gz".into(), "no manifest".into());
        assert_eq!(refused.callout(), None, "a refused tarball never loads");

        unverified.admitted("acme-store-x-admitted");
        assert_eq!(
            crate::image::fips_of("acme-store-x-admitted").map(|t| t.0),
            Some("unverified")
        );
    }
}
