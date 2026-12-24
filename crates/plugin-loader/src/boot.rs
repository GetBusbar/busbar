// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::collections::BTreeSet;
use std::sync::Arc;

use busbar_contract::conn::codes::DIRECTION_INBOUND;
use busbar_contract::kinds::codes::KindCode;
use busbar_contract::plugin::Kind;
use busbar_contract::plugin_settings::sugar_words::{
    REWRITE_ALIAS, REWRITE_SUGAR, SECTION_CONSUMED, SECTION_DECLARING, SECTION_SELECTS,
};
use busbar_contract::rendering::{read, Read, ReadNeed};

#[must_use]
pub const fn kind_of(code: KindCode) -> Kind {
    match code {
        KindCode::Store => Kind::Store,
        KindCode::Secret => Kind::Secret,
        KindCode::Auth => Kind::Auth,
        KindCode::Hook => Kind::Hook,
        KindCode::Export => Kind::Export,
        KindCode::Plane => Kind::Plane,
        KindCode::Transport => Kind::Transport,
    }
}

#[must_use]
pub const fn abi_kind_of(code: busbar_plugin_sdk::types::KindCode) -> Kind {
    kind_of(code)
}

/// Plugin features referenced by a configuration document (root keys, modules, sugar refs, URL schemes).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Uses {
    pub roots: BTreeSet<String>,
    /// `(kind, instance, module)` entries under non-plane root keys.
    pub modules: Vec<(KindCode, String, String)>,
    /// Keys of single-entry mappings anywhere in the document (reference sugar words).
    pub refs: BTreeSet<String>,
    /// URL schemes found under `providers:` or non-plane root keys.
    pub schemes: BTreeSet<String>,
}

const DEFINED: [KindCode; 5] = [
    KindCode::Store,
    KindCode::Secret,
    KindCode::Auth,
    KindCode::Hook,
    KindCode::Export,
];

impl Uses {
    #[must_use]
    pub fn of(doc: &serde_json::Value) -> Self {
        let mut uses = Uses::default();
        let Some(root) = doc.as_object() else {
            return uses;
        };
        uses.roots = root.keys().cloned().collect();
        refs(doc, &mut uses.refs);
        for code in DEFINED {
            let Some(key) = kind_of(code).root_key() else {
                continue;
            };
            let Some(v) = root.get(key) else {
                continue;
            };
            schemes(v, &mut uses.schemes);
            match (code, v.as_object()) {
                (KindCode::Store, Some(entry)) => {
                    if let Some(m) = entry.get("module").and_then(|m| m.as_str()) {
                        uses.modules.push((code, key.to_string(), m.to_string()));
                    }
                }

                (KindCode::Secret, Some(map)) => {
                    // An entry that names no `module:` is opened from the plugin of its own name.
                    for (name, entry) in map {
                        let module = entry.get("module").and_then(|m| m.as_str());
                        let module = module.unwrap_or(name).to_string();
                        uses.modules.push((code, name.clone(), module));
                    }
                }

                (_, Some(map)) => {
                    for (name, entry) in map {
                        if let Some(m) = entry.get("module").and_then(|m| m.as_str()) {
                            uses.modules.push((code, name.clone(), m.to_string()));
                        }
                    }
                }
                _ => {}
            }
        }
        if let Some(v) = kind_of(KindCode::Transport)
            .root_key()
            .and_then(|k| root.get(k))
        {
            schemes(v, &mut uses.schemes);
        }
        uses
    }
}

impl Uses {
    #[must_use]
    pub fn reaching<'u>(mut self, urls: impl IntoIterator<Item = &'u str>) -> Self {
        for url in urls {
            schemes(
                &serde_json::Value::String(url.to_string()),
                &mut self.schemes,
            );
        }
        self
    }
}

fn refs(v: &serde_json::Value, out: &mut BTreeSet<String>) {
    match v {
        serde_json::Value::Object(map) => {
            if map.len() == 1 {
                out.extend(map.keys().cloned());
            }
            map.values().for_each(|v| refs(v, out));
        }
        serde_json::Value::Array(items) => items.iter().for_each(|v| refs(v, out)),
        _ => {}
    }
}

fn schemes(v: &serde_json::Value, out: &mut BTreeSet<String>) {
    match v {
        serde_json::Value::String(s) => {
            if let Some((scheme, _)) = s.split_once("://") {
                let ok = scheme.starts_with(|c: char| c.is_ascii_alphabetic())
                    && scheme
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || "+.-".contains(c));
                if ok {
                    out.insert(scheme.to_ascii_lowercase());
                }
            }
        }
        serde_json::Value::Object(map) => map.values().for_each(|v| schemes(v, out)),
        serde_json::Value::Array(items) => items.iter().for_each(|v| schemes(v, out)),
        _ => {}
    }
}

/// Source of a discovered plugin candidate.
#[derive(Debug, Clone)]
pub enum Origin {
    Dropped {
        file: String,
        /// Retained library bytes from the scanned archive.
        bytes: Arc<Vec<u8>>,
    },
}

pub(crate) fn rewrites(r: &Read, class: u32) -> impl Iterator<Item = String> + '_ {
    r.rewrites
        .iter()
        .filter(move |(c, _, _)| *c == class)
        .map(|(_, from, _)| from.clone())
}

/// Discovered plugin metadata parsed from its Statement rendering (never from an opened image).
#[derive(Debug, Clone)]
pub struct Candidate {
    pub kind: KindCode,
    pub name: String,
    pub version: String,
    pub aliases: Vec<String>,
    pub sugar: Vec<String>,
    pub verbs: Vec<String>,
    /// Non-declaring sections that select this plane (owned sections and `SECTION_SELECTS` consumed sections).
    pub selecting: Vec<String>,
    pub schemes: Vec<String>,
    pub needs: Vec<ReadNeed>,
    pub stated: Vec<u8>,
    pub origin: Origin,
    /// `true` if a `kind: secret` source reads local disk (runs on disk lane at config time, never request path).
    pub disk: bool,
    /// Whether a `kind: hook` plugin's `decide` may answer an order (`true` unless declared `false`).
    pub orders: bool,
}

impl Candidate {
    pub fn from_rendering(
        stated: Vec<u8>,
        alias: Option<&str>,
        origin: Origin,
    ) -> Result<Self, String> {
        let r: Read = read(&stated).map_err(|e| {
            format!(
                "the Statement rendering does not read back: byte {} is not {}",
                e.at, e.what
            )
        })?;
        let kind = KindCode::from_raw(r.kind)
            .ok_or_else(|| format!("the Statement names kind {}", r.kind))?;
        // `Need::details` is reserved; reject non-zero values rather than silently ignoring them.
        if let Some(at) = r.needs.iter().position(|need| {
            need.details.fmt != 0 || need.details.flags != 0 || !need.details.bytes.is_empty()
        }) {
            return Err(format!(
                "need {at} states details: `Need::details` is reserved and must be zero"
            ));
        }
        if kind == KindCode::Transport {
            let claims: Vec<_> = r.claims.iter().map(String::as_str).collect();
            busbar_contract::transport::listener_bindings::read(&r.extensions.bytes, &claims)?;
        }
        let words = |class| rewrites(&r, class);
        let mut aliases: Vec<String> = words(REWRITE_ALIAS).collect();
        if let Some(a) = alias.filter(|a| *a != r.name && !aliases.iter().any(|x| x == a)) {
            aliases.push(a.to_string());
        }
        Ok(Self {
            kind,
            aliases,
            sugar: words(REWRITE_SUGAR).collect(),
            verbs: r
                .sections
                .iter()
                .filter(|(_, flags)| flags & SECTION_DECLARING != 0)
                .map(|(name, _)| name.clone())
                .collect(),
            selecting: r
                .sections
                .iter()
                .filter(|(_, flags)| {
                    flags & SECTION_DECLARING == 0
                        && (flags & SECTION_CONSUMED == 0 || flags & SECTION_SELECTS != 0)
                })
                .map(|(name, _)| name.clone())
                .collect(),
            schemes: r.claims,
            needs: r.needs,
            name: r.name,
            version: r.version,
            stated,
            origin,
            disk: false,
            orders: true,
        })
    }

    pub fn from_manifest(
        stated: Vec<u8>,
        manifest: &crate::sign::Manifest,
        origin: Origin,
    ) -> Result<Self, String> {
        Self::from_rendering(stated, Some(&manifest.alias), origin)
            .map(|c| c.answering(&manifest.former_names))
            .map(|c| c.reading_disk(manifest.declares.disk))
            .map(|c| c.ordering(manifest.declares.hook_orders()))
    }

    #[must_use]
    pub fn ordering(mut self, orders: bool) -> Self {
        self.orders = orders;
        self
    }

    #[must_use]
    pub fn reading_disk(mut self, disk: bool) -> Self {
        self.disk = disk;
        self
    }

    #[must_use]
    pub fn answering<S: AsRef<str>>(mut self, names: impl IntoIterator<Item = S>) -> Self {
        for word in names {
            let word = word.as_ref();
            if !self.answers(word) {
                self.aliases.push(word.to_string());
            }
        }
        self
    }

    pub(crate) fn answers(&self, word: &str) -> bool {
        self.name == word || self.aliases.iter().any(|a| a == word)
    }

    #[must_use]
    pub fn serves(&self, uses: &Uses) -> bool {
        uses.schemes
            .iter()
            .any(|s| self.schemes.contains(s) || self.answers(s))
            || (self.kind == KindCode::Transport
                && read(&self.stated).ok().is_some_and(|stated| {
                    let claims: Vec<_> = stated.claims.iter().map(String::as_str).collect();
                    // The legacy slot exists even when its address is implicit. Its declaration
                    // selects the transport before OPEN; a URL need is not required.
                    busbar_contract::transport::listener_bindings::read(
                        &stated.extensions.bytes,
                        &claims,
                    )
                    .is_ok_and(|bindings| bindings.iter().any(|binding| binding.slot == "listen"))
                }))
    }
}

pub fn sugars_of(candidates: &[Candidate]) -> Result<busbar_contract::secret_ref::Sugars, String> {
    let mut sugars = busbar_contract::secret_ref::Sugars::default();
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for c in candidates {
        if !seen.insert(c.name.as_str()) {
            continue;
        }
        let r: Read = read(&c.stated).map_err(|e| {
            format!(
                "plugin '{}': its Statement rendering does not read back at byte {}",
                c.name, e.at
            )
        })?;
        sugars
            .declare(&c.name, &r.rewrites)
            .map_err(|e| with_origins(e, candidates))?;
    }
    Ok(sugars)
}

fn origin_of(c: &Candidate) -> &str {
    match &c.origin {
        Origin::Dropped { file, .. } => file,
    }
}

fn with_origins(mut refusal: String, candidates: &[Candidate]) -> String {
    let mut named: Vec<String> = Vec::new();
    for c in candidates {
        let line = format!("'{}' from {}", c.name, origin_of(c));
        if refusal.contains(&format!("'{}'", c.name)) && !named.contains(&line) {
            named.push(line);
        }
    }
    if !named.is_empty() {
        refusal.push_str(" (");
        refusal.push_str(&named.join("; "));
        refusal.push(')');
    }
    refusal
}

/// Format a native admission refusal for boot output. On `NameConflict` (duplicate identity or
/// `former_names` entry), appends each claimant's origin so the operator knows which archive to
/// remove: the archive filename via `file_of`, or `linked` for a compiled-in image.
/// Non-conflict refusals are returned unchanged.
pub fn claim_conflict(
    refusal: &crate::refusal::Refusal,
    newcomer: &crate::admit::Signer,
    admitted: &crate::instance::ImagesBuilder,
    file_of: &dyn Fn(&str) -> Option<String>,
) -> String {
    let mut line = refusal.to_string();
    if refusal.code != crate::refusal::RefusalCode::NameConflict {
        return line;
    }
    let named = |identity: &str, signer: &crate::admit::Signer| {
        signer.origin(identity, file_of).map_or_else(
            || format!("'{identity}'"),
            |origin| format!("'{identity}' from {origin}"),
        )
    };
    let claimants: Vec<String> = refusal
        .plugin
        .as_deref()
        .map(|identity| named(identity, newcomer))
        .into_iter()
        .chain(
            admitted
                .claimant(&refusal.have)
                .map(|(identity, signer)| named(identity, signer)),
        )
        .collect();
    if !claimants.is_empty() {
        line.push_str(" (");
        line.push_str(&claimants.join("; "));
        line.push_str("; remove one)");
    }
    line
}

/// Selected plugin candidate paired with its configured instance name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selected {
    pub candidate: usize,
    pub instance: String,
}

#[must_use]
pub fn select(uses: &Uses, candidates: &[Candidate]) -> Vec<Selected> {
    let mut out = Vec::new();
    let mut taken: BTreeSet<(u32, String)> = BTreeSet::new();
    let mut take = |out: &mut Vec<Selected>, i: usize, kind: KindCode, instance: String| {
        if taken.insert((kind as u32, instance.clone())) {
            out.push(Selected {
                candidate: i,
                instance,
            });
        }
    };
    for (i, c) in candidates.iter().enumerate() {
        match c.kind {
            KindCode::Plane => {
                if let Some(at) = plane_use(uses, c) {
                    let verb = c.verbs.first().map_or(at, String::as_str);
                    take(&mut out, i, c.kind, verb.to_string());
                }
            }
            KindCode::Transport => {
                if c.serves(uses) {
                    take(&mut out, i, c.kind, c.name.clone());
                }
            }
            kind => {
                for (k, instance, module) in &uses.modules {
                    if *k == kind && c.answers(module) {
                        take(&mut out, i, kind, instance.clone());
                    }
                }
                if c.sugar.iter().any(|s| uses.refs.contains(s)) {
                    take(&mut out, i, kind, c.name.clone());
                }
            }
        }
    }
    out
}

#[must_use]
pub fn plane_use<'c>(uses: &Uses, plane: &'c Candidate) -> Option<&'c str> {
    if plane.kind != KindCode::Plane {
        return None;
    }
    plane
        .verbs
        .iter()
        .chain(&plane.selecting)
        .find(|v| uses.roots.contains(*v))
        .map(String::as_str)
}

pub struct Build<'a> {
    pub scan: Option<Scan<'a>>,
}

pub struct Scan<'a> {
    pub policy: crate::sign::TrustPolicy,

    pub dir: Option<&'a std::path::Path>,
}

/// Progress notification emitted by [`registry`].
#[derive(Debug)]
pub enum Note<'r> {
    Off,
    Scanned(&'r crate::PluginRegistry),
}

pub fn registry(
    b: Build<'_>,
    note: &mut dyn FnMut(Note<'_>),
) -> Result<crate::PluginRegistry, String> {
    let Some(scan) = b.scan else {
        return Ok(crate::PluginRegistry::empty());
    };
    let Some(dir) = scan.dir else {
        note(Note::Off);
        return Ok(crate::PluginRegistry::empty());
    };
    let registry = crate::scan_and_validate(dir, &scan.policy)
        .map_err(|errs| format!("plugin validation failed:\n  - {}", errs.join("\n  - ")))?;
    note(Note::Scanned(&registry));
    Ok(registry)
}

/// Owner of an inbound listener bind.
#[derive(Debug, Clone, PartialEq)]
pub enum BindOwner {
    /// Host-owned root listener (`listen` or `admin_listen`).
    Root,
    /// Selected plugin instance's `DIRECTION_INBOUND` need.
    Need {
        /// Configured instance name.
        instance: String,
        /// Plugin kind.
        kind: KindCode,
        /// Zero-based index into the instance's Statement needs.
        need: u32,
    },
}

/// Inbound listener binding collected from either the host's root listeners
/// (`listen` and `admin_listen`) or a selected instance's `DIRECTION_INBOUND` need.
/// Each need binding is read from the settings block named by `target_from`,
/// using the `{listen, tls: {cert, key, client_ca?}, max_conns?}` shape.
/// TLS fields carry typed secret references resolved via the secret kind before bind.
#[derive(Debug, Clone, PartialEq)]
pub struct InboundBind {
    /// Listener owner (root or plugin need).
    pub owner: BindOwner,
    /// Transport claim named by the need (empty for root listeners).
    pub transport: String,
    /// Config path (`<section>.<instance>.<path>` for a need,
    /// or the root key for root listeners).
    pub at: String,
    /// Socket address to bind.
    pub listen: std::net::SocketAddr,
    /// Typed TLS secret references (`None` means cleartext).
    pub tls: Option<busbar_contract::conn::inbound::TlsCfg>,
    /// Maximum concurrent connections.
    pub max_conns: u64,
}

impl InboundBind {
    #[must_use]
    pub fn listen_setting(&self) -> String {
        match self.owner {
            BindOwner::Root => self.at.clone(),
            BindOwner::Need { .. } => format!("{}.listen", self.at),
        }
    }
}

fn instance_settings<'d>(
    doc: &'d serde_json::Value,
    kind: KindCode,
    instance: &str,
) -> Option<(&'d serde_json::Value, String)> {
    let at = |v: Option<&'d serde_json::Value>, spelled: String| v.map(|v| (v, spelled));
    match kind {
        KindCode::Transport => None,
        KindCode::Plane => at(doc.get(instance), instance.to_string()),
        KindCode::Store => {
            let key = kind_of(kind).root_key()?;
            at(doc.get(key)?.get("settings"), format!("{key}.settings"))
        }
        KindCode::Secret | KindCode::Auth | KindCode::Hook | KindCode::Export => {
            let key = kind_of(kind).root_key()?;
            at(
                doc.get(key)?.get(instance)?.get("settings"),
                format!("{key}.{instance}.settings"),
            )
        }
    }
}

fn collide(a: std::net::SocketAddr, b: std::net::SocketAddr) -> bool {
    a.port() != 0
        && a.port() == b.port()
        && (a.ip() == b.ip() || a.ip().is_unspecified() || b.ip().is_unspecified())
}

/// Collect an instance's opaque settings using only the common kind envelope.
pub fn listener_settings(
    doc: &serde_json::Value,
    kind: KindCode,
    instance: &str,
) -> Result<Option<(busbar_contract::plugin_settings::Settings, String)>, String> {
    instance_settings(doc, kind, instance)
        .map(|(value, base)| {
            use serde::Deserialize;
            busbar_contract::plugin_settings::Settings::deserialize(value)
                .map(|settings| (settings, base.clone()))
                .map_err(|_| format!("{base}: settings must be an object"))
        })
        .transpose()
}

pub fn inbound(
    seal: &busbar_contract::caps::KernelSeal,
    doc: &serde_json::Value,
    candidates: &[Candidate],
    selected: &[Selected],
    root: Vec<InboundBind>,
) -> Result<Vec<InboundBind>, String> {
    let mut out = root;
    for s in selected {
        let c = candidates
            .get(s.candidate)
            .ok_or_else(|| format!("{}: no such candidate", s.instance))?;
        if !c
            .needs
            .iter()
            .any(|need| need.direction == DIRECTION_INBOUND)
        {
            continue;
        }
        let (settings, base) = listener_settings(doc, c.kind, &s.instance)?
            .ok_or_else(|| format!("{} ({}): settings are not set", s.instance, c.name))?;
        let claims = busbar_contract::conn::inbound::admit(seal, &settings, &c.needs)
            .map_err(|why| format!("{base}.{why}"))?;
        for claim in claims {
            let at = format!("{base}.{}", claim.path);
            let binding = claim
                .binding
                .ok_or_else(|| format!("{at}: not set; an inbound listener needs `listen`"))?;
            if let Some(old) = out.iter().find(|old| collide(old.listen, binding.listen)) {
                return Err(format!(
                    "{at}.listen: {} is already taken by `{}`",
                    binding.listen,
                    old.listen_setting()
                ));
            }
            out.push(InboundBind {
                owner: BindOwner::Need {
                    instance: s.instance.clone(),
                    kind: c.kind,
                    need: claim.need,
                },
                transport: c.needs[claim.need as usize].transport.clone(),
                at,
                listen: binding.listen,
                tls: binding.tls,
                max_conns: binding.max_conns,
            });
        }
    }
    Ok(out)
}

/// Settings a plugin's schema marks `x-busbar-public`, keyed by all names that resolve to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicSettings {
    pub name: String,
    pub words: Vec<String>,
    pub public: BTreeSet<String>,
}

pub fn public_settings(stated: &[u8], words: &[&str]) -> Result<Option<PublicSettings>, String> {
    use busbar_contract::plugin_settings::sugar_words::REWRITE_ALIAS;
    let r: Read = read(stated)
        .map_err(|e| format!("a Statement rendering does not read back at byte {}", e.at))?;
    let public = crate::settings_schema::public_settings_of_statement(
        &r.settings_schema.bytes,
        &r.secret_refs,
    )
    .map_err(|e| format!("plugin '{}': {e}", r.name))?;
    if public.is_empty() {
        return Ok(None);
    }
    let mut answers: Vec<String> = std::iter::once(r.name.clone())
        .chain(
            r.rewrites
                .iter()
                .filter(|(class, _, _)| *class == REWRITE_ALIAS)
                .map(|(_, from, _)| from.clone()),
        )
        .chain(words.iter().map(|w| (*w).to_string()))
        .collect();
    answers.sort();
    answers.dedup();
    Ok(Some(PublicSettings {
        name: r.name,
        words: answers,
        public,
    }))
}
