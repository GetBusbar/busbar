// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plugin image admission, stamp verification, FIPS tier tracking, and describe extraction.

use std::{borrow::Cow, collections::BTreeMap, sync::Mutex, sync::PoisonError};

use crate::errors::Refusal;
use busbar_artifact_verifier::sign;
use busbar_plugin_sdk::ffi::host::OpenAnswer;
use busbar_plugin_sdk::ffi::image::Admitted;
use busbar_plugin_sdk::ffi::{Host, Kind, KindCode, LinkedPlugin, Status};
use busbar_plugin_sdk::host_side::entry::guard_fixed;
use busbar_plugin_sdk::host_side::watch::{ENTRY_CLOSE, ENTRY_DESCRIBE, ENTRY_OPEN};
use busbar_plugin_sdk::records::Records;
use busbar_plugin_sdk::stamp::{self, Stamp};
use busbar_plugin_sdk::{fp, versions};
use zerocopy::FromBytes as _;

pub mod dir;
pub mod fetch;
pub(crate) mod stage;

/// Process-wide host callback table backed by [`crate::crypto::Core`].
pub static HOST: Host = busbar_plugin_sdk::host_side::host::<crate::crypto::Core>();

/// Maximum answer buffer size for a single plugin entry call.
pub const OUT_MAX: usize = 256 * 1024;

/// Maximum store answer: a store's declared `max_out` is held to it, and one that declares none keeps `OUT_MAX`.
pub const STORE_OUT_MAX: usize = 4 << 20;

pub(crate) const PLUGIN_REFUSED: u16 = 9007;

/// FIPS admission tier (`fips_verified`, `known_non_fips`, or `unverified`) and optional operator notice.
pub type FipsTier = (&'static str, Option<String>);
const VERIFIED: FipsTier = ("fips_verified", None);

static FIPS: Mutex<BTreeMap<String, FipsTier>> = Mutex::new(BTreeMap::new());
/// The SHA-256 of each admitted plugin's archive, by plugin name.
static ARCHIVES: Mutex<BTreeMap<String, String>> = Mutex::new(BTreeMap::new());

impl_one! {
    pub fn note_fips(name: &str, tier: Option<FipsTier>) { if let Some(t) = tier { FIPS.lock().unwrap_or_else(PoisonError::into_inner).insert(name.to_owned(), t); } }
    pub fn fips_of(name: &str) -> Option<FipsTier> { FIPS.lock().unwrap_or_else(PoisonError::into_inner).get(name).cloned() }
    pub(crate) fn note_archive(name: &str, sha256: &str) { if !sha256.is_empty() { ARCHIVES.lock().unwrap_or_else(PoisonError::into_inner).insert(name.to_owned(), sha256.to_owned()); } }
    /// The lowercase hex SHA-256 of the archive the plugin `name` was admitted from; `None` for a linked one.
    pub fn archive_of(name: &str) -> Option<String> { ARCHIVES.lock().unwrap_or_else(PoisonError::into_inner).get(name).cloned() }
    /// Returns `(plugin_name, tier)` for admitted images not verified by the active FIPS backend.
    pub fn non_fips() -> Vec<(String, &'static str)> { FIPS.lock().unwrap_or_else(PoisonError::into_inner).iter().filter(|(_, t)| t.0 != VERIFIED.0).map(|(n, t)| (n.clone(), t.0)).collect() }
}

/// Compiled-in plugin entry pairing its manifest alias with its static header.
#[derive(Clone, Copy)]
pub struct Linked {
    pub alias: &'static str,
    pub plugin: &'static LinkedPlugin,
}

impl std::fmt::Debug for Linked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Linked")
            .field("alias", &self.alias)
            .finish()
    }
}

/// Admitted plugin image whose header and stamp passed contract verification.
#[derive(Debug)]
pub struct Image {
    pub alias: Cow<'static, str>,
    pub name: String,
    pub version: String,
    pub kind: KindCode,
    pub revision: u32,
    pub slot: u32,
    pub former_names: Vec<String>,
    pub bundled: bool,
    pub first_party: bool,
    pub trusted: bool,
    pub keys_version: Option<u64>,
    pub(crate) admitted: Admitted,
    pub(crate) describe_cache: std::sync::OnceLock<Result<Box<[u8]>, Status>>,
}

impl_one! { pub(crate) fn text(field: &[u8]) -> String { let end = field.iter().position(|b| *b == 0).unwrap_or(field.len()); String::from_utf8_lossy(&field[..end]).into_owned() } }

pub(crate) fn parse_former_names(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

pub(crate) fn judge(s: &Stamp) -> Result<KindCode, &'static str> {
    if s.magic != stamp::STAMP_MAGIC
        || s.format != stamp::STAMP_FORMAT
        || s.size as usize != core::mem::size_of::<Stamp>()
    {
        return Err("its stamp is not a busbar plugin stamp");
    }
    if s.flags & !stamp::STAMP_FLAGS_KNOWN != 0 {
        return Err("its stamp sets an unknown flag");
    }
    let kind = KindCode::from_raw(s.kind).ok_or("its stamp names no kind")?;
    let core_ok = s.core_abi == stamp::CORE
        && ((s.core_minor == stamp::CORE_MINOR && s.core_layout == fp::GENERIC_FP)
            || (s.core_minor == stamp::CORE_2_2_MINOR && s.core_layout == stamp::CORE_2_2_FP)
            || (s.core_minor == stamp::CORE_2_1_MINOR && s.core_layout == stamp::CORE_2_1_FP)
            || (s.core_minor == 0 && s.core_layout == 0xb80f_d700_4d6e_c6ba));
    let kind_ok = s.kind_abi == versions::abi_of(kind)
        && s.kind_minor == versions::minor_of(kind)
        && s.layout == fp::KIND_FP[kind as usize]
        && (versions::min_revision_of(kind)..=versions::revision_of(kind))
            .contains(&s.kind_revision);
    if !core_ok {
        return Err("it was built for another core contract");
    }
    if !kind_ok {
        return Err("it was built for another kind contract");
    }
    if s.target != stamp::target_now() {
        return Err("it was built for another target");
    }
    if !busbar_artifact_verifier::metadata::release::engine_in_range(s.engine_min, s.engine_max) {
        return Err("it was built for another engine version");
    }
    if s.flags & stamp::STAMP_OUT_OF_PROCESS != 0 {
        return Err("out-of-process plugins are not supported");
    }
    if text(&s.crypto) != "host" {
        return Err("it does not run on the host's crypto");
    }
    Ok(kind)
}

/// Admits a compiled-in plugin at host `slot` after validating its header and stamp.
pub fn admit(linked: Linked, slot: u32) -> Result<Image, Refusal> {
    let refuse = |why: String| {
        let said = format!("plugin `{}` was refused: {why}", linked.alias);
        Refusal::new(PLUGIN_REFUSED, said)
    };
    let admitted = Admitted::linked(linked.plugin).map_err(|e| refuse(format!("{e:?}")))?;
    let s = Stamp::ref_from_bytes(&admitted.stamp().0[..])
        .map_err(|_| refuse("its stamp cannot be read".into()))?;
    let kind = judge(s).map_err(|why| refuse(why.into()))?;
    let (name, former_names) = (text(&s.name), parse_former_names(admitted.former_names()));
    note_fips(&name, sign::is_fips_active().then_some(VERIFIED));
    Ok(Image {
        alias: Cow::Borrowed(linked.alias),
        name,
        version: text(&s.version),
        kind,
        revision: s.kind_revision,
        slot,
        former_names,
        bundled: true,
        first_party: true,
        trusted: true,
        keys_version: None,
        admitted,
        describe_cache: std::sync::OnceLock::new(),
    })
}

pub(crate) fn kind_prefixes(kind: &str) -> &'static [&'static str] {
    match kind {
        "secret" => &["busbar-secret-", "secret-"],
        "hook" => &["busbar-hook-", "busbar-hooks-", "hook-", "hooks-"],
        "export" => &["busbar-export-", "export-"],
        "store" => &["busbar-store-", "store-"],
        "auth" => &["busbar-auth-", "auth-"],
        "transport" => &["busbar-transport-", "transport-"],
        "plane" => &["busbar-plane-", "plane-"],
        _ => &[],
    }
}

pub fn kind_str(kind: KindCode) -> &'static str {
    match kind {
        KindCode::Secret => "secret",
        KindCode::Hook => "hook",
        KindCode::Export => "export",
        KindCode::Store => "store",
        KindCode::Auth => "auth",
        KindCode::Transport => "transport",
        KindCode::Plane => "plane",
    }
}

impl Image {
    /// Whether this image answers to operator module word `word` (exact alias/name, kind-stripped short name, or former name).
    pub fn answers_to(&self, word: &str) -> bool {
        if self.alias.as_ref() == word
            || self.name == word
            || self.former_names.iter().any(|f| f == word)
        {
            return true;
        }
        let prefixes = kind_prefixes(kind_str(self.kind));
        let check = |cand: &str| {
            cand == word
                || cand.strip_prefix("busbar-") == Some(word)
                || prefixes.iter().any(|p| cand.strip_prefix(p) == Some(word))
        };
        check(self.alias.as_ref()) || check(&self.name)
    }

    impl_one! {
        pub fn is_plane(&self) -> bool { self.kind == KindCode::Plane }
        /// Returns `(core_abi, core_minor, core_layout, kind_abi, kind_minor, layout)` from the stamp.
        pub fn contract(&self) -> Option<(u32, u32, u64, u32, u32, u64)> { let s = Stamp::ref_from_bytes(&self.admitted.stamp().0[..]).ok()?; Some((s.core_abi, s.core_minor, s.core_layout, s.kind_abi, s.kind_minor, s.layout)) }
        /// Cached raw `describe` payload for this image.
        pub fn describe_cached(&self) -> Result<&[u8], Status> { self.describe_cache.get_or_init(|| { let mut buf = vec![0u8; OUT_MAX]; self.describe_into(&mut buf) }).as_deref().map_err(|&status| status) }
        /// Cached raw `describe` payload populated using a caller-owned reusable scratch buffer (`OUT_MAX`).
        pub fn describe_cached_with(&self, scratch: &mut [u8]) -> Result<&[u8], Status> { self.describe_cache.get_or_init(|| self.describe_into(scratch)).as_deref().map_err(|&status| status) }
        fn describe_into(&self, buf: &mut [u8]) -> Result<Box<[u8]>, Status> { let res = guard_fixed(self.slot, ENTRY_DESCRIBE, buf, |lease| match self.admitted.describe(&HOST, lease) { Status::OK => Ok(lease.with_answer(|b| Box::<[u8]>::from(b))), other => Err(other) }).unwrap_or(Err(Status::FAULT)); if let Err(status) = &res { crate::console(2, format_args!("busbar: plugin `{}` describe failed ({status:?}): nothing it declares is used", self.alias)); } buf.fill(0); zeroize::optimization_barrier(&*buf); res }
        pub fn describe(&self) -> Result<Vec<u8>, Status> { self.describe_cached().map(<[u8]>::to_vec) }
    }

    /// Runs a synchronous `open` and immediate `close` against `config` (fails if `open` yields a NEED chain).
    pub fn open_close<K: Kind>(&self, config: &[u8]) -> Result<(), Status> {
        if self.kind != K::CODE {
            return Err(Status::FAULT);
        }
        let mut buf = vec![0u8; OUT_MAX];
        let answer = guard_fixed(self.slot, ENTRY_OPEN, &mut buf, |lease| {
            self.admitted.open::<K>(&HOST, config.to_vec(), 0, lease)
        })
        .ok_or(Status::FAULT)?;
        match answer {
            OpenAnswer::Done(Status::OK, Some(instance)) => {
                guard_fixed(self.slot, ENTRY_CLOSE, &mut [], |_| drop(instance))
                    .ok_or(Status::FAULT)
            }
            OpenAnswer::Done(status, _) => Err(status),
            OpenAnswer::Chain(_) => Err(Status::FAULT),
        }
    }
}

/// Configuration-facing terms extracted from a plane or hook image's `describe` records.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Declared {
    pub term: Option<String>,
    pub protocols: Vec<String>,
    pub members: Vec<String>,
    pub groups: Vec<String>,
    pub words: Vec<String>,
    pub catalog: bool,
    pub things: Vec<String>,
    pub sums: Vec<String>,
    pub legacy: bool,
    pub labels: Vec<(String, String)>,
    pub kinds: Vec<String>,
    pub public_url_path: Option<String>,
    pub adopts: Vec<String>,
    pub trip_only: bool,
    pub verify_manifest: bool,
    pub has_probe: bool,
}

impl Image {
    /// Extracts [`Declared`] metadata from this image's `describe` output.
    pub fn declared(&self) -> Declared {
        if !matches!(self.kind, KindCode::Plane | KindCode::Hook) {
            return Declared::default();
        }
        use busbar_plugin_sdk::host_side::answer::decode_ledger_decl;
        use busbar_plugin_sdk::plane::RouteAdmissionRec;
        use busbar_plugin_sdk::records::tag as g;
        use busbar_plugin_sdk::{hook::tag as ht, plane::tag as pt};
        let mut out = Declared::default();
        let Ok(items) = self.describe_cached() else {
            return out;
        };
        for rec in Records::new(items).flatten() {
            match (self.kind, rec.tag) {
                (KindCode::Plane, pt::D_ROOT_TERM) => out.term = rec.text().ok().map(str::to_owned),
                (KindCode::Plane, pt::D_PUBLIC_URL_PATH) => {
                    out.public_url_path = rec.text().ok().map(str::to_owned);
                }
                (KindCode::Plane, pt::D_PROVIDER_SCHEMA) => out.catalog = true,
                (KindCode::Plane, pt::D_LEGACY_CLASS) => out.legacy = true,
                (KindCode::Plane, g::D_FACTS) => {
                    if let Ok(m) = rec.pod::<busbar_plugin_sdk::records::MaskRec>() {
                        out.trip_only = (m.mask & busbar_plugin_sdk::plane::FB_TRIP_ONLY) != 0;
                        out.verify_manifest |=
                            (m.mask & busbar_plugin_sdk::plane::FB_VERIFY_MANIFEST) != 0;
                    }
                }
                (KindCode::Plane, pt::D_ADOPTS_ROOT) => {
                    if let Some(from) = rec
                        .nested()
                        .flatten()
                        .find(|r| r.tag == pt::AR_FROM)
                        .and_then(|r| r.text().ok())
                    {
                        out.adopts.push(from.to_owned());
                    }
                }
                (_, g::D_LEDGER) => {
                    out.things
                        .extend(decode_ledger_decl(rec.body).ok().map(str::to_owned));
                }
                (_, g::D_LEDGER_SUM) => {
                    let sum = rec
                        .body
                        .split_first()
                        .and_then(|(&n, r)| std::str::from_utf8(r.get(..usize::from(n))?).ok());
                    out.sums
                        .extend(sum.filter(|s| !s.is_empty()).map(str::to_owned));
                }
                (KindCode::Plane, pt::D_METRIC_LABEL) => {
                    let text =
                        |tag: u16| rec.nested().flatten().find(|r| r.tag == tag)?.text().ok();
                    if let (Some(slot), Some(word)) = (text(pt::ML_SLOT), text(pt::ML_WORD)) {
                        out.labels.push((slot.to_owned(), word.to_owned()));
                    }
                }
                (KindCode::Plane, pt::D_ROUTE_ADMISSION) => {
                    let tail = rec.pod_tail::<RouteAdmissionRec>().map(|(_, tail)| tail);
                    let kind = tail.ok().and_then(|tail| std::str::from_utf8(tail).ok());
                    if let Some(kind) =
                        kind.filter(|k| !k.is_empty() && !out.kinds.iter().any(|seen| seen == *k))
                    {
                        out.kinds.push(kind.to_owned());
                    }
                }
                (KindCode::Plane, pt::D_PROVIDER_PROTOCOL) => {
                    out.protocols.extend(rec.text().ok().map(str::to_owned));
                }
                (KindCode::Plane, pt::D_UPSTREAM_PATH) => {
                    out.members.extend(rec.text().ok().map(str::to_owned));
                }
                (KindCode::Plane, pt::D_GROUP_PATH) => {
                    out.groups.extend(rec.text().ok().map(str::to_owned));
                }
                (KindCode::Plane, g::D_METHODS) => {
                    if let Ok(bits) = rec.pod::<busbar_plugin_sdk::records::U64Rec>() {
                        if bits.value & busbar_plugin_sdk::plane::M_PROBE != 0 {
                            out.has_probe = true;
                        }
                    }
                }
                (KindCode::Hook, ht::D_WORD) => {
                    out.words.extend(rec.text().ok().map(str::to_owned));
                }
                _ => {}
            }
        }
        out
    }
}

#[cfg(test)]
mod fips_tier_tests {
    #[test]
    fn a_noted_fips_tier_reads_back_and_only_unverified_ones_are_non_fips() {
        let why = Some("not attested".to_owned());
        super::note_fips("tier-test-verified", Some(super::VERIFIED));
        super::note_fips("tier-test-unverified", Some(("unverified", why.clone())));
        super::note_fips("tier-test-off", None);
        assert_eq!(
            super::fips_of("tier-test-verified"),
            Some(("fips_verified", None))
        );
        assert_eq!(
            super::fips_of("tier-test-unverified"),
            Some(("unverified", why))
        );
        assert_eq!(super::fips_of("tier-test-off"), None, "nothing noted");
        let listed = super::non_fips();
        let unverified = ("tier-test-unverified".to_owned(), "unverified");
        assert!(listed.contains(&unverified), "{listed:?}");
        assert!(
            !listed.iter().any(|(name, _)| name == "tier-test-verified"),
            "{listed:?}"
        );
    }
}
