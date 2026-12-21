// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Linked images: a plugin compiled into the binary is its `PLUGIN` header (a `LinkedPlugin`: the `#[repr(C)]`
//! header and its 272-byte stamp). Admission reads the stamp through the SDK's own `Stamp` type and judges it
//! against the SDK's own contract constants, so rc3 restates no layout and keeps no version table: the frozen
//! ABI is the only source of every number checked here (RC3-DESIGN §1.3).

use std::{borrow::Cow, collections::BTreeMap, sync::Mutex, sync::PoisonError};

use busbar_artifact_verifier::sign;
use busbar_errors::Refusal;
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

/// The one process-wide host table: the SDK's host side over rc3's crypto bodies.
pub static HOST: Host = busbar_plugin_sdk::host_side::host::<crate::crypto::Core>();

/// The largest answer one entry may write (the engine's `OUT_MAX`, IF §10.1).
pub const OUT_MAX: usize = 256 * 1024;

/// rc1's refusal code for a plugin image the host does not admit. M2 takes it from the generated catalog.
pub(crate) const PLUGIN_REFUSED: u16 = 9007;

/// A FIPS backend's tier for one admitted image: `fips_verified`, `known_non_fips` or `unverified`, and the
/// operator notice of a tier that is not verified.
pub type FipsTier = (&'static str, Option<String>);
/// The tier of every linked image under a FIPS backend: busbar's own build, verified with the binary.
const VERIFIED: FipsTier = ("fips_verified", None);

/// Every admitted image's FIPS tier by plugin name, recorded only under a FIPS backend: `GET /plugins` `.fips`, the
/// `/info` `non_fips_plugin_loaded` warnings and the `plugin.fips.non_compliant` audit rows read it.
static FIPS: Mutex<BTreeMap<String, FipsTier>> = Mutex::new(BTreeMap::new());

impl_one! {
    /// Records `name`'s FIPS tier as its image is admitted (none: the backend is not a FIPS one).
    pub fn note_fips(name: &str, tier: Option<FipsTier>) { if let Some(t) = tier { FIPS.lock().unwrap_or_else(PoisonError::into_inner).insert(name.to_owned(), t); } }
    /// `name`'s FIPS tier, when a FIPS backend classified its image.
    pub fn fips_of(name: &str) -> Option<FipsTier> { FIPS.lock().unwrap_or_else(PoisonError::into_inner).get(name).cloned() }
    /// Every admitted image a FIPS backend does not verify: its plugin name and tier word.
    pub fn non_fips() -> Vec<(String, &'static str)> { FIPS.lock().unwrap_or_else(PoisonError::into_inner).iter().filter(|(_, t)| t.0 != VERIFIED.0).map(|(n, t)| (n.clone(), t.0)).collect() }
}

/// A compiled-in plugin as the dist manifest names it.
#[derive(Clone, Copy)]
pub struct Linked {
    /// The manifest's row name (`store-memory`).
    pub alias: &'static str,
    /// The image's header.
    pub plugin: &'static LinkedPlugin,
}

impl std::fmt::Debug for Linked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Linked")
            .field("alias", &self.alias)
            .finish()
    }
}

/// An admitted image: its header passed every stamp check.
#[derive(Debug)]
pub struct Image {
    /// The manifest's row name or short alias.
    pub alias: Cow<'static, str>,
    /// The stamp's plugin name.
    pub name: String,
    /// The stamp's plugin version.
    pub version: String,
    /// The kind the stamp names.
    pub kind: KindCode,
    /// The kind revision its stamp states (the ADDED items it may state).
    pub revision: u32,
    /// The host slot its entries run under (log attribution, the watchdog word, host services).
    pub slot: u32,
    /// Comma-separated `former_names` declared in the plugin header (round 11).
    pub former_names: Vec<String>,
    /// True when compiled into the shipped binary; false when dynamically loaded via `dlopen`.
    pub bundled: bool,
    /// True for linked images and Busbar-signed first-party artifacts.
    pub first_party: bool,
    /// True for linked images and publisher-trusted (first- or third-party) artifacts.
    pub trusted: bool,
    /// Release-keys document version carried by a first-party release seal, when present.
    pub keys_version: Option<u64>,
    pub(crate) admitted: Admitted,
    pub(crate) describe_cache: std::sync::OnceLock<Result<Box<[u8]>, Status>>,
}

// A NUL-padded stamp text field.
impl_one! { pub(crate) fn text(field: &[u8]) -> String { let end = field.iter().position(|b| *b == 0).unwrap_or(field.len()); String::from_utf8_lossy(&field[..end]).into_owned() } }

pub(crate) fn parse_former_names(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Judges a stamp against this build's contract: magic, format and size; known flags; the core contract (first
/// number, second number, fingerprint); the kind contract (first number, second number, fingerprint, revision
/// range); the target; and the crypto word.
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
            || (s.core_minor == stamp::CORE_2_1_MINOR && s.core_layout == stamp::CORE_2_1_FP));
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
    if text(&s.crypto) != "host" {
        return Err("it does not run on the host's crypto");
    }
    Ok(kind)
}

/// Admits a linked image as host slot `slot`: the null-field check, then the stamp judgment.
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
        /// Whether the image is a plane.
        pub fn is_plane(&self) -> bool { self.kind == KindCode::Plane }
        /// Core and kind contract numbers from this image's stamp.
        pub fn contract(&self) -> Option<(u32, u32, u64, u32, u32, u64)> { let s = Stamp::ref_from_bytes(&self.admitted.stamp().0[..]).ok()?; Some((s.core_abi, s.core_minor, s.core_layout, s.kind_abi, s.kind_minor, s.layout)) }
    }

    /// The image's describe answer (cold): the bytes it wrote, or the status it returned.
    /// Every entry runs under the SDK entry guard (`guard_fixed`), which marks this slot as the running entry:
    /// host services (random, crypto, log) answer only inside one.
    /// The image's describe answer, cached once as a compact slice (drops the 256 KiB scratch buffer).
    pub fn describe_cached(&self) -> Result<&[u8], Status> {
        self.describe_cache
            .get_or_init(|| {
                let mut buf = vec![0u8; OUT_MAX];
                guard_fixed(self.slot, ENTRY_DESCRIBE, &mut buf, |lease| {
                    match self.admitted.describe(&HOST, lease) {
                        Status::OK => Ok(lease.with_answer(|b| Box::<[u8]>::from(b))),
                        other => Err(other),
                    }
                })
                .unwrap_or(Err(Status::FAULT))
            })
            .as_deref()
            .map_err(|&status| status)
    }

    pub fn describe(&self) -> Result<Vec<u8>, Status> {
        self.describe_cached().map(<[u8]>::to_vec)
    }

    /// Opens an instance of kind `K` with `config` (the plugin's JSON settings) and drops it again: the whole
    /// open/close life cycle through the ABI. `Ok` when the image opened and closed cleanly.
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
                // Close runs as an entry too.
                guard_fixed(self.slot, ENTRY_CLOSE, &mut [], |_| drop(instance))
                    .ok_or(Status::FAULT)
            }
            OpenAnswer::Done(status, _) => Err(status),
            // A NEED during open is M3's (host::needs); a linked store opens without one.
            OpenAnswer::Chain(_) => Err(Status::FAULT),
        }
    }
}

/// What an image's describe declares for the configuration: a plane's root term, the provider `protocol` words it
/// serves and where its members sit in its block (D_ROOT_TERM, D_PROVIDER_PROTOCOL, D_UPSTREAM_PATH); a hook's
/// strategy words (D_WORD). Core keeps no list of its own: these are what config judges against.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Declared {
    pub term: Option<String>,
    pub protocols: Vec<String>,
    pub members: Vec<String>,
    pub groups: Vec<String>,
    pub words: Vec<String>,
    /// Whether the plane states a D_PROVIDER_SCHEMA: the provider catalog serves its members.
    pub catalog: bool,
    /// Its ledger things (D_LEDGER), in declared order: the classes its rate card prices.
    pub things: Vec<String>,
    /// Its ledger sum names (D_LEDGER_SUM), in declared order.
    pub sums: Vec<String>,
    /// Whether the plane carries 1.5.5's rate sheet (it states a D_LEGACY_CLASS).
    pub legacy: bool,
    /// Its metric words (D_METRIC_LABEL): `(slot, word)`, as `noun.member`.
    pub labels: Vec<(String, String)>,
    /// The walk kinds its route admissions name (D_ROUTE_ADMISSION), each once, in declared order.
    pub kinds: Vec<String>,
    /// The JSON pointer where core injects top-level `public_url` before check/open (`D_PUBLIC_URL_PATH`).
    pub public_url_path: Option<String>,
    /// Legacy root keys this plane adopts into its block (`D_ADOPTS_ROOT` `AR_FROM`).
    pub adopts: Vec<String>,
}

impl Image {
    /// The image's [`Declared`] words (none when describe fails).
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
        for rec in Records::new(&items).flatten() {
            match (self.kind, rec.tag) {
                (KindCode::Plane, pt::D_ROOT_TERM) => out.term = rec.text().ok().map(str::to_owned),
                (KindCode::Plane, pt::D_PUBLIC_URL_PATH) => {
                    out.public_url_path = rec.text().ok().map(str::to_owned);
                }
                (KindCode::Plane, pt::D_PROVIDER_SCHEMA) => out.catalog = true,
                (KindCode::Plane, pt::D_LEGACY_CLASS) => out.legacy = true,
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
    /// The tier a FIPS backend states for an admitted image reads back by name; nothing is noted off a FIPS
    /// backend; only the tiers that are not verified are listed for the `plugin.fips.non_compliant` rows.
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
