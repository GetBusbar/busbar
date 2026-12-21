// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plugin image admission: read once, verify hash/signature/stamp/compatibility, and stage/load.
//!
//! Admitted libraries are kept resident for process lifetime (never unloaded); pre-admission
//! rejections close the library on a permanent FFI worker via `stage::close_on_worker`.

#[cfg(any(unix, windows))]
use std::collections::HashMap;
use std::sync::Arc;
#[cfg(any(unix, windows))]
use std::sync::{Mutex, OnceLock};

use busbar_plugin_sdk::ffi::image::{Admitted as Header, ImageError};
use busbar_plugin_sdk::ffi::{LinkedPlugin, Plugin};

use busbar_artifact_verifier::metadata::release;
use busbar_plugin_sdk::host_side::driver::Image;
#[cfg(any(unix, windows))]
use busbar_plugin_sdk::host_side::driver::LoadedImage;
use busbar_plugin_sdk::stamp::{Stamp, STAMP_OUT_OF_PROCESS};
use busbar_plugin_sdk::types::KindCode;
use busbar_plugin_sdk::versions::{Additions, EngineVersion, Version};

use crate::agree::{Agreed, Claim, Claims};
use crate::refusal::{Refusal, RefusalCode};
use crate::scan;

pub type SignedManifest = crate::sign::Manifest;
pub type TrustConfig = crate::sign::TrustPolicy;

/// Maximum plugin image size accepted by admission (256 MiB).
pub const MAX_IMAGE_BYTES: u64 = 256 << 20;

/// Provenance and trust verdict for an admitted image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Signer {
    Linked,
    Dropped {
        verdict: crate::sign::Verdict,
        proof: busbar_artifact_verifier::metadata::rows::Verification,
    },
}

impl Signer {
    /// `true` if compiled in or verified against an embedded release key (never self-declared publisher text).
    #[must_use]
    pub fn first_party(&self) -> bool {
        match self {
            Signer::Linked => true,
            Signer::Dropped {
                verdict: crate::sign::Verdict::Trusted { first_party, .. },
                ..
            } => *first_party,
            Signer::Dropped { .. } => false,
        }
    }

    /// `true` if compiled in or verified `Trusted` (never `Allowed`).
    #[must_use]
    pub fn trusted(&self) -> bool {
        matches!(
            self,
            Signer::Linked
                | Signer::Dropped {
                    verdict: crate::sign::Verdict::Trusted { .. },
                    ..
                }
        )
    }

    #[must_use]
    pub fn compiled_in(&self) -> bool {
        matches!(self, Signer::Linked)
    }

    /// Only compiled-in images may declare `D_RESOLVES_OFFLINE` (runs before dropped-in code may touch secrets).
    #[must_use]
    pub fn may_resolve_offline(&self) -> bool {
        self.compiled_in()
    }

    /// Only compiled-in images may supply operator-trusted private-reach endpoints.
    /// Kept distinct from [`Signer::may_resolve_offline`] as a separate trust boundary.
    #[must_use]
    pub fn may_name_operator_reach(&self) -> bool {
        self.compiled_in()
    }

    #[must_use]
    pub fn origin(
        &self,
        identity: &str,
        file_of: &dyn Fn(&str) -> Option<String>,
    ) -> Option<String> {
        match self {
            Signer::Linked => Some("linked".to_owned()),
            Signer::Dropped { .. } => file_of(identity),
        }
    }
}

/// Verified, resident plugin image with its stamp, header, and admission provenance.
#[derive(Clone)]
pub struct Admitted {
    pub stamp: Stamp,
    pub image: Arc<Image>,
    /// Per-admission provenance; never cached across admissions in the resident table.
    signer: Signer,
    plugin: Header,
    statement: Option<Vec<u8>>,
    additions: Additions,
}

impl Admitted {
    pub fn plugin(&self) -> Header {
        self.plugin
    }

    /// Negotiated core and kind minor versions from the verified stamp.
    #[must_use]
    pub fn agreed(&self) -> Agreed {
        Agreed {
            kind: self.kind(),
            core_second: self.stamp.core_minor,
            kind_second: self.stamp.kind_minor,
        }
    }

    /// Kind additions negotiated from the stamp's `kind_revision`.
    #[must_use]
    pub fn additions(&self) -> Additions {
        self.additions
    }

    #[must_use]
    pub fn signer(&self) -> &Signer {
        &self.signer
    }

    #[must_use]
    pub fn statement(&self) -> Option<&[u8]> {
        self.statement.as_deref()
    }

    #[must_use]
    pub fn first_party(&self) -> bool {
        self.signer.first_party()
    }

    #[must_use]
    pub fn trusted(&self) -> bool {
        self.signer.trusted()
    }

    pub fn identity(&self) -> &str {
        scan::text(&self.stamp.name)
    }

    pub fn kind(&self) -> KindCode {
        KindCode::from_raw(self.stamp.kind).expect("admit verified the stamp's kind")
    }

    pub fn sha256(&self) -> Option<&[u8; 32]> {
        match &*self.image {
            Image::Linked => None,
            Image::Loaded(loaded) => Some(loaded.sha256()),
        }
    }
}

impl core::fmt::Debug for Admitted {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Admitted")
            .field("identity", &self.identity())
            .field("kind", &self.kind())
            .field("linked", &matches!(&*self.image, Image::Linked))
            .finish()
    }
}

/// Compile-time crypto backend properties used to gate plugin admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CryptoFacts {
    pub external_plugins: bool,
    pub backend: &'static str,
    pub plugin_host: bool,
}

impl CryptoFacts {
    pub const FACADE: CryptoFacts = CryptoFacts {
        external_plugins: busbar_contract::crypto::EXTERNAL_PLUGINS,
        backend: busbar_contract::crypto::BACKEND,
        plugin_host: false,
    };
}

/// Validate a stamp's `crypto` field and out-of-process flag against [`CryptoFacts`].
pub fn crypto_gate(crypto: &str, out_of_process: bool, facts: &CryptoFacts) -> Result<(), Refusal> {
    let accepted = match crypto {
        "host" => true,
        "external" => facts.external_plugins,
        named => out_of_process && facts.plugin_host && named == facts.backend,
    };
    if !accepted {
        return Err(Refusal::new(
            RefusalCode::Crypto,
            "crypto",
            crypto,
            facts.backend,
        ));
    }
    if out_of_process && !facts.plugin_host {
        return Err(Refusal::new(
            RefusalCode::OutOfProcessUnavailable,
            "flags",
            "out_of_process",
            "an in-process image",
        ));
    }
    Ok(())
}

pub use busbar_artifact_verifier::kind_word;

pub(crate) const fn kind_fp(kind: KindCode) -> u64 {
    match kind {
        KindCode::Store => busbar_plugin_sdk::kinds::store::store::FP,
        KindCode::Secret => busbar_plugin_sdk::secret::FP,
        KindCode::Auth => busbar_plugin_sdk::auth::FP,
        KindCode::Hook => busbar_plugin_sdk::hook::FP,
        KindCode::Export => busbar_plugin_sdk::export::FP,
        KindCode::Plane => busbar_plugin_sdk::plane::FP,
        KindCode::Transport => busbar_plugin_sdk::transport::FP,
    }
}

fn claims(stamp: &Stamp, kind: KindCode) -> Claims {
    Claims {
        core: Claim {
            version: Version {
                first: stamp.core_abi,
                second: stamp.core_minor,
            },
            wire: stamp.core_layout,
        },
        kind,
        of_kind: Claim {
            version: Version {
                first: stamp.kind_abi,
                second: stamp.kind_minor,
            },
            wire: stamp.layout,
        },
    }
}

fn engine_text(v: EngineVersion) -> String {
    format!("{}.{}.{}", v.major, v.minor, v.patch)
}

pub(crate) fn compatible(stamp: &Stamp, facts: &CryptoFacts) -> Result<KindCode, Refusal> {
    agreed(stamp, facts).map(|agreed| agreed.kind)
}

pub(crate) fn agreed(stamp: &Stamp, facts: &CryptoFacts) -> Result<Agreed, Refusal> {
    checked(stamp, facts, true).map(|(agreed, _)| agreed)
}

pub(crate) fn checked(
    stamp: &Stamp,
    facts: &CryptoFacts,
    fips_strict: bool,
) -> Result<(Agreed, Additions), Refusal> {
    let name = scan::text(&stamp.name);
    let refuse = |code: RefusalCode,
                  field: &'static str,
                  have: String,
                  want: String|
     -> Result<(Agreed, Additions), Refusal> {
        Err(Refusal::new(code, field, have, want).named(name))
    };
    let Some(kind) = KindCode::from_raw(stamp.kind) else {
        return refuse(
            RefusalCode::KindUnknown,
            "kind",
            stamp.kind.to_string(),
            "1 to 7".into(),
        );
    };
    let agreed = crate::agree::agree(
        crate::agree::build(),
        &claims(stamp, kind),
        &crate::released::core(),
        &crate::released::kind(kind, kind_fp(kind)),
    )
    .map_err(|no| no.refusal().named(name))?;
    let additions = crate::agree::revised(
        kind.word(),
        claims(stamp, kind).of_kind,
        stamp.kind_revision,
        busbar_plugin_sdk::versions::min_revision_of(kind),
        busbar_plugin_sdk::versions::revision_of(kind),
        busbar_plugin_sdk::versions::base_of(kind),
        busbar_plugin_sdk::versions::added_of(kind),
    )
    .map_err(|no| no.refusal().named(name))?;
    let target = busbar_plugin_sdk::stamp::target_now();
    if stamp.target != target {
        return refuse(
            RefusalCode::Target,
            "target",
            scan::text(&stamp.target).to_string(),
            scan::text(&target).to_string(),
        );
    }
    if !release::engine_in_range(stamp.engine_min, stamp.engine_max) {
        return refuse(
            RefusalCode::EngineRange,
            "engine",
            format!(
                "{} through {}",
                engine_text(stamp.engine_min),
                engine_text(stamp.engine_max)
            ),
            release::RELEASE.to_owned(),
        );
    }
    let stamp_crypto = scan::text(&stamp.crypto);
    let strict = fips_strict;
    let effective_crypto = if !strict && !facts.external_plugins && stamp_crypto == "external" {
        "host"
    } else {
        stamp_crypto
    };
    crypto_gate(
        effective_crypto,
        stamp.flags & STAMP_OUT_OF_PROCESS != 0,
        facts,
    )
    .map_err(|r| r.named(name))?;
    Ok((agreed, additions))
}

fn image_refusal(e: &ImageError) -> Refusal {
    match e {
        ImageError::Load(e) => Refusal::new(
            RefusalCode::Target,
            "dlopen",
            crate::stage::loader_error(&**e),
            scan::text(&busbar_plugin_sdk::stamp::target_now()).to_string(),
        ),
        ImageError::NoSymbol => Refusal::new(
            RefusalCode::DoorStampMismatch,
            "busbar_plugin",
            "no busbar_plugin symbol",
            "the one exported symbol",
        ),
        ImageError::Parse => Refusal::new(
            RefusalCode::ImageBounds,
            "image",
            "not an image the loader can read",
            "an ELF, Mach-O or PE image",
        ),
        ImageError::Bounds(what) => Refusal::new(
            RefusalCode::ImageBounds,
            what,
            "outside the image's segments or misaligned",
            "inside one segment, aligned",
        ),
        ImageError::Kind => Refusal::new(
            RefusalCode::DoorStampMismatch,
            "stamp",
            "a stamp that names no kind",
            "the verified stamp",
        ),
        ImageError::Null(what) => {
            Refusal::new(RefusalCode::DoorStampMismatch, what, "null", "an entry")
        }
        ImageError::Header(what) => Refusal::new(
            RefusalCode::ImageBounds,
            what,
            "a header size or entry count this engine cannot read",
            "a header at least as large as core 2.0's, with at most 56 table entries",
        ),
    }
}

/// Process-wide resident image table keyed by SHA-256; entries are never evicted.
/// Lock is held across load so identical bytes are loaded at most once.
#[cfg(any(unix, windows))]
struct Resident {
    image: Arc<Image>,
    plugin: Header,
    former_names: String,
}

#[cfg(any(unix, windows))]
fn resident() -> &'static Mutex<HashMap<[u8; 32], Resident>> {
    static TABLE: OnceLock<Mutex<HashMap<[u8; 32], Resident>>> = OnceLock::new();
    TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(any(unix, windows))]
pub(crate) fn resident_header(sha256: &[u8; 32]) -> Option<(Header, String)> {
    resident()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(sha256)
        .map(|r| (r.plugin, r.former_names.clone()))
}

/// Returns `true` if the image with `sha256` has been admitted and is resident.
#[cfg(any(unix, windows))]
#[must_use]
pub fn is_resident(sha256: &[u8; 32]) -> bool {
    resident()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .contains_key(sha256)
}

#[cfg(any(unix, windows))]
fn joined(manifest: &SignedManifest) -> String {
    manifest.former_names.join(",")
}

#[cfg(any(unix, windows))]
fn manifest_matches(
    stamp: &Stamp,
    kind: KindCode,
    manifest: &SignedManifest,
) -> Result<(), Refusal> {
    let name = scan::text(&stamp.name);
    let version = scan::text(&stamp.version);
    let printable_version = |v: &str| {
        crate::sign::valid_semver(v)
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-'))
    };
    let mismatch = |field: &'static str, have: String, want: String| -> Result<(), Refusal> {
        Err(Refusal::new(RefusalCode::ManifestMismatch, field, have, want).named(name))
    };
    if manifest.name != name {
        let have = if crate::sign::valid_name(&manifest.name) {
            manifest.name.clone()
        } else {
            String::new()
        };
        return mismatch("manifest.name", have, name.to_string());
    }
    if manifest.version != version {
        let have = if printable_version(&manifest.version) {
            manifest.version.clone()
        } else {
            String::new()
        };
        return mismatch("manifest.version", have, version.to_string());
    }
    if manifest.kind != kind_word(kind) {
        let have = if crate::sign::KNOWN_KINDS.contains(&manifest.kind.as_str()) {
            manifest.kind.clone()
        } else {
            String::new()
        };
        return mismatch("manifest.kind", have, kind_word(kind).to_string());
    }
    if manifest.abi_version != stamp.kind_abi {
        return mismatch(
            "manifest.abi_version",
            manifest.abi_version.to_string(),
            stamp.kind_abi.to_string(),
        );
    }
    Ok(())
}

/// Verify and admit a dropped-in plugin image from an open file descriptor.
///
/// Admitted images stay mapped for process lifetime; pre-admission failures unload on a permanent
/// FFI worker via `stage::close_on_worker` so no retiring thread holds a dangling TLS destructor.
#[cfg(unix)]
pub fn admit(
    fd: std::os::fd::OwnedFd,
    manifest: &SignedManifest,
    trust: &TrustConfig,
) -> Result<Admitted, Refusal> {
    admit_verified(verify(fd, manifest, trust, &CryptoFacts::FACADE)?)
}

/// `true` on platforms that support staged loading of dropped-in plugin images.
pub const LOADS_DROPPED_IN_PLUGINS: bool = cfg!(any(unix, windows));

/// Verify and admit a dropped-in plugin image from bytes already read into memory.
#[cfg(any(unix, windows))]
pub fn admit_bytes(
    bytes: &[u8],
    manifest: &SignedManifest,
    trust: &TrustConfig,
) -> Result<Admitted, Refusal> {
    admit_verified(verify_held(bytes, manifest, trust, &CryptoFacts::FACADE)?)
}

#[cfg(any(unix, windows))]
pub(crate) fn verify_held(
    bytes: &[u8],
    manifest: &SignedManifest,
    trust: &TrustConfig,
    facts: &CryptoFacts,
) -> Result<Verified, Refusal> {
    #[cfg(target_os = "linux")]
    {
        let fd = crate::stage::sealed_memfd(bytes).map_err(|e| {
            Refusal::new(RefusalCode::Integrity, "file", e, "a readable image")
                .named(manifest.name.as_str())
        })?;
        verify(fd, manifest, trust, facts)
    }
    #[cfg(not(target_os = "linux"))]
    {
        verify_bytes(bytes.to_vec(), manifest, trust, facts)
    }
}

#[cfg(any(unix, windows))]
pub(crate) struct Verified {
    pub(crate) bytes: Vec<u8>,
    pub(crate) sha256: [u8; 32],
    pub(crate) stamp: Stamp,
    pub(crate) kind: KindCode,
    pub(crate) name: String,
    pub(crate) former_names: String,
    pub(crate) signer: Signer,
    pub(crate) statement: Option<Vec<u8>>,
    pub(crate) additions: Additions,
}

#[cfg(any(unix, windows))]
fn admit_verified(v: Verified) -> Result<Admitted, Refusal> {
    let mut table = resident().lock().unwrap_or_else(|p| p.into_inner());
    if let Some(r) = table.get(&v.sha256) {
        if r.former_names != v.former_names {
            return Err(Refusal::new(
                RefusalCode::DoorStampMismatch,
                "former_names",
                r.former_names.clone(),
                v.former_names,
            )
            .named(&v.name));
        }
        return Ok(Admitted {
            stamp: v.stamp,
            image: Arc::clone(&r.image),
            plugin: r.plugin,
            signer: v.signer,
            statement: v.statement,
            additions: v.additions,
        });
    }
    let (opened, staged) = open_checked(&v)?;
    let plugin = match opened.admit() {
        Ok(plugin) => plugin,
        Err((opened, e)) => {
            crate::stage::close_on_worker(opened);
            drop(staged);
            return Err(image_refusal(&e).named(&v.name));
        }
    };
    let image = Arc::new(Image::Loaded(LoadedImage::new(v.sha256, Box::new(staged))));
    table.insert(
        v.sha256,
        Resident {
            image: Arc::clone(&image),
            plugin,
            former_names: v.former_names,
        },
    );
    Ok(Admitted {
        stamp: v.stamp,
        image,
        plugin,
        signer: v.signer,
        statement: v.statement,
        additions: v.additions,
    })
}

#[cfg(unix)]
pub(crate) fn verify(
    fd: std::os::fd::OwnedFd,
    manifest: &SignedManifest,
    trust: &TrustConfig,
    facts: &CryptoFacts,
) -> Result<Verified, Refusal> {
    use std::io::Read as _;
    let manifest_name = manifest.name.as_str();
    let file = std::fs::File::from(fd);
    let meta = file.metadata().map_err(|e| {
        Refusal::new(
            RefusalCode::Integrity,
            "file",
            e.to_string(),
            "a readable file",
        )
        .named(manifest_name)
    })?;
    if !meta.is_file() || meta.len() > MAX_IMAGE_BYTES {
        let have = if meta.is_file() {
            format!("{} bytes", meta.len())
        } else {
            "not a regular file".to_string()
        };
        return Err(Refusal::new(
            RefusalCode::Integrity,
            "file",
            have,
            "a regular file of at most 256 MiB",
        )
        .named(manifest_name));
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_IMAGE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| {
            Refusal::new(
                RefusalCode::Integrity,
                "file",
                e.to_string(),
                "a readable file",
            )
            .named(manifest_name)
        })?;
    if bytes.len() as u64 > MAX_IMAGE_BYTES {
        return Err(Refusal::new(
            RefusalCode::Integrity,
            "file",
            format!("over {MAX_IMAGE_BYTES} bytes"),
            "a regular file of at most 256 MiB",
        )
        .named(manifest_name));
    }
    verify_bytes(bytes, manifest, trust, facts)
}

#[cfg(any(unix, windows))]
pub(crate) fn verify_bytes(
    bytes: Vec<u8>,
    manifest: &SignedManifest,
    trust: &TrustConfig,
    facts: &CryptoFacts,
) -> Result<Verified, Refusal> {
    let manifest_name = manifest.name.as_str();
    if bytes.len() as u64 > MAX_IMAGE_BYTES {
        return Err(Refusal::new(
            RefusalCode::Integrity,
            "file",
            format!("{} bytes", bytes.len()),
            "a regular file of at most 256 MiB",
        )
        .named(manifest_name));
    }
    let sha256 = busbar_contract::crypto::sha256(&bytes);
    let hex = hex::encode(sha256);
    if !manifest.sha256.eq_ignore_ascii_case(&hex) {
        return Err(Refusal::new(
            RefusalCode::Integrity,
            "sha256",
            hex,
            "the manifest's sha256",
        )
        .named(manifest_name));
    }
    let (verdict, proof) = match crate::sign::evaluate_with_verification(&bytes, manifest, trust) {
        Ok(judged) => judged,
        Err(rejected) => {
            return Err(Refusal::new(
                RefusalCode::Signature,
                "signature",
                rejected.reason,
                "a signature plugins.trust accepts",
            )
            .named(manifest_name));
        }
    };
    let stamp = scan::stamp(&bytes).map_err(|e| e.refusal().named(manifest_name))?;
    let name = scan::text(&stamp.name).to_string();
    let (agreed, additions) = checked(&stamp, facts, trust.fips_strict)?;
    let kind = agreed.kind;
    manifest_matches(&stamp, kind, manifest)?;
    let former_names = joined(manifest);
    let statement = manifest.stated_rendering().map_err(|why| {
        Refusal::new(
            RefusalCode::ManifestMismatch,
            "manifest.statement",
            why,
            "a Statement rendering",
        )
        .named(manifest_name)
    })?;
    Ok(Verified {
        bytes,
        sha256,
        stamp,
        kind,
        name,
        former_names,
        signer: Signer::Dropped { verdict, proof },
        statement,
        additions,
    })
}

/// Stage and open verified bytes on a permanent worker, validating the header stamp and
/// `former_names`. On failure, closes the image on a worker before returning.
#[cfg(any(unix, windows))]
pub(crate) fn open_checked(
    v: &Verified,
) -> Result<(busbar_ffi::loader::Opened, crate::stage::Staged), Refusal> {
    let (opened, staged) = crate::stage::open_image(&v.bytes, &v.name).map_err(|e| {
        match e {
            crate::stage::Unopened::Stage(why) => Refusal::new(
                RefusalCode::Integrity,
                "stage",
                why,
                "the verified bytes, staged unchanged",
            ),
            crate::stage::Unopened::Image(e) => image_refusal(&e),
            crate::stage::Unopened::Panicked => Refusal::new(
                RefusalCode::DoorStampMismatch,
                "busbar_plugin",
                "the image's initializer panicked",
                "an image that loads",
            ),
        }
        .named(&v.name)
    })?;
    let refused = if opened.stamp().0 != stamp_bytes(&v.stamp) {
        Some(Refusal::new(
            RefusalCode::DoorStampMismatch,
            "stamp",
            "another stamp",
            "the verified stamp",
        ))
    } else {
        match opened.former_names() {
            Ok(names) if names == v.former_names => opened
                .null_field()
                .map(|field| image_refusal(&ImageError::Null(field))),
            Ok(names) => Some(Refusal::new(
                RefusalCode::DoorStampMismatch,
                "former_names",
                printable_names(names),
                v.former_names.clone(),
            )),
            Err(_) => Some(Refusal::new(
                RefusalCode::DoorStampMismatch,
                "former_names",
                "not UTF-8",
                v.former_names.clone(),
            )),
        }
    };
    if let Some(refusal) = refused {
        crate::stage::close_on_worker(opened);
        drop(staged);
        return Err(refusal.named(&v.name));
    }
    Ok((opened, staged))
}

#[cfg(any(unix, windows))]
fn printable_names(names: &str) -> String {
    if names.is_empty() || names.split(',').all(crate::sign::valid_name) {
        names.to_string()
    } else {
        "names that are not [a-z0-9-]".to_string()
    }
}

#[cfg(any(unix, windows))]
fn stamp_bytes(s: &Stamp) -> [u8; scan::STAMP_SIZE] {
    let mut b = [0u8; scan::STAMP_SIZE];
    let mut put = |at: usize, src: &[u8]| b[at..at + src.len()].copy_from_slice(src);
    put(0, &s.magic);
    put(16, &s.format.to_le_bytes());
    put(20, &s.size.to_le_bytes());
    put(24, &s.kind.to_le_bytes());
    put(28, &s.kind_abi.to_le_bytes());
    put(32, &s.core_abi.to_le_bytes());
    put(36, &s.flags.to_le_bytes());
    put(40, &s.layout.to_le_bytes());
    put(48, &s.core_layout.to_le_bytes());
    put(56, &s.kind_minor.to_le_bytes());
    put(60, &s.core_minor.to_le_bytes());
    put(64, &s.kind_revision.to_le_bytes());
    put(68, &s._reserved2);
    for (at, v) in [(72, s.engine_min), (80, s.engine_max)] {
        put(at, &v.major.to_le_bytes());
        put(at + 2, &v.minor.to_le_bytes());
        put(at + 4, &v.patch.to_le_bytes());
        put(at + 6, &v._reserved.to_le_bytes());
    }
    put(88, &s.name);
    put(152, &s.version);
    put(184, &s.target);
    put(216, &s.build_id);
    put(248, &s.crypto);
    put(256, &s._reserved);
    b
}

/// Admit a compiled-in plugin image.
pub fn admit_linked(plugin: &'static LinkedPlugin) -> Result<Admitted, Refusal> {
    admit_linked_with(plugin, &CryptoFacts::FACADE)
}

fn admit_linked_with(
    plugin: &'static LinkedPlugin,
    facts: &CryptoFacts,
) -> Result<Admitted, Refusal> {
    admit_header_with(Header::linked(plugin), facts)
}

/// Admit a compiled-in plugin from a static `&'static Plugin` header.
pub fn admit_header(plugin: &'static Plugin) -> Result<Admitted, Refusal> {
    admit_header_with(Header::from_header(plugin), &CryptoFacts::FACADE)
}

fn admit_header_with(
    header: Result<Header, ImageError>,
    facts: &CryptoFacts,
) -> Result<Admitted, Refusal> {
    let header = header.map_err(|e| image_refusal(&e))?;
    let stamp = scan::check(&header.stamp().0).map_err(scan::StampScanErr::refusal)?;
    let (_, additions) = checked(&stamp, facts, true)?;
    Ok(Admitted {
        stamp,
        image: Arc::new(Image::Linked),
        plugin: header,
        signer: Signer::Linked,
        statement: None,
        additions,
    })
}

#[cfg(test)]
#[path = "tests/admit_tests.rs"]
mod tests;
