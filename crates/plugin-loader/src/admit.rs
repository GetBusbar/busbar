// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Admission: read once, verify, load those bytes (IF §11.1, r4 §3.6, MIN-3 §3.2).
//!
//! W1-L1, under UNSAFE-MIN r3.1 (owner-approved, after IF r34): every pointer step is busbar-ffi's. Step 8's
//! dlopen and step 9's `busbar_plugin()` call and H4 bounds check are `busbar_ffi::loader::Opened::open`, run on
//! the loader's permanent ffi worker; exit a is `Opened::admit` (the library is leaked, never unloaded, I13) and
//! exit b is `stage::close_on_worker`. An `Admitted` holds busbar-ffi's `Admitted` (an address of the immutable
//! `'static` header) in place of the IF's `NonNull<Plugin>`, so it is `Send + Sync` with no `unsafe impl`.
//! `admit_linked` takes busbar-ffi's `LinkedPlugin` (UNSAFE-MIN A1: a bare `&'static Plugin` is forgeable).

#[cfg(any(unix, windows))]
use std::collections::HashMap;
use std::sync::Arc;
#[cfg(any(unix, windows))]
use std::sync::{Mutex, OnceLock};

use busbar_plugin_sdk::ffi::image::{Admitted as Header, ImageError};
use busbar_plugin_sdk::ffi::{LinkedPlugin, Plugin};

use busbar_artifact_metadata::release;
use busbar_plugin_sdk::host_side::driver::Image;
#[cfg(any(unix, windows))]
use busbar_plugin_sdk::host_side::driver::LoadedImage;
use busbar_plugin_sdk::stamp::{Stamp, STAMP_OUT_OF_PROCESS};
use busbar_plugin_sdk::types::KindCode;
use busbar_plugin_sdk::versions::{Additions, EngineVersion, Version};

use crate::agree::{Agreed, Claim, Claims};
use crate::refusal::{Refusal, RefusalCode};
use crate::scan;

// W0-ABI: the IF's `SignedManifest` ("existing L/sign.rs type, unchanged") and `TrustConfig` ("existing") have no
// item of those names in the loader; they are the existing sign.rs types they describe (the signed manifest and
// the `plugins.trust` policy).
pub type SignedManifest = crate::sign::Manifest;
pub type TrustConfig = crate::sign::TrustPolicy;

/// The largest image admit reads (step 1).
pub const MAX_IMAGE_BYTES: u64 = 256 << 20;

/// Who vouches for an admitted image (DES-NATIVE-FIRST-PARTY r3 §2.2): compiled into this build, or exactly
/// what `sign::evaluate_with_verification` returned over a dropped image's bytes in this admission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Signer {
    /// Compiled into this build (`admit_linked` / `admit_header`).
    Linked,
    /// Dropped in: this admission's verdict and the proof behind it.
    Dropped {
        verdict: crate::sign::Verdict,
        proof: busbar_artifact_metadata::rows::Verification,
    },
}

impl Signer {
    /// Linked, or verified against an embedded release key (AGREED:156 diagnostics and reserved `busbar_*`
    /// metrics). Never taken from the self-declared publisher text.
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

    /// Linked, or any verified `Trusted` verdict (busbar or an operator-trusted publisher). Never `Allowed`.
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

    /// Whether this build compiles the image in (the arrival answer `Images::linked` reads; the loader's own).
    #[must_use]
    pub fn compiled_in(&self) -> bool {
        matches!(self, Signer::Linked)
    }

    /// Whether an image this signer vouched for may state `D_RESOLVES_OFFLINE`: only an image the signed shipped
    /// binary carries itself (the arrival answer stays in this file; the registry asks the question, not the arrival).
    #[must_use]
    pub fn may_resolve_offline(&self) -> bool {
        self.compiled_in()
    }

    /// Whether a value an image this signer vouched for produces (a secret source's resolved value) speaks for the
    /// operator when OPERATOR-INFRASTRUCTURE R1 judges a private-reach endpoint (point 3): only an image the signed
    /// shipped binary carries itself; every `Dropped` verdict answers false. Its own capability, never
    /// [`Signer::may_resolve_offline`]: "may be resolved at --validate" and "names operator reach" are two
    /// statements (boundary ruling, designer 2A-sec-A 16:07 item 2). No ABI fact states it.
    #[must_use]
    pub fn may_name_operator_reach(&self) -> bool {
        self.compiled_in()
    }

    /// Who vouched for the image, as an audit row names it: `linked` for an image this build compiles in,
    /// else the verdict's publisher (`Trusted`) or its reason (`Allowed`).
    #[must_use]
    pub fn vouched_by(&self) -> String {
        match self {
            Signer::Linked => "linked".to_owned(),
            Signer::Dropped { verdict, .. } => match verdict {
                crate::sign::Verdict::Trusted { publisher, .. } => publisher.clone(),
                crate::sign::Verdict::Allowed { reason, .. } => reason.clone(),
            },
        }
    }

    /// Where the image with this identity came from, as a refusal names it: `linked` for an image this build
    /// compiles in, else its archive's file (`file_of` its identity), None when that is unknown.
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

/// An admitted image: its verified stamp, the image that keeps it mapped, its header, and who vouched for it.
#[derive(Clone)]
pub struct Admitted {
    pub stamp: Stamp,
    pub image: Arc<Image>,
    /// This admission's signer (§2.1): never cached with the mapped image.
    signer: Signer,
    /// The header inside `image` (busbar-ffi's checked address of an immutable `'static` header: a
    /// `LinkedPlugin`, or the header of a dropped-in image whose library is never unloaded, I13).
    plugin: Header,
    /// The native Statement rendering the signed manifest carries (a dropped-in image packed with
    /// it): the registry holds it to the rendering of the image's own describe. `None` when linked.
    statement: Option<Vec<u8>>,
    /// The ADDED items of its kind this image may receive (row 24 C), assembled once at admission from
    /// the stamp's `kind_revision`: none above that revision is ever sent to it.
    additions: Additions,
}

impl Admitted {
    /// The header, for the registry's describe/open and every instance built over this image.
    pub fn plugin(&self) -> Header {
        self.plugin
    }

    /// What was agreed at load: the second numbers of the core and of the kind this image was built
    /// for. An admitted stamp passed `agree`, so these are the numbers the engine holds the image to:
    /// it is never sent a record, field, position or call introduced after them, and a use that needs
    /// a later element is refused for it, never served more weakly.
    #[must_use]
    pub fn agreed(&self) -> Agreed {
        Agreed {
            kind: self.kind(),
            core_second: self.stamp.core_minor,
            kind_second: self.stamp.kind_minor,
        }
    }

    /// The ADDED items of its kind this image may receive (INTERFACE-MOVE row 24 C), assembled once at
    /// admission from the revision its stamp states. Core never sends it an item outside this set; an
    /// absent added answer from it reads as not stated, except an authority item, which reads strict
    /// (`Additions::when_absent`, `strict_unknown`); an unknown tag from it stays a grammar fault.
    /// Read where the instance is assembled, never per request. Empty today: every item is BASE.
    #[must_use]
    pub fn additions(&self) -> Additions {
        self.additions
    }

    /// Who vouched for this image in this admission.
    #[must_use]
    pub fn signer(&self) -> &Signer {
        &self.signer
    }

    /// The native Statement rendering this admission's signed manifest carries, if any.
    #[must_use]
    pub fn statement(&self) -> Option<&[u8]> {
        self.statement.as_deref()
    }

    /// Linked, or verified against an embedded release key.
    #[must_use]
    pub fn first_party(&self) -> bool {
        self.signer.first_party()
    }

    /// Linked, or any verified `Trusted` verdict; never `Allowed`.
    #[must_use]
    pub fn trusted(&self) -> bool {
        self.signer.trusted()
    }

    /// The verified stamp name (the plugin identity).
    pub fn identity(&self) -> &str {
        scan::text(&self.stamp.name)
    }

    /// The kind the verified stamp names.
    pub fn kind(&self) -> KindCode {
        KindCode::from_raw(self.stamp.kind).expect("admit verified the stamp's kind")
    }

    /// The SHA-256 of a dropped-in image's bytes (None for a compiled-in image).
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

// W0-ABI: `LoadedImage` (§11.1) is `busbar_plugin_sdk::host_side::driver::LoadedImage` (§10.4), not redefined here.

/// What step 6 decides from: the crypto facade's two answers, and whether this build has an out-of-process
/// plugin host (it has none: no busbar-plugin-host ships, so an out-of-process image is never loaded).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CryptoFacts {
    /// `busbar_crypto::EXTERNAL_PLUGINS`.
    pub external_plugins: bool,
    /// `busbar_crypto::BACKEND`.
    pub backend: &'static str,
    /// busbar-plugin-host is present.
    pub plugin_host: bool,
}

impl CryptoFacts {
    /// The linked facade's answers: the whole gate (round 12: no operator switch, no config key, nothing for
    /// boot migration to set).
    pub const FACADE: CryptoFacts = CryptoFacts {
        external_plugins: busbar_contract::crypto::EXTERNAL_PLUGINS,
        backend: busbar_contract::crypto::BACKEND,
        plugin_host: false,
    };
}

/// Step 6: `"host"` => accepted; `"external"` => accepted only if the facade's `EXTERNAL_PLUGINS`; any other value
/// => accepted only for an out-of-process image, with busbar-plugin-host present, naming exactly the facade's
/// `BACKEND`; else refused `Crypto` (have = the stamp value, want = BACKEND). Then an out-of-process image is
/// refused `OutOfProcessUnavailable` unless busbar-plugin-host is present: it never runs in this process.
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

/// The fingerprint this engine's source computes for a kind's contract (`<kind>::FP`).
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

/// What a format-3 stamp states about the interface: for the core and for the image's kind, the
/// version it was built for and that version's wire fingerprint.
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

/// Steps 4 to 6 on a stamp `scan::check` passed; shared by admission and the native packer's
/// pre-open inspection. The refusal names the structurally validated stamp's name.
pub(crate) fn compatible(stamp: &Stamp, facts: &CryptoFacts) -> Result<KindCode, Refusal> {
    agreed(stamp, facts).map(|agreed| agreed.kind)
}

/// `compatible`, keeping what was agreed: the second numbers the image was built for, which the
/// instance carries so nothing introduced later is ever sent to it.
pub(crate) fn agreed(stamp: &Stamp, facts: &CryptoFacts) -> Result<Agreed, Refusal> {
    checked(stamp, facts).map(|(agreed, _)| agreed)
}

/// `agreed`, with the ADDED items the image may receive (row 24 C): what admission keeps.
pub(crate) fn checked(stamp: &Stamp, facts: &CryptoFacts) -> Result<(Agreed, Additions), Refusal> {
    checked_with_policy(stamp, facts, true)
}

pub(crate) fn checked_with_policy(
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
    // Core first, then the kind: first number equal, second number not above this engine's,
    // fingerprint equal to this engine's record of exactly that version (`agree`). The records are the
    // released lines compiled in from pins/ (`released`), plus, on a dev engine, the version at the label.
    let agreed = crate::agree::agree(
        crate::agree::build(),
        &claims(stamp, kind),
        &crate::released::core(),
        &crate::released::kind(kind, kind_fp(kind)),
    )
    .map_err(|no| no.refusal().named(name))?;
    // Row 24 B: the kind fingerprint is equal (above); the image's kind revision must not be above this
    // engine's nor below its floor. Decided here, once; the ADDED items it may receive are assembled from the same number.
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
    // The engine range is a statement a plugin author makes about a known bad engine; a stamp that
    // states none carries the whole range (the default is "any"), so this refuses only a stated range.
    // RC1-VERSION-STRINGS: this engine is compared as the release it reports (a pre-release of 1.6.0 is below
    // 1.6.0), by the one engine-range comparison.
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
    let effective_crypto = if !fips_strict && !facts.external_plugins && stamp_crypto == "external"
    {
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

/// Why busbar-ffi refused an image, as a refusal.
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
        // The header states its own size and how many table entries it has; a header smaller than this
        // host reads, or a count past what a kind may have, is not a header this engine can call through.
        ImageError::Header(what) => Refusal::new(
            RefusalCode::ImageBounds,
            what,
            "a header size or entry count this engine cannot read",
            "a header at least as large as core 2.0's, with at most 56 table entries",
        ),
    }
}

/// The process-wide resident image table (I13): one entry per distinct image admitted, keyed by SHA-256, never
/// shrunk. Touched only by `admit`, on its cold path; the lock is held across a load so identical bytes are
/// loaded once.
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

/// The resident image with this SHA-256, if any: its admitted header and the `former_names` it was admitted under.
/// The table lock is released before this returns (DES-443 r2 §3.1: inspect never holds it across a call).
#[cfg(any(unix, windows))]
pub(crate) fn resident_header(sha256: &[u8; 32]) -> Option<(Header, String)> {
    resident()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(sha256)
        .map(|r| (r.plugin, r.former_names.clone()))
}

/// Whether the image with this SHA-256 is resident: admitted, and never unloaded (I13).
#[cfg(any(unix, windows))]
#[must_use]
pub fn is_resident(sha256: &[u8; 32]) -> bool {
    resident()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .contains_key(sha256)
}

/// The manifest's signed `former_names`, joined as the header states them.
#[cfg(any(unix, windows))]
fn joined(manifest: &SignedManifest) -> String {
    manifest.former_names.join(",")
}

/// Step 7: the signed manifest's name, version, kind and abi equal the verified stamp's (round 28: nothing else).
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

/// Dropped-in plugin: read once, verify, load those bytes.
/// 1 fstat (regular, ≤ 256 MiB) + read all; 2 sha256 + signature (Integrity, Signature); 3 scan::stamp
/// (loader `scan.rs`); 4 agreement (`agree`): kind known; core then kind: first number equal, second not above
/// this engine's, fingerprint of exactly that version; target; 5 a stated engine range holds ENGINE; 6 stamp.crypto, decided only from the
/// facade (no host-side table): "host" => accepted; "external" => accepted only if
/// `busbar_crypto::EXTERNAL_PLUGINS` (round 13: a required compile-time backend const, §5.2; a FIPS backend
/// states false, CRYPTO-SEAM §9 "no external"; round 12: the facade's answer is the whole gate, as ABI-1.6.0 step 4: there is **no**
/// operator switch, no config key and nothing for boot migration to set, so a 1.5.x secret-c config admits
/// unchanged on every non-FIPS backend); any other value => accepted only if STAMP_OUT_OF_PROCESS is set, busbar-plugin-host is
/// present, and the value == `busbar_crypto::BACKEND` (CRYPTO-SEAM §9: "stamp crypto == BACKEND"); else
/// refused `Crypto` with have = the stamp value, want = BACKEND; 7 manifest name,
/// version, kind and abi equal the stamp (round 28: nothing else is checked here; signature and publisher trust
/// stay in step 2, dev's `plugins.trust` unchanged); 8 stage.rs load_library_from_bytes
/// (memfd sealed) under NATIVE_LOAD_GUARD, whose `dlopen` runs on an ffi_thread permanent worker (as today);
/// 9 dlsym busbar_plugin (and the `busbar_plugin()` call, also on that worker); H4 bounds-check plugin, stamp and kind_vt
/// against the image's mapped segments; *plugin.stamp == verified stamp (DoorStampMismatch); plugin.former_names
/// bounds-checked the same way and equal to the manifest's signed `former_names` (DoorStampMismatch). An image
/// whose SHA-256 is already in the loader's image table is not loaded again: admit returns the resident Image.
/// **Round 30, the two exits of a dlopened library (normative, I13).** Every `libloading::Library` the loader gets
/// from `stage::dlopen_on_worker` leaves by exactly one of: (a) **admitted**: step 9 passed, the library moves into
/// the image table as `Image::Loaded` and is never unloaded (no `Drop` of `Image` unloads it); (b) **refused before
/// admission**: stage.rs `load_via_staged_file`'s post-dlopen `verify_pinned` failure (f6e2cf05d7 stage.rs:491), or a
/// step-9 refusal (no `busbar_plugin` symbol, H4 `ImageBounds`, `DoorStampMismatch` on the stamp or on
/// `former_names`): the library goes to `stage::dlclose_on_worker(lib)` (kept, f6e2cf05d7 stage.rs:28-41), which drops
/// it on the permanent ffi worker. Up to that point only `dlopen` (initializers) and `busbar_plugin()` have run, both
/// on that worker, and the worker never exits (ffi_thread.rs:1-40), so no thread that armed the image's TLS key can
/// exit after the unmap; stage.rs `retire_memfd` keeps the memfd of any image glibc leaves in the link map, so its fd
/// name is never recycled. **No other code drops a `Library`**: an X1 source check (§15 rule 13) finds `Library`
/// values only in stage.rs and the image table, and a `drop` of one only inside `dlclose_on_worker`; a refused
/// `Library` is never dropped on a tokio, blocking or libtest thread. A refusal **after** admission
/// (`Registry::add`: NameConflict, DescribeInvalid; a failed `open`) never unloads: describe has run inline on a
/// caller thread, so the image stays resident in the image table and a later admit of the same bytes returns it.
/// C-ADMIT-UNLOAD (§14).
// W1-L1: steps 8-9 run through busbar-ffi (`stage::open_image`, `Opened::admit`, `stage::close_on_worker`); the
// library lives inside busbar-ffi's `Opened` until exit a or b.
#[cfg(unix)]
pub fn admit(
    fd: std::os::fd::OwnedFd,
    manifest: &SignedManifest,
    trust: &TrustConfig,
) -> Result<Admitted, Refusal> {
    admit_verified(verify(fd, manifest, trust, &CryptoFacts::FACADE)?)
}

/// Whether this platform loads plugin images dropped into the plugins directory through [`admit_bytes`]: every
/// platform with the staged-image loader (Linux, macOS, Windows: every release platform). Elsewhere the boot
/// admits compiled-in images alone, and a test that needs a dropped-in library ends early
/// (`test_host::needs_dropped_in_plugins`).
pub const LOADS_DROPPED_IN_PLUGINS: bool = cfg!(any(unix, windows));

/// `admit` over library bytes the caller already holds (the plugins directory's scan read them once): steps 1-7
/// on exactly those bytes ([`verify_held`]), then steps 8-9 on the same bytes, staged under the native load guard
/// (a sealed memfd on Linux, else the pinned private temp file re-verified at its name before and after the
/// load), so the bytes verified and the bytes loaded are the same on every platform.
#[cfg(any(unix, windows))]
pub fn admit_bytes(
    bytes: &[u8],
    manifest: &SignedManifest,
    trust: &TrustConfig,
) -> Result<Admitted, Refusal> {
    admit_verified(verify_held(bytes, manifest, trust, &CryptoFacts::FACADE)?)
}

/// Steps 1-7 over bytes the caller holds. Linux reads them back from a sealed memfd of exactly those bytes, through
/// the descriptor path [`verify`] (unchanged); macOS and Windows verify the held bytes themselves
/// ([`verify_bytes`]). Either way the verified copy is the one [`open_checked`] stages and loads.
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

/// Steps 1-7, shared by install and inspection (DES-443 r3 §3.1, B-M2): the read, sha256 against the manifest,
/// the trust evaluation, the stamp scan, `compatible` and `manifest_matches`. Nothing is opened before all of them
/// pass, in either mode.
#[cfg(any(unix, windows))]
pub(crate) struct Verified {
    pub(crate) bytes: Vec<u8>,
    pub(crate) sha256: [u8; 32],
    pub(crate) stamp: Stamp,
    pub(crate) kind: KindCode,
    pub(crate) name: String,
    pub(crate) former_names: String,
    /// This call's verdict and proof (DES-NATIVE-FIRST-PARTY r3 §2.1).
    pub(crate) signer: Signer,
    /// The signed manifest's native Statement rendering (validated against the stamp).
    pub(crate) statement: Option<Vec<u8>>,
    /// What admission assembled from the stamp's kind revision (row 24 C).
    pub(crate) additions: Additions,
}

/// Steps 8-9 on bytes steps 1-7 passed: the resident image for these bytes, else stage and open them on the
/// permanent worker ([`open_checked`]) and admit the header for life (I13).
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

/// Step 1 over `fd`: one regular file of at most 256 MiB, read once; then steps 2-7 on what it read ([`verify_bytes`]).
#[cfg(unix)]
pub(crate) fn verify(
    fd: std::os::fd::OwnedFd,
    manifest: &SignedManifest,
    trust: &TrustConfig,
    facts: &CryptoFacts,
) -> Result<Verified, Refusal> {
    use std::io::Read as _;
    let manifest_name = manifest.name.as_str();
    // 1: one regular file of at most 256 MiB, read once.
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

/// Steps 1-7 over image bytes already held (see [`Verified`]): at most 256 MiB (as an fstat of a descriptor holding
/// exactly them answers), then the sha256 and the one trust evaluation over these bytes, the stamp scan, agreement
/// and the manifest checks. The returned `Verified` owns these bytes; they are what step 8 stages and loads.
#[cfg(any(unix, windows))]
pub(crate) fn verify_bytes(
    bytes: Vec<u8>,
    manifest: &SignedManifest,
    trust: &TrustConfig,
    facts: &CryptoFacts,
) -> Result<Verified, Refusal> {
    let manifest_name = manifest.name.as_str();
    // 1: at most 256 MiB.
    if bytes.len() as u64 > MAX_IMAGE_BYTES {
        return Err(Refusal::new(
            RefusalCode::Integrity,
            "file",
            format!("{} bytes", bytes.len()),
            "a regular file of at most 256 MiB",
        )
        .named(manifest_name));
    }
    // 2: the bytes are the ones the manifest names, and the manifest's signature is trusted.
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
    // The one evaluation over these bytes; its verdict and proof are this admission's signer (§2.1).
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
    // 3: exactly one stamp, every field checked.
    let stamp = scan::stamp(&bytes).map_err(|e| e.refusal().named(manifest_name))?;
    let name = scan::text(&stamp.name).to_string();
    // 4-6 on the stamp; 7 against the signed manifest.
    let (agreed, additions) = checked_with_policy(&stamp, facts, trust.fips_strict)?;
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

/// Steps 8-9, shared by install and inspection: stage and open the verified bytes on a permanent worker, then
/// check the header's stamp, `former_names` and null entries on the borrowed `Opened` (no admission). A refusal
/// closes the image on a worker before it returns.
#[cfg(any(unix, windows))]
pub(crate) fn open_checked(
    v: &Verified,
) -> Result<(busbar_ffi::loader::Opened, crate::stage::Staged), Refusal> {
    // 8: stage and open on the permanent worker (busbar-ffi runs dlopen, `busbar_plugin()` and the H4 checks).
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
    // 9: the header presents the verified stamp and the signed former names, and no entry is null.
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

/// A header's `former_names` as a refusal may print it: only when every word passes `valid_name`.
#[cfg(any(unix, windows))]
fn printable_names(names: &str) -> String {
    if names.is_empty() || names.split(',').all(crate::sign::valid_name) {
        names.to_string()
    } else {
        "names that are not [a-z0-9-]".to_string()
    }
}

/// The 272 little-endian bytes of a stamp (format 1 offsets), to compare with the header's own.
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

/// Compiled-in plugin: steps 3 to 7 on the static, no file, no signature. image = `Image::Linked`.
pub fn admit_linked(plugin: &'static LinkedPlugin) -> Result<Admitted, Refusal> {
    admit_linked_with(plugin, &CryptoFacts::FACADE)
}

fn admit_linked_with(
    plugin: &'static LinkedPlugin,
    facts: &CryptoFacts,
) -> Result<Admitted, Refusal> {
    admit_header_with(Header::linked(plugin), facts)
}

/// [`admit_linked`] for a caller that holds the `&'static Plugin` a plugin crate's `PLUGIN.plugin()` returns
/// (the SDK suites' frozen signatures): the same null, stamp and compatibility checks.
pub fn admit_header(plugin: &'static Plugin) -> Result<Admitted, Refusal> {
    admit_header_with(Header::from_header(plugin), &CryptoFacts::FACADE)
}

fn admit_header_with(
    header: Result<Header, ImageError>,
    facts: &CryptoFacts,
) -> Result<Admitted, Refusal> {
    let header = header.map_err(|e| image_refusal(&e))?;
    let stamp = scan::check(&header.stamp().0).map_err(scan::StampScanErr::refusal)?;
    let (_, additions) = checked(&stamp, facts)?;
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
