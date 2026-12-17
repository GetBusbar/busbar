// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Admission (IF §11.1): steps 3 to 7 on a compiled-in header, steps 1 to 8 on dropped-in bytes, the step-6
//! crypto gate over the facade's answers alone, and the refusal each step gives.

use super::*;
use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::need::ChainBytes;
use busbar_plugin_sdk::plugin::{Endpoints, Open};
use busbar_plugin_sdk::stamp::{
    emit, Spec, CORE_2_1_FP, CORE_2_1_MINOR, STAMP_CORE_FP, STAMP_CORE_MINOR,
};
use busbar_plugin_sdk::types::Str;
use busbar_plugin_sdk::versions::CORE_CONTRACT;

busbar_plugin_sdk::kind! {
    /// A secret-shaped kind for the admit tests.
    pub trait Source: kind = 2, abi = 2 {
        views {}
        pods {}
        tags { VALUE = 0x0100; }
        consts { REQUIRED: u64 = 0b1; }
        async fn resolve(&self, h: &'static Host, reference: ChainBytes) -> Result<Reply, Fail> {
            let _ = (h, reference);
            Err(busbar_plugin_sdk::fail::Fail::unsupported())
        }
    }
}

/// The plugin type behind every compiled-in fixture here.
pub struct Fx;
impl Source for Fx {}
impl Open for Fx {
    async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
        Ok(Fx)
    }
    fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        Ok(())
    }
}

// `PLUGIN`: what `plugin!` writes for the kind declared here. A kind's FP is the FNV of its kind code's canonical
// section, so this kind (kind = 2) carries the engine's own `secret::FP`; the mismatched SDK build is
// [`OTHER_SDK`].
busbar_plugin_sdk::plugin!(@kind [secret] Fx);

const NAME: &str = "busbar-admit-fixture";

const fn spec(out_of_process: bool, crypto: &'static str) -> Spec<'static> {
    Spec {
        kind: KindCode::Secret,
        kind_abi: busbar_plugin_sdk::versions::SECRET,
        kind_minor: busbar_plugin_sdk::versions::SECRET_MINOR,
        layout: busbar_plugin_sdk::secret::FP,
        out_of_process,
        engine_min: None,
        engine_max: None,
        name: NAME,
        version: "1.6.0",
        build_id: None,
        crypto,
    }
}

static STAMP: busbar_plugin_sdk::ffi::StampBytes = emit(&spec(false, "host"));
static STAMP_OOP: busbar_plugin_sdk::ffi::StampBytes = emit(&spec(true, "host"));
static TABLE: busbar_plugin_sdk::ffi::Table<secret::Shim<Fx>, { secret::ENTRIES }> =
    secret::table::<Fx>();
/// A compiled-in secret image stamped with the engine's own secret FP and GENERIC_FP.
static REGISTERED: busbar_plugin_sdk::ffi::LinkedPlugin = busbar_plugin_sdk::ffi::plugin::<
    secret::Shim<Fx>,
    secret::Marker,
    { secret::ENTRIES },
>(&TABLE, &STAMP, Str::EMPTY);
/// The same image stamped `out_of_process`.
static OUT_OF_PROCESS: busbar_plugin_sdk::ffi::LinkedPlugin = busbar_plugin_sdk::ffi::plugin::<
    secret::Shim<Fx>,
    secret::Marker,
    { secret::ENTRIES },
>(&TABLE, &STAMP_OOP, Str::EMPTY);

/// The core fingerprint every image built against the 64-byte call record carries (core 2.0 before move
/// row 14 appended the pair mask; crates/busbar-plugin-sdk/abi.pin's `mechanism` line at origin/dev f617b038dc).
const CORE_FP_CALL_64: u64 = 0x4e55_7875_4a73_faf0;
/// The fixture's stamp as an image built against that layout writes it: everything the engine's own,
/// but `core_layout` (stamp offset 48) is the 64-byte record's fingerprint.
static STAMP_CALL_64: busbar_plugin_sdk::ffi::StampBytes = {
    let mut stamp = emit(&spec(false, "host"));
    let old = CORE_FP_CALL_64.to_le_bytes();
    let mut i = 0;
    while i < old.len() {
        stamp.0[48 + i] = old[i];
        i += 1;
    }
    stamp
};
/// The same image built against the 64-byte call record.
static CALL_64: busbar_plugin_sdk::ffi::LinkedPlugin = busbar_plugin_sdk::ffi::plugin::<
    secret::Shim<Fx>,
    secret::Marker,
    { secret::ENTRIES },
>(&TABLE, &STAMP_CALL_64, Str::EMPTY);

/// The secret fingerprint an SDK whose secret contract is not this engine's stamps: the token fingerprint the
/// secret kind carried before the rc.2 pin made every FP the FNV of its canonical section. Same numbers, another
/// contract text.
const OTHER_SDK_SECRET_FP: u64 = 0xc9bc_1d13_4bc2_ce7d;
/// The stamp `plugin!` writes for this crate, as that SDK build writes it: everything the engine's own but `layout`.
static STAMP_OTHER_SDK: busbar_plugin_sdk::ffi::StampBytes = emit(&Spec {
    layout: OTHER_SDK_SECRET_FP,
    name: env!("CARGO_PKG_NAME"),
    ..spec(false, "host")
});
/// A compiled-in image of a mismatched SDK build.
static OTHER_SDK: busbar_plugin_sdk::ffi::LinkedPlugin = busbar_plugin_sdk::ffi::plugin::<
    secret::Shim<Fx>,
    secret::Marker,
    { secret::ENTRIES },
>(&TABLE, &STAMP_OTHER_SDK, Str::EMPTY);

const STUB: CryptoFacts = CryptoFacts {
    external_plugins: false,
    backend: "stub",
    plugin_host: false,
};

#[test]
fn a_compiled_in_image_is_admitted_on_its_static() {
    let admitted = admit_linked(&REGISTERED).expect("the engine's own fingerprints admit");
    assert_eq!(admitted.identity(), NAME);
    assert_eq!(admitted.kind(), KindCode::Secret);
    assert!(matches!(&*admitted.image, Image::Linked));
    assert_eq!(admitted.sha256(), None);
    assert_eq!(admitted.stamp.layout, busbar_plugin_sdk::secret::FP);
    // Stamping follows use: the fixture enables no core 2.2 item, so it states the core line `plugin!` stamps
    // without the sdk feature `core-2-2`: 2.1.
    assert_eq!(admitted.stamp.core_layout, STAMP_CORE_FP);
    let agreed = admitted.agreed();
    assert_eq!(agreed.kind, KindCode::Secret);
    assert_eq!(
        (agreed.core_second, agreed.kind_second),
        (STAMP_CORE_MINOR, secret_contract().speaks.second)
    );
    assert_eq!(admitted.plugin().kind(), Some(KindCode::Secret));
    // Step 6 never looks past "host" for a Rust plugin: a backend that loads no external plugin admits it.
    assert!(admit_linked_with(&REGISTERED, &STUB).is_ok());
}

#[test]
fn a_mismatched_sdk_build_is_refused_layout() {
    // The control: `plugin!` over this SDK stamps the engine's own fingerprint, and that image admits.
    assert!(admit_linked(&PLUGIN).is_ok());
    assert_ne!(OTHER_SDK_SECRET_FP, busbar_plugin_sdk::secret::FP);
    let refusal =
        admit_linked(&OTHER_SDK).expect_err("another SDK's secret FP is not the engine's");
    assert_eq!(refusal.code, RefusalCode::Layout);
    assert_eq!(refusal.field, "layout");
    assert!(
        refusal.want.ends_with("unreleased or altered contract"),
        "{}",
        refusal.want
    );
    assert_eq!(refusal.plugin.as_deref(), Some(env!("CARGO_PKG_NAME")));
    assert!(refusal.to_string().contains("a mismatched SDK build"));
}

#[test]
fn an_out_of_process_image_never_loads_in_process() {
    let refusal = admit_linked(&OUT_OF_PROCESS).expect_err("no plugin host in this build");
    assert_eq!(refusal.code, RefusalCode::OutOfProcessUnavailable);
    assert_eq!(refusal.plugin.as_deref(), Some(NAME));
}

#[test]
fn the_crypto_gate_is_the_facade_and_nothing_else() {
    assert_eq!(
        CryptoFacts::FACADE,
        CryptoFacts {
            external_plugins: busbar_contract::crypto::EXTERNAL_PLUGINS,
            backend: busbar_contract::crypto::BACKEND,
            plugin_host: false,
        }
    );
    let host = CryptoFacts {
        plugin_host: true,
        ..STUB
    };
    let external = CryptoFacts {
        external_plugins: true,
        ..STUB
    };
    // "host": always, in process.
    assert!(crypto_gate("host", false, &STUB).is_ok());
    // "external": exactly the facade's EXTERNAL_PLUGINS.
    assert!(crypto_gate("external", false, &external).is_ok());
    let r = crypto_gate("external", false, &STUB).expect_err("EXTERNAL_PLUGINS = false");
    assert_eq!(
        (r.code, r.field, r.have.as_str(), r.want.as_str()),
        (RefusalCode::Crypto, "crypto", "external", "stub")
    );
    // A backend name: only out of process, with a plugin host, naming exactly BACKEND.
    assert!(crypto_gate("stub", true, &host).is_ok());
    for (crypto, oop, facts) in [
        ("stub", false, &host),
        ("stub", true, &STUB),
        ("other", true, &host),
    ] {
        let r = crypto_gate(crypto, oop, facts).expect_err("refused");
        assert_eq!((r.code, r.have.as_str()), (RefusalCode::Crypto, crypto));
    }
    // An out-of-process image with host crypto still needs the plugin host.
    assert_eq!(
        crypto_gate("host", true, &STUB).map_err(|r| r.code),
        Err(RefusalCode::OutOfProcessUnavailable)
    );
    assert!(crypto_gate("host", true, &host).is_ok());
}

#[cfg(unix)]
mod dropped {
    use super::*;
    use crate::test_host::{admit_bytes, test_sign, TEST_PUBLISHER};

    fn manifest(name: &str, version: &str, bytes: &[u8]) -> SignedManifest {
        test_sign(
            crate::sign::Manifest {
                name: name.to_string(),
                alias: name.to_string(),
                kind: "secret".to_string(),
                version: version.to_string(),
                publisher: TEST_PUBLISHER.to_string(),
                abi_version: busbar_plugin_sdk::versions::SECRET,
                ..crate::sign::Manifest::default()
            },
            bytes,
        )
    }

    /// The registered stamp inside bytes that are not a loadable image.
    fn stamped() -> Vec<u8> {
        let mut bytes = b"\x7fELF not really".to_vec();
        bytes.extend_from_slice(&STAMP.0);
        bytes
    }

    #[test]
    fn bytes_with_no_stamp_are_refused_stamp_missing_after_integrity_and_signature() {
        let bytes = b"a 1.5.x library".to_vec();
        let refusal = admit_bytes(
            &bytes,
            &manifest("busbar-old", "1.5.5", &bytes),
            "busbar-old",
        )
        .expect_err("no stamp");
        assert_eq!(refusal.code, RefusalCode::StampMissing);
        assert_eq!(
            refusal.plugin.as_deref(),
            Some("busbar-old"),
            "the manifest name passed valid_name"
        );
    }

    #[test]
    fn other_bytes_than_the_manifest_names_are_refused_integrity() {
        let bytes = stamped();
        let mut other = bytes.clone();
        other[0] ^= 1;
        let refusal =
            admit_bytes(&other, &manifest(NAME, "1.6.0", &bytes), NAME).expect_err("tampered");
        assert_eq!(
            (refusal.code, refusal.field),
            (RefusalCode::Integrity, "sha256")
        );
    }

    #[test]
    fn a_manifest_no_trusted_key_signed_is_refused_signature() {
        let bytes = stamped();
        let mut m = manifest(NAME, "1.6.0", &bytes);
        m = crate::sign::sign(&crate::sign::SigningKey::from_bytes(&[0x11; 32]), m, &bytes);
        let refusal = admit_bytes(&bytes, &m, NAME).expect_err("not the test key");
        assert_eq!(
            (refusal.code, refusal.field),
            (RefusalCode::Signature, "signature")
        );
    }

    #[test]
    fn a_manifest_that_states_another_version_is_refused_manifest_mismatch() {
        let bytes = stamped();
        let refusal = admit_bytes(&bytes, &manifest(NAME, "9.9.9", &bytes), NAME)
            .expect_err("version differs");
        assert_eq!(refusal.code, RefusalCode::ManifestMismatch);
        assert_eq!(refusal.field, "manifest.version");
        assert_eq!(
            (refusal.have.as_str(), refusal.want.as_str()),
            ("9.9.9", "1.6.0")
        );
    }

    #[test]
    fn a_verified_stamp_in_bytes_the_dynamic_loader_cannot_load_is_refused_at_dlopen() {
        let bytes = stamped();
        let refusal =
            admit_bytes(&bytes, &manifest(NAME, "1.6.0", &bytes), NAME).expect_err("not loadable");
        assert_eq!(
            (refusal.code, refusal.field),
            (RefusalCode::Target, "dlopen")
        );
        assert_eq!(refusal.plugin.as_deref(), Some(NAME));
        assert!(
            !refusal.have.contains('\n'),
            "the loader's reason is one line"
        );
    }

    #[test]
    fn a_descriptor_that_is_not_a_regular_file_is_refused_integrity() {
        let dir = std::fs::File::open(std::env::temp_dir()).expect("open the temp dir");
        let bytes = stamped();
        let refusal = admit(
            std::os::fd::OwnedFd::from(dir),
            &manifest(NAME, "1.6.0", &bytes),
            &crate::test_host::test_trust(NAME),
        )
        .expect_err("a directory");
        assert_eq!(
            (refusal.code, refusal.field),
            (RefusalCode::Integrity, "file")
        );
        assert_eq!(refusal.have, "not a regular file");
    }
}

/// DES-NATIVE-FIRST-PARTY r3 §2.1-§2.2 and §5 L1, L2: an admitted image carries this admission's signer and its
/// proof, from `evaluate_with_verification` over these bytes, on both the fresh load and the resident hit.
#[cfg(any(unix, windows))]
mod signer {
    use super::*;
    use crate::sign::{AllowReason, Manifest, TrustPolicy, Verdict, FIRST_PARTY_PUBLISHER};

    /// The native secret fixture, its manifest completed from its own stamp and header.
    fn fixture(publisher: &str) -> (Vec<u8>, Manifest) {
        let bytes = crate::test_host::cdylib_bytes("native_pack_fixture");
        let manifest = crate::pack_native::complete(
            &bytes,
            Manifest {
                name: "native-pack-fixture".into(),
                alias: "native".into(),
                kind: "secret".into(),
                publisher: publisher.into(),
                ..Manifest::default()
            },
            None,
        )
        .expect("the native fixture packs");
        (bytes, manifest)
    }

    /// The fixture sealed as busbar ships it, and the policy whose release roots verify that seal.
    fn first_party() -> (Vec<u8>, Manifest, TrustPolicy) {
        let (bytes, manifest) = fixture(FIRST_PARTY_PUBLISHER);
        let (sealed, roots) = crate::both_ways::sealed_first_party(manifest, &bytes);
        let policy = TrustPolicy {
            first_party_keys: roots,
            release_clock: Some(crate::release_trust::tests::NOW),
            binary_version: sealed.version.clone(),
            ..TrustPolicy::default()
        };
        (bytes, sealed, policy)
    }

    /// L1: release-sealed, an allowlisted third party, `allow_untrusted`, and compiled in.
    #[test]
    fn an_admission_carries_its_signer_and_the_proof_behind_it() {
        let (bytes, sealed, policy) = first_party();
        let admitted = admit_bytes(&bytes, &sealed, &policy).expect("the sealed fixture admits");
        assert!(admitted.first_party() && admitted.trusted());
        match admitted.signer() {
            Signer::Dropped {
                verdict:
                    Verdict::Trusted {
                        first_party: true, ..
                    },
                proof,
            } => assert!(
                !proof.signers.is_empty(),
                "the proof names the signer: {proof:?}"
            ),
            other => panic!("a release-sealed image is first party: {other:?}"),
        }

        let (bytes, manifest) = fixture(crate::test_host::TEST_PUBLISHER);
        let signed = crate::test_host::test_sign(manifest, &bytes);
        let admitted = admit_bytes(
            &bytes,
            &signed,
            &crate::test_host::test_trust("native-pack-fixture"),
        )
        .expect("the allowlisted third party admits");
        assert!(admitted.trusted() && !admitted.first_party());
        match admitted.signer() {
            Signer::Dropped {
                verdict:
                    Verdict::Trusted {
                        first_party: false, ..
                    },
                proof,
            } => assert!(
                !proof.signers.is_empty(),
                "the publisher key is named: {proof:?}"
            ),
            other => panic!("an allowlisted publisher is trusted, not first party: {other:?}"),
        }

        let (bytes, unsigned) = fixture("someone-else");
        let admitted = admit_bytes(
            &bytes,
            &unsigned,
            &TrustPolicy {
                allow_untrusted: true,
                ..TrustPolicy::default()
            },
        )
        .expect("allow_untrusted admits the unsigned fixture");
        assert!(!admitted.trusted() && !admitted.first_party());
        assert!(
            matches!(
                admitted.signer(),
                Signer::Dropped {
                    verdict: Verdict::Allowed {
                        allow: AllowReason::Untrusted,
                        ..
                    },
                    ..
                }
            ),
            "{:?}",
            admitted.signer()
        );

        let linked = admit_linked(&REGISTERED).expect("the engine's own fingerprints admit");
        assert_eq!(linked.signer(), &Signer::Linked);
        assert!(linked.first_party() && linked.trusted());
    }

    /// L2: the same bytes admitted twice. The seal is never corrupted: the second policy drops the publisher
    /// (the design's fallback form, since a known publisher with an invalid proof is a hard refusal) and opts in
    /// to `allow_untrusted`. The second admission is a resident hit and carries its own signer, never the first's.
    #[test]
    fn the_resident_cache_never_replays_a_signer() {
        let (bytes, manifest) = fixture(crate::test_host::TEST_PUBLISHER);
        let signed = crate::test_host::test_sign(manifest, &bytes);
        let first = admit_bytes(
            &bytes,
            &signed,
            &crate::test_host::test_trust("native-pack-fixture"),
        )
        .expect("the allowlisted publisher admits");
        assert!(first.trusted());
        let second = admit_bytes(
            &bytes,
            &signed,
            &TrustPolicy {
                allow_untrusted: true,
                ..TrustPolicy::default()
            },
        )
        .expect("allow_untrusted admits the same bytes once the publisher is dropped");
        assert!(
            Arc::ptr_eq(&first.image, &second.image),
            "the second admission is a resident hit"
        );
        assert!(
            !second.trusted() && !second.first_party(),
            "{:?}",
            second.signer()
        );
    }

    /// DROPIN: on every release platform (Linux, macOS, Windows) a dropped-in image is admitted from the bytes
    /// the plugins directory's scan read, through `admit_bytes`, and refused with Linux's own codes and fields
    /// when another key signed it, when the bytes are not the signed ones, or when its stamp states a fingerprint
    /// this engine never released (signed over the altered image). No refused image becomes resident.
    #[test]
    fn a_dropped_in_image_admits_and_a_tampered_one_is_refused_on_every_platform() {
        let (bytes, manifest) = fixture(crate::test_host::TEST_PUBLISHER);
        let trust = crate::test_host::test_trust("native-pack-fixture");
        let signed = crate::test_host::test_sign(manifest.clone(), &bytes);
        let admitted = admit_bytes(&bytes, &signed, &trust).expect("the signed fixture admits");
        assert!(admitted.trusted() && !admitted.first_party());
        assert!(is_resident(&busbar_contract::crypto::sha256(&bytes)));

        let other_key = crate::sign::sign(
            &crate::sign::SigningKey::from_bytes(&[0x11; 32]),
            manifest.clone(),
            &bytes,
        );
        let refusal = admit_bytes(&bytes, &other_key, &trust).expect_err("not the trusted key");
        assert_eq!(
            (refusal.code, refusal.field),
            (RefusalCode::Signature, "signature")
        );

        let mut swapped = bytes.clone();
        let last = swapped.len() - 1;
        swapped[last] ^= 0xff;
        let refusal = admit_bytes(&swapped, &signed, &trust).expect_err("not the signed bytes");
        assert_eq!(
            (refusal.code, refusal.field),
            (RefusalCode::Integrity, "sha256")
        );
        assert!(!is_resident(&busbar_contract::crypto::sha256(&swapped)));

        let mut altered = bytes.clone();
        let at = altered
            .windows(crate::scan::STAMP_SIZE)
            .position(|w| w.starts_with(&busbar_plugin_sdk::stamp::STAMP_MAGIC))
            .expect("the fixture carries a stamp");
        // Stamp offset 40: the kind fingerprint (`layout`).
        altered[at + 40] ^= 1;
        let resigned = crate::test_host::test_sign(manifest, &altered);
        let refusal =
            admit_bytes(&altered, &resigned, &trust).expect_err("an unreleased fingerprint");
        assert_eq!(
            (refusal.code, refusal.field),
            (RefusalCode::Layout, "layout")
        );
        assert!(!is_resident(&busbar_contract::crypto::sha256(&altered)));
    }
}

// ---- agreement at load: the outcomes of DESIGN-interface-revision C.4, on a real stamp ----

/// What this engine speaks of the secret kind, with its released lines (as admission reads it).
fn secret_contract() -> busbar_plugin_sdk::versions::Contract {
    crate::released::kind(KindCode::Secret, busbar_plugin_sdk::secret::FP)
}

/// The stamp of the compiled-in fixture as admitted: the engine's own versions and fingerprints.
fn own_stamp() -> Stamp {
    admit_linked(&REGISTERED)
        .expect("the engine's own fingerprints admit")
        .stamp
}

fn refused(change: impl FnOnce(&mut Stamp)) -> Refusal {
    let mut stamp = own_stamp();
    change(&mut stamp);
    agreed(&stamp, &CryptoFacts::FACADE).expect_err("the changed stamp does not agree")
}

#[test]
fn the_engines_own_versions_agree_and_are_remembered() {
    let agreed = agreed(&own_stamp(), &CryptoFacts::FACADE).expect("agrees");
    assert_eq!(agreed.kind, KindCode::Secret);
    assert!(agreed.knows(secret_contract().speaks.second));
    assert!(!agreed.knows(secret_contract().speaks.second + 1));
    assert!(!agreed.knows_core(CORE_CONTRACT.speaks.second + 1));
}

/// The d72b7282 development line predates the optional binding facts on this wire. Its fingerprints are the
/// interface move's (GENERIC_FP, plane::FP): an image built before the move is refused by fingerprint.
#[test]
fn the_plane_stamp_predating_structured_binding_facts_still_agrees() {
    let mut stamp = own_stamp();
    stamp.kind = KindCode::Plane as u32;
    stamp.core_abi = 2;
    // Core 2.0 at its released fingerprint (this engine speaks 2.1, which only added REC_SEALED).
    stamp.core_minor = 0;
    stamp.core_layout = crate::released::CORE[0].wire;
    stamp.kind_abi = 1;
    stamp.kind_minor = 0;
    stamp.layout = busbar_plugin_sdk::plane::FP;
    let accepted = agreed(&stamp, &CryptoFacts::FACADE).expect("the pre-capability plane stamp");
    assert_eq!(accepted.kind, KindCode::Plane);
    assert_eq!((accepted.core_second, accepted.kind_second), (0, 0));
}

/// PM ABI ruling (2 Dec): core 2.1 (REC_SEALED) is additive. An image built before it (core 2.0 at the released
/// 2.0 fingerprint) still loads on this engine, which speaks 2.1, and is remembered as 2.0 (it is never taken to
/// know a 2.1 item); a 2.0 stamp carrying the 2.1 fingerprint is refused as an altered contract.
#[test]
fn a_core_2_0_image_loads_on_the_core_2_1_engine() {
    let released = crate::released::CORE[0];
    assert_eq!(
        (released.version.first, released.version.second),
        (CORE_CONTRACT.speaks.first, 0),
        "pins/core.pin's first line is core 2.0"
    );
    assert_eq!(
        CORE_CONTRACT.speaks.second, 2,
        "this engine speaks core 2.2"
    );
    assert_ne!(
        released.wire, CORE_CONTRACT.wire,
        "2.1 has its own fingerprint"
    );
    let mut stamp = own_stamp();
    stamp.core_minor = 0;
    stamp.core_layout = released.wire;
    let accepted = agreed(&stamp, &CryptoFacts::FACADE).expect("a core 2.0 image loads");
    assert_eq!(accepted.core_second, 0);
    assert!(accepted.knows_core(0) && !accepted.knows_core(1));
    let refusal = refused(|s| {
        s.core_minor = 0;
        s.core_layout = CORE_CONTRACT.wire;
    });
    assert_eq!(
        (refusal.code, refusal.field),
        (RefusalCode::Layout, "core_layout")
    );
}

/// The core fingerprint a plane image of the d72b7282 line carries, built before the interface move.
const PRE_MOVE_CORE_FP: u64 = 0x4e55_7875_4a73_faf0;
/// The plane fingerprint the same image carries, built before the interface move.
const PRE_MOVE_PLANE_FP: u64 = 0x2f23_1dfb_d518_ed11;

/// A plane stamp as an image of the d72b7282 line, built before the interface move, writes it: the plane
/// kind at 1.0 over core 2.0, with the pre-move fingerprints.
fn pre_move_plane(stamp: &mut Stamp) {
    stamp.kind = KindCode::Plane as u32;
    stamp.core_abi = 2;
    stamp.core_minor = 0;
    stamp.core_layout = PRE_MOVE_CORE_FP;
    stamp.kind_abi = 1;
    stamp.kind_minor = 0;
    stamp.layout = PRE_MOVE_PLANE_FP;
}

/// Z7 (designer 2A-move 15:52): an image built before the move is refused by fingerprint, for the core and
/// for the plane kind, the versions being equal. The whole pre-move stamp is refused at the core (judged
/// first); with the core rebuilt, the pre-move plane fingerprint alone is refused at the kind.
#[test]
fn a_plane_image_built_before_the_move_is_refused_by_fingerprint() {
    assert_ne!(
        PRE_MOVE_CORE_FP, CORE_CONTRACT.wire,
        "the move moved the core fingerprint"
    );
    assert_ne!(
        PRE_MOVE_PLANE_FP,
        busbar_plugin_sdk::plane::FP,
        "the move moved the plane fingerprint"
    );
    let refusal = refused(pre_move_plane);
    assert_eq!(
        (refusal.code, refusal.field),
        (RefusalCode::Layout, "core_layout")
    );
    assert!(refusal.have.starts_with("core "), "{}", refusal.have);
    assert!(
        refusal.want.ends_with("unreleased or altered contract"),
        "{}",
        refusal.want
    );
    let refusal = refused(|stamp| {
        pre_move_plane(stamp);
        stamp.core_layout = crate::released::CORE[0].wire;
    });
    assert_eq!(
        (refusal.code, refusal.field),
        (RefusalCode::Layout, "layout")
    );
    assert!(refusal.have.starts_with("plane "), "{}", refusal.have);
    assert!(
        refusal.want.ends_with("unreleased or altered contract"),
        "{}",
        refusal.want
    );
}

#[test]
fn a_kind_second_number_above_the_engines_is_refused_naming_both() {
    let speaks = secret_contract().speaks;
    let refusal = refused(|s| s.kind_minor += 1);
    assert_eq!(refusal.code, RefusalCode::KindAbi);
    assert_eq!(refusal.field, "kind_abi");
    assert_eq!(
        refusal.have,
        format!("built for secret {}.{}", speaks.first, speaks.second + 1)
    );
    assert_eq!(
        refusal.want,
        format!(
            "this engine speaks secret {speaks}: upgrade the engine or use the plugin's build for secret {speaks}"
        )
    );
    assert_eq!(refusal.plugin.as_deref(), Some(NAME));
}

#[test]
fn a_core_second_number_above_the_engines_is_refused_naming_both() {
    let speaks = CORE_CONTRACT.speaks;
    let refusal = refused(|s| s.core_minor = speaks.second + 1);
    assert_eq!(refusal.code, RefusalCode::Mechanism);
    assert_eq!(refusal.field, "core_abi");
    assert_eq!(
        refusal.have,
        format!("built for core {}.{}", speaks.first, speaks.second + 1)
    );
    assert!(refusal.want.starts_with(&format!(
        "this engine speaks core {speaks}: upgrade the engine"
    )));
}

#[test]
fn another_kind_first_number_is_refused_naming_both() {
    let speaks = secret_contract().speaks;
    for other in [speaks.first - 1, speaks.first + 1] {
        let refusal = refused(|s| s.kind_abi = other);
        assert_eq!(refusal.code, RefusalCode::KindAbi);
        assert_eq!(
            refusal.have,
            format!("built for secret {other}.{}", speaks.second)
        );
        assert_eq!(
            refusal.want,
            format!(
                "this engine speaks secret {speaks}: use the plugin's build for secret {}",
                speaks.first
            )
        );
    }
}

#[test]
fn another_core_first_number_is_refused_before_the_kind_is_read() {
    let refusal = refused(|s| {
        s.core_abi += 1;
        // A kind disagreement too: the core's is the one reported.
        s.kind_abi += 1;
    });
    assert_eq!(refusal.code, RefusalCode::Mechanism);
    assert!(refusal.have.starts_with("built for core "));
}

#[test]
fn an_image_built_against_the_call_record_without_the_pair_mask_is_refused_by_fingerprint() {
    // Move row 14 (FFI-ARGS-PAIRS-UNSOUND): the 72-byte record moves GENERIC_FP, so the 64-byte layout's
    // fingerprint is no longer this engine's.
    assert_ne!(
        CORE_CONTRACT.wire, CORE_FP_CALL_64,
        "the pair mask moved the core fingerprint"
    );
    // Refused at admission, from the stamp alone: no `Admitted` exists, so no entry of the image (not
    // even describe, which runs only on an admitted header) is ever called with a 72-byte record it
    // would read as 64.
    let refusal = admit_linked(&CALL_64).expect_err("an image of the 64-byte call record");
    assert_eq!(
        (refusal.code, refusal.field),
        (RefusalCode::Layout, "core_layout")
    );
    assert!(refusal.have.starts_with("core "), "{}", refusal.have);
    assert!(
        refusal.want.ends_with("unreleased or altered contract"),
        "{}",
        refusal.want
    );
    assert_eq!(refusal.plugin.as_deref(), Some(NAME));
    // The same through the stamp check alone.
    let refusal = refused(|s| s.core_layout = CORE_FP_CALL_64);
    assert_eq!(
        (refusal.code, refusal.field),
        (RefusalCode::Layout, "core_layout")
    );
}

#[test]
fn an_altered_fingerprint_is_refused_for_the_kind_and_for_the_core() {
    let refusal = refused(|s| s.layout ^= 1);
    assert_eq!(
        (refusal.code, refusal.field),
        (RefusalCode::Layout, "layout")
    );
    assert!(refusal.have.starts_with("secret "));
    assert!(refusal.want.ends_with("unreleased or altered contract"));
    let refusal = refused(|s| s.core_layout ^= 1);
    assert_eq!(
        (refusal.code, refusal.field),
        (RefusalCode::Layout, "core_layout")
    );
    assert!(refusal.have.starts_with("core "));
}

// ---- row 24 (B, C): the kind revision an image was built against, judged once at load ----

/// The SDK writes the kind revision this crate speaks into every stamp.
#[test]
fn the_stamp_states_the_kind_revision_it_was_built_against() {
    assert_eq!(
        own_stamp().kind_revision,
        busbar_plugin_sdk::secret::REVISION
    );
    assert_eq!(
        own_stamp().kind_revision,
        busbar_plugin_sdk::versions::revision_of(KindCode::Secret)
    );
}

#[test]
fn an_image_revision_above_the_engines_is_refused_at_load_naming_both() {
    let engine = busbar_plugin_sdk::versions::revision_of(KindCode::Secret);
    let refusal = refused(|s| s.kind_revision = engine + 1);
    assert_eq!(refusal.code, RefusalCode::KindAbi);
    assert_eq!(refusal.field, "kind_revision");
    assert_eq!(
        refusal.have,
        format!("built for secret revision {}", engine + 1)
    );
    assert_eq!(
        refusal.want,
        format!(
            "this engine speaks secret revision {engine}: upgrade the engine or use the plugin's build for secret revision {engine}"
        )
    );
    assert_eq!(refusal.plugin.as_deref(), Some(NAME));
}

/// Equal kind fingerprint, lower revision: admitted, and its per-image set holds no item added after
/// the revision it was built against. Every kind is at revision 1 with floor 1 today, so the lower
/// revision is shown on the loader's revision half with an engine at 3 (floor 1); the real stamp at the
/// engine's own revision and fingerprint is admitted.
#[test]
fn an_equal_fingerprint_at_a_lower_revision_is_admitted() {
    use busbar_plugin_sdk::versions::{Absent, Added};
    const TABLE: &[Added] = &[
        Added {
            tag: 0x0300,
            since: 2,
            absent: Absent::NotStated,
        },
        Added {
            tag: 0x0301,
            since: 3,
            absent: Absent::NotStated,
        },
    ];
    let stamp = own_stamp();
    let have = claims(&stamp, KindCode::Secret).of_kind;
    const BASE: &[u16] = busbar_plugin_sdk::secret::tag::LIST;
    let set =
        crate::agree::revised("secret", have, 2, 1, 3, BASE, TABLE).expect("2 is within 1..=3");
    assert!(set.knows(0x0300) && !set.knows(0x0301));
    assert!(crate::agree::revised("secret", have, 4, 1, 3, BASE, TABLE).is_err());
    let engine = busbar_plugin_sdk::versions::revision_of(KindCode::Secret);
    assert_eq!(stamp.kind_revision, engine);
    assert_eq!(stamp.layout, busbar_plugin_sdk::secret::FP);
    assert!(agreed(&stamp, &CryptoFacts::FACADE).is_ok());
    let admitted = admit_linked(&REGISTERED).expect("admits");
    assert!(admitted.additions().is_empty(), "nothing is ADDED today");
    assert_eq!(
        admitted.additions(),
        busbar_plugin_sdk::versions::additions_of(KindCode::Secret, engine)
    );
}

/// d2A binding (c): below the kind's minimum revision (1.6.0: 1) an image is refused at load, coded.
#[test]
fn an_image_revision_below_the_kinds_floor_is_refused_at_load() {
    let floor = busbar_plugin_sdk::versions::min_revision_of(KindCode::Secret);
    assert_eq!(floor, 1);
    let refusal = refused(|s| s.kind_revision = floor - 1);
    assert_eq!(refusal.code, RefusalCode::KindAbi);
    assert_eq!(refusal.field, "kind_revision");
    assert_eq!(
        refusal.have,
        format!("built for secret revision {}", floor - 1)
    );
    assert_eq!(
        refusal.want,
        format!(
            "this engine admits secret revision {floor} and above: rebuild the plugin against secret revision {floor} or later"
        )
    );
}

/// d2A binding (a): the revision is a field of the stamp itself, read from the stamp's own bytes by the
/// same scan that reads the fingerprints (the bytes whose sha256 the signed manifest names, and which the
/// packer compares whole with the header's), never a separate unverified field.
#[cfg(unix)]
#[test]
fn the_revision_is_read_from_the_verified_stamp_bytes() {
    let mut bytes = emit(&spec(false, "host")).0;
    let read = scan::check(&bytes).expect("the emitted stamp scans");
    assert_eq!(read.kind_revision, busbar_plugin_sdk::secret::REVISION);
    bytes[64..68].copy_from_slice(&(busbar_plugin_sdk::secret::REVISION + 1).to_le_bytes());
    let read = scan::check(&bytes).expect("a stated revision is structurally valid");
    assert_eq!(read.kind_revision, busbar_plugin_sdk::secret::REVISION + 1);
    assert_eq!(
        stamp_bytes(&read),
        bytes,
        "the revision is part of the stamp's bytes"
    );
    let refusal = agreed(&read, &CryptoFacts::FACADE).expect_err("above the engine's revision");
    assert_eq!(refusal.field, "kind_revision");
}

/// d2A binding (d): what core sends an image is fixed by assembly at load. The set is taken once at
/// admission and kept; nothing re-reads the stamp's revision later (a changed stamp after admission does
/// not change the set), and the set's questions take no revision (no per-call revision compare).
#[test]
fn the_per_image_set_is_fixed_at_admission() {
    let mut admitted = admit_linked(&REGISTERED).expect("admits");
    let at_load = admitted.additions();
    admitted.stamp.kind_revision = u32::MAX;
    assert_eq!(
        admitted.additions(),
        at_load,
        "assembled once, never re-derived"
    );
    let knows: fn(&busbar_plugin_sdk::versions::Additions, u16) -> bool =
        busbar_plugin_sdk::versions::Additions::knows;
    assert!(knows(&at_load, 0x0100));
}

/// This build's own stamp names the version at the label with its fingerprint. A dev engine loads it; an
/// engine built for release loads it only where that version is a released line of pins/ (at the pins
/// commit it is), and otherwise refuses it as unreleased, the core judged first. (Before the pins existed no
/// contract had a released line and this asserted the refusal alone; the refusal of a dev stamp that differs
/// from the released line is released_tests.rs `a_release_engine_admits_the_released_lines_and_refuses_a_dev_stamp`.)
#[test]
fn an_engine_built_for_release_loads_this_stamp_only_at_a_released_line() {
    use busbar_plugin_sdk::versions::{Build, Disagree};
    let stamp = own_stamp();
    let claims = claims(&stamp, KindCode::Secret);
    let core = crate::released::core();
    let secret = secret_contract();
    assert!(crate::agree::agree(Build::Dev, &claims, &core, &secret).is_ok());
    let release = crate::agree::agree(Build::Release, &claims, &core, &secret);
    // Stamping follows use: the stamp names the core line it was built for (2.1 here, below the 2.2 this engine
    // speaks), so what a release engine needs released is that line.
    let core_released = crate::released::CORE
        .iter()
        .any(|line| line.version == claims.core.version && line.wire == claims.core.wire);
    let secret_released = crate::released::speaks_a_released_line(&secret);
    if core_released && secret_released {
        release.expect("a release engine loads a stamp at its released lines");
        return;
    }
    let no = release.expect_err("a release engine has no released line for an unreleased version");
    let (is_core, speaks) = if core_released {
        (false, secret.speaks)
    } else {
        (true, claims.core.version)
    };
    assert_eq!(no.is_core, is_core, "the core is judged first");
    assert_eq!(no.why, Disagree::Unreleased { version: speaks });
    assert_eq!(
        no.refusal().code,
        if is_core {
            RefusalCode::Mechanism
        } else {
            RefusalCode::KindAbi
        }
    );
    assert!(no.want_text().contains("loads released builds only"));
}

#[test]
fn a_stated_engine_range_that_excludes_this_engine_is_refused_and_the_default_is_any() {
    let own = own_stamp();
    assert_eq!(
        (own.engine_min, own.engine_max),
        (
            busbar_plugin_sdk::versions::ENGINE_ANY_MIN,
            busbar_plugin_sdk::versions::ENGINE_ANY_MAX
        ),
        "a plugin that states no range is stamped with every engine"
    );
    let refusal = refused(|s| {
        s.engine_min = busbar_plugin_sdk::versions::ENGINE_ANY_MAX;
    });
    assert_eq!(refusal.code, RefusalCode::EngineRange);
}

/// Core 2.2 (owner, rc1 stage 2), stamping follows use: an image that uses no core 2.2 algorithm stamps core 2.1 at
/// the 2.1 fingerprint, and this engine, which speaks 2.2, admits it and remembers it as 2.1 (it knows REC_SEALED,
/// 2.1, and nothing of 2.2). A 2.1 stamp carrying another fingerprint is refused as an altered contract, and a 2.2
/// stamp at the 2.1 fingerprint likewise. An engine built for release admits 2.1 only as a released line.
#[test]
fn a_core_2_1_image_loads_on_the_core_2_2_engine() {
    assert_eq!(
        (CORE_CONTRACT.speaks.first, CORE_CONTRACT.speaks.second),
        (2, 2),
        "this engine speaks core 2.2"
    );
    assert_eq!(CORE_2_1_MINOR, 1);
    assert_ne!(
        CORE_2_1_FP, CORE_CONTRACT.wire,
        "2.2 has its own fingerprint"
    );
    let mut stamp = own_stamp();
    stamp.core_minor = CORE_2_1_MINOR;
    stamp.core_layout = CORE_2_1_FP;
    let accepted = agreed(&stamp, &CryptoFacts::FACADE).expect("a core 2.1 image loads");
    assert_eq!(accepted.core_second, 1);
    assert!(accepted.knows_core(1) && !accepted.knows_core(2));
    // The engine's own core 2.2 line loads too.
    let mut own = own_stamp();
    own.core_minor = 2;
    own.core_layout = CORE_CONTRACT.wire;
    assert_eq!(
        agreed(&own, &CryptoFacts::FACADE).map(|a| a.core_second),
        Ok(2)
    );
    for (minor, wire) in [
        (1, CORE_CONTRACT.wire),
        (2, CORE_2_1_FP),
        (1, CORE_2_1_FP ^ 1),
    ] {
        let refusal = refused(|s| {
            s.core_minor = minor;
            s.core_layout = wire;
        });
        assert_eq!(
            (refusal.code, refusal.field),
            (RefusalCode::Layout, "core_layout"),
            "core 2.{minor} at {wire:#018x}"
        );
    }
    // Release: only pins/core.pin's lines; 2.1 is admitted there only once it is a released line.
    let claims = |minor, wire| crate::agree::Claims {
        core: crate::agree::Claim {
            version: busbar_plugin_sdk::versions::Version {
                first: 2,
                second: minor,
            },
            wire,
        },
        kind: KindCode::Secret,
        of_kind: crate::agree::Claim {
            version: secret_contract().speaks,
            wire: busbar_plugin_sdk::secret::FP,
        },
    };
    let release = crate::agree::agree(
        busbar_plugin_sdk::versions::Build::Release,
        &claims(1, CORE_2_1_FP),
        &crate::released::core(),
        &secret_contract(),
    );
    let released_2_1 = crate::released::CORE
        .iter()
        .any(|line| line.version.second == 1 && line.wire == CORE_2_1_FP);
    assert_eq!(release.is_ok(), released_2_1, "{release:?}");
}

/// Stamping follows use, at the source: `plugin!` stamps core 2.2 only with the sdk feature `core-2-2` (the one way
/// to reach the core 2.2 `HostExt` methods); this workspace enables it for no plugin, so its images stamp 2.1.
#[test]
fn an_image_that_uses_no_core_2_2_item_stamps_core_2_1() {
    assert_eq!(
        CORE_CONTRACT.speaks.second, 2,
        "this engine speaks core 2.2, above the line the image stamps"
    );
    let stamp = own_stamp();
    assert_eq!(
        (stamp.core_minor, stamp.core_layout),
        (CORE_2_1_MINOR, CORE_2_1_FP),
        "a plugin without the sdk feature `core-2-2` stamps core 2.1 (no workspace crate may enable it)"
    );
}

/// A manifest for a small stand-in image: an image of any other bytes fails its sha256 check, so a
/// refusal at `sha256` shows the image passed step 1's size bound.
#[cfg(any(unix, windows))]
fn lim_image_manifest() -> SignedManifest {
    crate::test_native::test_sign(
        crate::sign::Manifest {
            name: "lim-image".to_string(),
            alias: "lim-image".to_string(),
            kind: "secret".to_string(),
            version: "1.6.0".to_string(),
            publisher: crate::test_native::TEST_PUBLISHER.to_string(),
            abi_version: busbar_plugin_sdk::versions::SECRET,
            ..crate::sign::Manifest::default()
        },
        b"a small stand-in image",
    )
}

/// LIM-MAX_IMAGE_BYTES: an image of exactly MAX_IMAGE_BYTES bytes passes the size bound (it is then
/// judged on its digest, which these bytes do not match).
#[cfg(any(unix, windows))]
#[test]
fn lim_max_image_bytes_at_limit_accepted() {
    let size = usize::try_from(MAX_IMAGE_BYTES).expect("fits");
    let refusal = verify_bytes(
        vec![0u8; size],
        &lim_image_manifest(),
        &crate::test_native::test_trust("lim-image"),
        &CryptoFacts::FACADE,
    )
    .err()
    .expect("the stand-in bytes do not match the manifest digest");
    assert_eq!(
        (refusal.code, refusal.field),
        (RefusalCode::Integrity, "sha256"),
        "an image of exactly the bound passes the size check"
    );
}

/// LIM-MAX_IMAGE_BYTES: an image of MAX_IMAGE_BYTES + 1 bytes is refused at the size bound.
#[cfg(any(unix, windows))]
#[test]
fn lim_max_image_bytes_over_limit_refused() {
    let size = usize::try_from(MAX_IMAGE_BYTES).expect("fits") + 1;
    let refusal = verify_bytes(
        vec![0u8; size],
        &lim_image_manifest(),
        &crate::test_native::test_trust("lim-image"),
        &CryptoFacts::FACADE,
    )
    .err()
    .expect("one byte over the bound is refused");
    assert_eq!(
        (refusal.code, refusal.field),
        (RefusalCode::Integrity, "file"),
        "the refusal is the size bound"
    );
}

/// LIM-MAX_IMAGE_BYTES: an image of exactly 256 MiB passes step 1 (and is turned away at step 2, the sha256 its
/// manifest does not name); one byte more is refused at step 1 as a file over the bound.
#[cfg(any(unix, windows))]
#[test]
fn max_image_bytes_admits_n_and_refuses_n_plus_one() {
    assert_eq!(MAX_IMAGE_BYTES, 268_435_456);
    let manifest = SignedManifest::default();
    let trust = crate::test_host::test_trust("busbar-admit-fixture");
    let verdict = |len: usize| {
        verify_bytes(vec![0u8; len], &manifest, &trust, &CryptoFacts::FACADE)
            .err()
            .map(|r| (r.code, r.field))
    };
    assert_eq!(
        verdict(268_435_456),
        Some((RefusalCode::Integrity, "sha256"))
    );
    assert_eq!(verdict(268_435_457), Some((RefusalCode::Integrity, "file")));
}

#[test]
fn fips_strict_flag_controls_external_crypto_admission() {
    let mut stamp = scan::stamp(&STAMP.0).expect("registered stamp");
    stamp.crypto.fill(0);
    stamp.crypto[..8].copy_from_slice(b"external");
    let refusal = checked(&stamp, &STUB, true).expect_err("fips_strict=true refuses external");
    assert_eq!(refusal.code, RefusalCode::Crypto);
    assert!(
        checked(&stamp, &STUB, false).is_ok(),
        "explicit fips_strict=false must admit external crypto even on non-external-plugins backend"
    );
}
