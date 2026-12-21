// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests for plugin admission, signature/integrity verification, crypto gating, and contract agreement.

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
static REGISTERED: busbar_plugin_sdk::ffi::LinkedPlugin = busbar_plugin_sdk::ffi::plugin::<
    secret::Shim<Fx>,
    secret::Marker,
    { secret::ENTRIES },
>(&TABLE, &STAMP, Str::EMPTY);
static OUT_OF_PROCESS: busbar_plugin_sdk::ffi::LinkedPlugin = busbar_plugin_sdk::ffi::plugin::<
    secret::Shim<Fx>,
    secret::Marker,
    { secret::ENTRIES },
>(&TABLE, &STAMP_OOP, Str::EMPTY);

// Legacy 64-byte call-record core fingerprint (before the pair mask field extended the record to 72 bytes).
const CORE_FP_CALL_64: u64 = 0x4e55_7875_4a73_faf0;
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
static CALL_64: busbar_plugin_sdk::ffi::LinkedPlugin = busbar_plugin_sdk::ffi::plugin::<
    secret::Shim<Fx>,
    secret::Marker,
    { secret::ENTRIES },
>(&TABLE, &STAMP_CALL_64, Str::EMPTY);

const OTHER_SDK_SECRET_FP: u64 = 0xc9bc_1d13_4bc2_ce7d;
static STAMP_OTHER_SDK: busbar_plugin_sdk::ffi::StampBytes = emit(&Spec {
    layout: OTHER_SDK_SECRET_FP,
    name: env!("CARGO_PKG_NAME"),
    ..spec(false, "host")
});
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
    assert_eq!(admitted.stamp.core_layout, STAMP_CORE_FP);
    let agreed = admitted.agreed();
    assert_eq!(agreed.kind, KindCode::Secret);
    assert_eq!(
        (agreed.core_second, agreed.kind_second),
        (STAMP_CORE_MINOR, secret_contract().speaks.second)
    );
    assert_eq!(admitted.plugin().kind(), Some(KindCode::Secret));
    assert!(admit_linked_with(&REGISTERED, &STUB).is_ok());
}

#[test]
fn a_mismatched_sdk_build_is_refused_layout() {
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
    assert!(crypto_gate("host", false, &STUB).is_ok());
    assert!(crypto_gate("external", false, &external).is_ok());
    let r = crypto_gate("external", false, &STUB).expect_err("EXTERNAL_PLUGINS = false");
    assert_eq!(
        (r.code, r.field, r.have.as_str(), r.want.as_str()),
        (RefusalCode::Crypto, "crypto", "external", "stub")
    );
    assert!(crypto_gate("stub", true, &host).is_ok());
    for (crypto, oop, facts) in [
        ("stub", false, &host),
        ("stub", true, &STUB),
        ("other", true, &host),
    ] {
        let r = crypto_gate(crypto, oop, facts).expect_err("refused");
        assert_eq!((r.code, r.have.as_str()), (RefusalCode::Crypto, crypto));
    }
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

#[cfg(any(unix, windows))]
mod signer {
    use super::*;
    use crate::sign::{AllowReason, Manifest, TrustPolicy, Verdict, FIRST_PARTY_PUBLISHER};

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

fn secret_contract() -> busbar_plugin_sdk::versions::Contract {
    crate::released::kind(KindCode::Secret, busbar_plugin_sdk::secret::FP)
}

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

#[test]
fn the_plane_stamp_predating_structured_binding_facts_still_agrees() {
    let mut stamp = own_stamp();
    stamp.kind = KindCode::Plane as u32;
    stamp.core_abi = 2;
    stamp.core_minor = 0;
    stamp.core_layout = crate::released::CORE[0].wire;
    stamp.kind_abi = 1;
    stamp.kind_minor = 0;
    stamp.layout = busbar_plugin_sdk::plane::FP;
    let accepted = agreed(&stamp, &CryptoFacts::FACADE).expect("the pre-capability plane stamp");
    assert_eq!(accepted.kind, KindCode::Plane);
    assert_eq!((accepted.core_second, accepted.kind_second), (0, 0));
}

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

const PRE_MOVE_CORE_FP: u64 = 0x4e55_7875_4a73_faf0;
const PRE_MOVE_PLANE_FP: u64 = 0x2f23_1dfb_d518_ed11;

fn pre_move_plane(stamp: &mut Stamp) {
    stamp.kind = KindCode::Plane as u32;
    stamp.core_abi = 2;
    stamp.core_minor = 0;
    stamp.core_layout = PRE_MOVE_CORE_FP;
    stamp.kind_abi = 1;
    stamp.kind_minor = 0;
    stamp.layout = PRE_MOVE_PLANE_FP;
}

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
        s.kind_abi += 1;
    });
    assert_eq!(refusal.code, RefusalCode::Mechanism);
    assert!(refusal.have.starts_with("built for core "));
}

#[test]
fn an_image_built_against_the_call_record_without_the_pair_mask_is_refused_by_fingerprint() {
    // Adding the pair mask extended the call record from 64 to 72 bytes, changing the core fingerprint.
    // Images built against the 64-byte layout are refused at admission before any entry is invoked.
    assert_ne!(
        CORE_CONTRACT.wire, CORE_FP_CALL_64,
        "the pair mask moved the core fingerprint"
    );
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

// Kind revision checks validate the image's stamped revision against the engine's
// supported range at admission time, refusing newer or below-floor revisions
// before invoking any plugin entry points.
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

#[test]
fn an_engine_built_for_release_loads_this_stamp_only_at_a_released_line() {
    use busbar_plugin_sdk::versions::{Build, Disagree};
    let stamp = own_stamp();
    let claims = claims(&stamp, KindCode::Secret);
    let core = crate::released::core();
    let secret = secret_contract();
    assert!(crate::agree::agree(Build::Dev, &claims, &core, &secret).is_ok());
    let release = crate::agree::agree(Build::Release, &claims, &core, &secret);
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
