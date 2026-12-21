// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Safe test-signing and admission helpers for native plugin images.
#![forbid(unsafe_code)]

/// Publisher name for test-signed manifests; trusted only by [`test_trust`].
pub const TEST_PUBLISHER: &str = "busbar-test";

/// Fixed test signing key (never trusted outside [`test_trust`]).
#[must_use]
pub fn test_key() -> crate::sign::SigningKey {
    crate::sign::SigningKey::from_bytes(&[0x5a; 32])
}

/// Returns a `TrustConfig` trusting [`test_key`] under [`TEST_PUBLISHER`] only for `expected_scope`.
#[must_use]
pub fn test_trust(expected_scope: &str) -> crate::admit::TrustConfig {
    let mut trust = crate::sign::TrustPolicy::default();
    trust.publishers.insert(
        TEST_PUBLISHER.to_string(),
        crate::sign::PublisherTrust {
            plugins: [expected_scope.to_string()].into_iter().collect(),
            keys: vec![crate::sign::PublisherKey {
                key: test_key().verifying_key(),
                revoked: false,
            }],
        },
    );
    trust
}

/// Builds and signs a test manifest from `bytes`'s embedded stamp and `former_names`.
///
/// # Errors
/// Returns a stamp scan refusal if `bytes` lacks a single valid stamp.
pub fn test_manifest(
    bytes: &[u8],
    former_names: &[&str],
) -> Result<crate::admit::SignedManifest, crate::refusal::Refusal> {
    let stamp = crate::scan::stamp(bytes).map_err(crate::scan::StampScanErr::refusal)?;
    let kind = busbar_plugin_sdk::types::KindCode::from_raw(stamp.kind)
        .map_or("", crate::admit::kind_word);
    let name = crate::scan::text(&stamp.name).to_string();
    let alias = former_names
        .first()
        .map_or_else(|| name.clone(), |word| (*word).to_string());
    let manifest = crate::sign::Manifest {
        alias,
        name,
        kind: kind.to_string(),
        version: crate::scan::text(&stamp.version).to_string(),
        publisher: TEST_PUBLISHER.to_string(),
        abi_version: stamp.kind_abi,
        former_names: former_names.iter().map(|n| (*n).to_string()).collect(),
        ..crate::sign::Manifest::default()
    };
    Ok(test_sign(manifest, bytes))
}

/// Signs `manifest` over `bytes` with [`test_key`].
#[must_use]
pub fn test_sign(
    manifest: crate::admit::SignedManifest,
    bytes: &[u8],
) -> crate::admit::SignedManifest {
    crate::sign::sign(&test_key(), manifest, bytes)
}

/// Writes `bytes` to an unlinked scratch file and admits it through [`crate::admit::admit`] under [`test_trust`].
///
/// # Errors
/// Returns the loader admission refusal.
#[cfg(unix)]
pub fn admit_bytes(
    bytes: &[u8],
    manifest: &crate::admit::SignedManifest,
    expected_scope: &str,
) -> Result<crate::admit::Admitted, crate::refusal::Refusal> {
    use std::io::Write as _;
    let path = std::env::temp_dir().join(format!(
        "busbar-test-admit-{}-{}",
        std::process::id(),
        crate::stage::next_seq()
    ));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap_or_else(|e| panic!("create the scratch image {}: {e}", path.display()));
    file.write_all(bytes)
        .unwrap_or_else(|e| panic!("write the scratch image {}: {e}", path.display()));
    drop(file);
    let file = std::fs::File::open(&path)
        .unwrap_or_else(|e| panic!("open the scratch image {}: {e}", path.display()));
    let _ = std::fs::remove_file(&path);
    crate::admit::admit(
        std::os::fd::OwnedFd::from(file),
        manifest,
        &test_trust(expected_scope),
    )
}

/// Admits `bytes` on Windows through [`crate::admit::admit_bytes`] under [`test_trust`].
///
/// # Errors
/// Returns the loader admission refusal.
#[cfg(windows)]
pub fn admit_bytes(
    bytes: &[u8],
    manifest: &crate::admit::SignedManifest,
    expected_scope: &str,
) -> Result<crate::admit::Admitted, crate::refusal::Refusal> {
    crate::admit::admit_bytes(bytes, manifest, &test_trust(expected_scope))
}
