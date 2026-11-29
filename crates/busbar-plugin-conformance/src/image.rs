// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Admission of the image under test through the engine's own loader (`busbar_plugin_loader::admit::admit`):
//! the stamp scan, the compatibility check (core and kind fingerprints, contract numbers, kind revision), the
//! manifest match, staging, `dlopen`, the header bounds checks and `former_names`. Trust is core-private policy,
//! so the runner states it itself: it signs a manifest for exactly these bytes with a key it makes for this run
//! and discards, and trusts that key for this image's name only ("trust this image"). Nothing else is waived.

use busbar_plugin_loader::admit::{Admitted, SignedManifest, TrustConfig};
use busbar_plugin_loader::refusal::Refusal;
use busbar_plugin_loader::sign;

/// The publisher the run's manifest names; only the run's own trust policy knows it.
pub const PUBLISHER: &str = "busbar-plugin-conformance";

/// The stamp facts of an image, read before anything is opened.
pub struct Stamped {
    pub name: String,
    pub version: String,
    pub kind: String,
    pub kind_abi: u32,
}

/// Why the image did not admit.
pub enum Refused {
    /// The file could not be read.
    Read(String),
    /// The run's key could not be made.
    Key(String),
    /// The loader refused the image.
    Loader(Refusal),
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refused::Read(e) => write!(f, "the image cannot be read: {e}"),
            Refused::Key(e) => write!(f, "the run's signing key cannot be made: {e}"),
            Refused::Loader(r) => write!(f, "the loader refused the image: {r}"),
        }
    }
}

/// The stamp the image carries (the loader's own scan).
///
/// # Errors
/// The loader's stamp refusal (no stamp, more than one, a malformed one).
pub fn stamped(bytes: &[u8]) -> Result<Stamped, Refused> {
    let stamp =
        busbar_plugin_loader::scan::stamp(bytes).map_err(|e| Refused::Loader(e.refusal()))?;
    let kind = busbar_plugin_sdk::types::KindCode::from_raw(stamp.kind)
        .map_or("", busbar_plugin_loader::admit::kind_word);
    Ok(Stamped {
        name: busbar_plugin_loader::scan::text(&stamp.name).to_owned(),
        version: busbar_plugin_loader::scan::text(&stamp.version).to_owned(),
        kind: kind.to_owned(),
        kind_abi: stamp.kind_abi,
    })
}

/// Admit the image at `path` through the loader's `admit`, trusted as this image only. `former_names` are the
/// header's words the cases file states.
///
/// # Errors
/// What [`Refused`] names.
pub fn admit(path: &std::path::Path, former_names: &[String]) -> Result<Admitted, Refused> {
    let bytes =
        std::fs::read(path).map_err(|e| Refused::Read(format!("{}: {e}", path.display())))?;
    let stamped = stamped(&bytes)?;
    let seed =
        busbar_contract::crypto::random::<32>().map_err(|e| Refused::Key(format!("{e:?}")))?;
    let key = sign::SigningKey::try_from_seed(&seed).map_err(|e| Refused::Key(format!("{e:?}")))?;
    let manifest = manifest(&key, &bytes, &stamped, former_names);
    let trust = trust(&key, &stamped.name);
    let file =
        std::fs::File::open(path).map_err(|e| Refused::Read(format!("{}: {e}", path.display())))?;
    busbar_plugin_loader::admit::admit(std::os::fd::OwnedFd::from(file), &manifest, &trust)
        .map_err(Refused::Loader)
}

/// The manifest a pack would sign for `bytes`: name, version, kind and ABI from the image's own stamp, the
/// header's `former_names`, signed by the run's key.
fn manifest(
    key: &sign::SigningKey,
    bytes: &[u8],
    stamped: &Stamped,
    former_names: &[String],
) -> SignedManifest {
    // A native manifest's former names hold its alias exactly once: the alias is the header's first word.
    let alias = former_names
        .first()
        .cloned()
        .unwrap_or_else(|| stamped.name.clone());
    let manifest = sign::Manifest {
        alias,
        name: stamped.name.clone(),
        kind: stamped.kind.clone(),
        version: stamped.version.clone(),
        publisher: PUBLISHER.to_owned(),
        abi_version: stamped.kind_abi,
        former_names: former_names.to_vec(),
        ..sign::Manifest::default()
    };
    sign::sign(key, manifest, bytes)
}

/// A trust policy that trusts the run's key, under [`PUBLISHER`], for `name` only.
fn trust(key: &sign::SigningKey, name: &str) -> TrustConfig {
    let mut trust = sign::TrustPolicy::default();
    trust.publishers.insert(
        PUBLISHER.to_owned(),
        sign::PublisherTrust {
            plugins: [name.to_owned()].into_iter().collect(),
            keys: vec![sign::PublisherKey {
                key: key.verifying_key(),
                revoked: false,
            }],
        },
    );
    trust
}
