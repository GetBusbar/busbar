// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plugin tarball fetcher (`plugins.fetch`): verifies SHA-256 pins before unpack/signature checks
//! and installs atomically via a sibling temp file.

use std::{fs::OpenOptions, io::Write as _, path::Path, time::Duration};

use busbar_artifact_verifier::{sign, supported_abi, tarball};
use busbar_plugin_sdk::{codec::hex_lower, host_side::needs::NeedErr, records::Records};

use crate::egress::Reach;
use crate::image::dir::{policy_with, Plugins};
use crate::kinds::Transport;
use crate::needs::{fetch, Fetch};
use crate::tls::Outbound;

const FETCH_MAX_BYTES: u64 = 128 * 1024 * 1024;
/// The longest one tarball may take: a server that trickles never holds boot for good.
const FETCH_MAX_TIME: Duration = Duration::from_secs(600);

/// One `plugins.fetch` entry specifying a tarball URL, optional SHA-256 hex pin, and local filename.
#[derive(Clone, PartialEq, Eq)]
pub struct FetchSpec {
    pub url: String,
    pub sha256: Option<String>,
    pub filename: String,
}

impl std::fmt::Debug for FetchSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "FetchSpec {{ url: {:?}, sha256: {:?}, filename: {:?} }}",
            printable_url(&self.url),
            self.sha256,
            self.filename
        )
    }
}

/// Outcome of processing one [`FetchSpec`].
#[derive(Clone, PartialEq, Eq)]
pub enum FetchOutcome {
    Cached { filename: String },
    Fetched { filename: String },
    Warned { url: String, error: String },
}

impl std::fmt::Debug for FetchOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cached { filename } => write!(f, "Cached {{ filename: {filename:?} }}"),
            Self::Fetched { filename } => write!(f, "Fetched {{ filename: {filename:?} }}"),
            Self::Warned { url, error } => {
                let shown = printable_url(url);
                write!(f, "Warned {{ url: {shown:?}, error: {error:?} }}")
            }
        }
    }
}

/// Redacts userinfo (`user:pass@`), `?query`, and `#fragment` from `raw` before logging/errors.
pub fn printable_url(raw: &str) -> String {
    let base = raw.split(['?', '#']).next().unwrap_or(raw);
    let Some((scheme, rest)) = base.split_once("://") else {
        return base.to_owned();
    };
    let (auth, tail) = rest.find('/').map_or((rest, ""), |i| rest.split_at(i));
    let host = auth.rfind('@').map_or(auth, |i| &auth[i + 1..]);
    format!("{scheme}://{host}{tail}")
}

fn write_atomic(dir: &Path, filename: &str, bytes: &[u8]) -> Result<(), String> {
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("cannot create plugins dir '{}': {e}", dir.display()))?;
    let rnd = hex_lower(&busbar_crypto::random::<8>().unwrap_or([0u8; 8]));
    let tmp = dir.join(format!(".tmp.{rnd}"));
    let wrote = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&tmp)
        .and_then(|mut f| f.write_all(bytes).and_then(|()| f.sync_all()));
    if let Err(e) = wrote {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("cannot write plugin tarball: {e}"));
    }
    let dest = dir.join(filename);
    std::fs::rename(&tmp, &dest).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("cannot move plugin tarball into '{}': {e}", dest.display())
    })
}

impl_one! {
    /// Whether `dest` holds a copy of `new`'s plugin that `policy` trusts, at a higher version than `new`.
    fn installed_is_newer(dest: &Path, new: &sign::Manifest, policy: &sign::TrustPolicy) -> bool { std::fs::read(dest).is_ok_and(|raw| tarball::unpack(&raw).is_ok_and(|old| old.manifest.name == new.name && !sign::version_at_least(&new.version, &old.manifest.version) && sign::evaluate(&old.lib_bytes, &old.manifest, policy).is_ok())) }
}

async fn fetch_one(
    dir: &Path,
    spec: &FetchSpec,
    transport: Option<&Transport>,
    outbound: &Outbound,
    policy: &sign::TrustPolicy,
) -> Result<FetchOutcome, String> {
    let f = &spec.filename;
    if f.is_empty() || matches!(f.as_str(), "." | "..") || f.contains(['/', '\\', '\0']) {
        return Err(format!("plugins.fetch: invalid filename '{f}'"));
    }
    let safe = printable_url(&spec.url);
    let mut existing_pin_mismatch = false;
    if let Some(pin) = spec.sha256.as_deref() {
        if let Ok(bytes) = std::fs::read(dir.join(f)) {
            if hex_lower(&busbar_crypto::sha256(&bytes)).eq_ignore_ascii_case(pin) {
                return Ok(FetchOutcome::Cached { filename: f.into() });
            }
            existing_pin_mismatch = true;
        }
    }
    let miss = |why: String| {
        if existing_pin_mismatch {
            format!("plugins.fetch failed before plugins.dir was scanned: \"{f}\" does not match the pin (refused before its signature is checked); refetch failed ({safe}: {why})")
        } else {
            format!(
                "plugins.fetch failed before plugins.dir was scanned: '{safe}' (\"{f}\"): {why}"
            )
        }
    };
    let transport = transport.ok_or_else(|| miss("no linked HTTP transport".into()))?;
    let reach = if outbound.allow_private {
        Reach::Private
    } else {
        Reach::Public
    };
    let req = Fetch {
        method: "GET",
        url: &spec.url,
        headers: Records::new(&[]),
        body: &[],
        max_body: FETCH_MAX_BYTES,
        status_only: false,
        reach,
        plaintext: false,
    };
    let fetched = crate::carriers::within(FETCH_MAX_TIME, fetch(transport, outbound, req))
        .await
        .unwrap_or(Err(NeedErr::Timeout))
        .map_err(|e| miss(format!("download failed ({e:?})")))?;
    let st = fetched.status;
    if st != 200 {
        return Err(miss(if existing_pin_mismatch {
            format!("HTTP {st}")
        } else {
            format!("unexpected HTTP status {st}")
        }));
    }
    let bytes = fetched.body.as_slice();
    if let Some(pin) = spec.sha256.as_deref() {
        let got = hex_lower(&busbar_crypto::sha256(bytes));
        if !got.eq_ignore_ascii_case(pin) {
            return Err(format!(
                "plugins.fetch failed before plugins.dir was scanned: \"{f}\" does not match the pin \
                 (refused before its signature is checked): expected {pin}, got {got} (not written)"
            ));
        }
    }
    let unpacked = tarball::unpack(bytes)
        .map_err(|why| format!("plugins.fetch '{safe}': invalid plugin tarball ({why})"))?;
    sign::validate_structure(
        &unpacked.manifest,
        &unpacked.lib_bytes,
        &supported_abi,
        sign::HOST_IDENTITY,
    )
    .map_err(|why| format!("plugins.fetch '{safe}': {why} (not written)"))?;
    sign::evaluate(&unpacked.lib_bytes, &unpacked.manifest, policy)
        .map_err(|rej| format!("plugins.fetch '{safe}': {} (not written)", rej.reason))?;
    if spec.sha256.is_none() && installed_is_newer(&dir.join(f), &unpacked.manifest, policy) {
        return Err(format!("plugins.fetch '{safe}': version {} is older than the installed copy (not written); pin its sha256 to install it", unpacked.manifest.version));
    }
    write_atomic(dir, f, bytes)?;
    Ok(FetchOutcome::Fetched { filename: f.into() })
}

/// Downloads, pins, and trust/expiry-verifies tarballs into `dir` BEFORE overwriting any installed copy.
pub async fn fetch_plugins(
    dir: &Path,
    plugins: &Plugins,
    fatal_on_miss: bool,
    transport: Option<&Transport>,
    outbound: &Outbound,
) -> Result<Vec<FetchOutcome>, Vec<String>> {
    let pol =
        policy_with(plugins, &std::collections::BTreeMap::new(), 0, true).map_err(|e| vec![e])?;
    let specs = &plugins.fetch;
    let (mut outcomes, mut errors) = (Vec::with_capacity(specs.len()), Vec::new());
    for spec in specs {
        match fetch_one(dir, spec, transport, outbound, &pol).await {
            Ok(outcome) => outcomes.push(outcome),
            Err(error) if fatal_on_miss => errors.push(error),
            Err(error) => outcomes.push(FetchOutcome::Warned {
                url: printable_url(&spec.url),
                error,
            }),
        }
    }
    errors.is_empty().then_some(outcomes).ok_or(errors)
}

/// Synchronous wrapper around [`fetch_plugins`] for boot-time preflight.
pub fn fetch_plugins_sync(
    dir: &Path,
    plugins: &Plugins,
    fatal: bool,
    tx: Option<&Transport>,
    out: &Outbound,
) -> Result<Vec<FetchOutcome>, Vec<String>> {
    let run = || {
        let rt = crate::rt::current_thread()
            .map_err(|e| vec![format!("plugins.fetch runtime failed: {e}")])?;
        rt.block_on(fetch_plugins(dir, plugins, fatal, tx, out))
    };
    if tokio::runtime::Handle::try_current().is_err() {
        return run();
    }
    std::thread::scope(|s| {
        s.spawn(run)
            .join()
            .map_err(|_| vec!["plugins.fetch thread panicked".into()])?
    })
}

#[cfg(test)]
mod floor_tests {
    use super::*;
    use busbar_artifact_verifier::sign::Manifest;

    fn manifest(name: &str, version: &str, lib: &[u8]) -> Manifest {
        Manifest {
            name: name.to_owned(),
            alias: name.to_owned(),
            kind: "store".to_owned(),
            version: version.to_owned(),
            publisher: "acme".to_owned(),
            sha256: sign::sha256_hex(lib),
            ..Manifest::default()
        }
    }

    #[test]
    fn only_a_trusted_newer_copy_of_the_same_plugin_is_a_floor() {
        let policy = |allow_untrusted: bool| {
            let plugins = Plugins {
                allow_untrusted,
                ..Plugins::default()
            };
            policy_with(&plugins, &std::collections::BTreeMap::new(), 0, true).expect("a policy")
        };
        let dir = std::env::temp_dir().join(format!("busbar-fetch-floor-{}", std::process::id()));
        let lib = b"library bytes";
        let installed = manifest("acme-store", "2.0.0", lib);
        let tar = tarball::package(&installed, "lib.so", lib).expect("package");
        write_atomic(&dir, "acme.tar.gz", &tar).expect("install");
        let dest = dir.join("acme.tar.gz");
        let newer = |name: &str, version: &str, trusted: bool| {
            installed_is_newer(&dest, &manifest(name, version, lib), &policy(trusted))
        };
        assert!(newer("acme-store", "1.9.0", true), "a downgrade");
        assert!(!newer("acme-store", "2.0.0", true), "the same version");
        assert!(!newer("acme-store", "2.1.0", true), "an upgrade");
        assert!(!newer("acme-other", "1.9.0", true), "another plugin");
        assert!(!newer("acme-store", "1.9.0", false), "an untrusted copy");
        std::fs::remove_dir_all(&dir).expect("clean up");
        assert!(!newer("acme-store", "1.9.0", true), "nothing installed");
    }
}
