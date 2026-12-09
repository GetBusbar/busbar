// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A scratch config directory per test, removed on drop.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);

pub(crate) struct Scratch {
    dir: PathBuf,
}

impl Scratch {
    pub(crate) fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "busbar-migrate-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        Self { dir }
    }

    pub(crate) fn dir(&self) -> &Path {
        &self.dir
    }

    /// Write `config.yaml` with `text` and return its path.
    pub(crate) fn config(&self, text: &str) -> PathBuf {
        let path = self.dir.join("config.yaml");
        std::fs::write(&path, text).expect("write config.yaml");
        path
    }

    /// Write `name` (a path relative to the directory, `/`-separated, parents created) with
    /// `text`; its path, joined one component at a time so it is spelled with the platform's
    /// separator (Windows: `\`, as the paths the migration resolves are).
    pub(crate) fn file(&self, name: &str, text: &str) -> PathBuf {
        let path = name
            .split('/')
            .fold(self.dir.clone(), |path, part| path.join(part));
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("parent dir");
        }
        std::fs::write(&path, text).expect("write file");
        path
    }

    /// Whether this test process runs as root (a file it creates is owned by uid 0): mode bits
    /// do not stop root, so a mode-0444 leg asserts only when this is false. Unix only: Windows
    /// has no mode bits or numeric owner, so no test there has a mode leg.
    #[cfg(unix)]
    pub(crate) fn as_root(&self) -> bool {
        use std::os::unix::fs::MetadataExt;
        let probe = self.dir.join(".uid-probe");
        std::fs::write(&probe, "").expect("uid probe");
        let uid = std::fs::metadata(&probe).expect("uid probe").uid();
        std::fs::remove_file(&probe).expect("uid probe");
        uid == 0
    }

    /// Every file name in the directory, sorted.
    pub(crate) fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(&self.dir)
            .expect("read scratch dir")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Scratch {
    /// Write `config.yaml` with `text`, and the `providers.yaml` beside it that 1.5.5 required (an
    /// empty catalog) unless one is there; return config.yaml's path.
    pub(crate) fn deployment(&self, text: &str) -> PathBuf {
        let catalog = self.dir.join("providers.yaml");
        if !catalog.exists() {
            std::fs::write(&catalog, "{}\n").expect("write providers.yaml");
        }
        self.config(text)
    }
}

/// The catalog keys the tests' 1.6.0 reads.
pub(crate) const CATALOG_KEYS: [&str; 6] = [
    "protocol", "base_url", "auth", "api_key", "models", "headers",
];

/// An environment with nothing set.
#[path = "../../tests/support/recovery.rs"]
mod recovery;
pub(crate) use recovery::key as recovery_key;

pub(crate) fn recovered(backup: impl AsRef<Path>) -> String {
    crate::files::original(backup.as_ref(), &recovery_key())
        .expect("authenticated rollback")
        .as_str()
        .to_owned()
}

pub(crate) fn no_env(_: &str) -> Option<String> {
    None
}

/// The boot's facts in a test: no open unit, [`CATALOG_KEYS`], nothing set in the environment.
pub(crate) fn facts() -> crate::Facts {
    crate::Facts {
        open_units: Vec::new(),
        catalog_keys: CATALOG_KEYS.iter().map(|key| (*key).to_owned()).collect(),
        env: no_env,
        recovery_key_file: Some(recovery_key()),
        providers_env: "BUSBAR_PROVIDERS",
        cwd: std::env::temp_dir(),
        ephemeral_stores: None,
        // What the plane that owned 1.5.5's member sets declares (test data, as the boot hands it in):
        // its grant (root term, scope kind) and its 1.5.5 routed entries. It moves nothing.
        moves: crate::Moves {
            reach: Some(crate::LegacyReach {
                term: "pools".to_owned(),
                kind: "pool".to_owned(),
                routed: vec![vec!["models".to_owned()]],
            }),
            ..crate::Moves::default()
        },
        operator: crate::Operator {
            names: |_| false,
            digest: |_| Err("no secret source resolves in this test".to_owned()),
        },
        // The distribution's installed exporter roles, as the root hands them in.
        exporter_roles: crate::ExporterRoles {
            metrics: "prometheus".to_owned(),
            traces: "otlp".to_owned(),
        },
        resolver: crate::Resolver::new(answers),
    }
}

/// The name service in a test, never real DNS: two private names, a public one, one answered with cloud
/// metadata; every other name has no answer.
pub(crate) fn answers(name: &str) -> Vec<std::net::IpAddr> {
    let address = match name {
        "ollama.internal" => [10, 0, 0, 9],
        "idp.corp.internal" => [10, 1, 2, 3],
        "public.example" => [93, 184, 216, 34],
        "meta.example" => [169, 254, 169, 254],
        _ => return Vec::new(),
    };
    vec![std::net::IpAddr::from(address)]
}

/// The data listener's plaintext acceptance the upgrade writes for a 1.5.5 config that served it to the
/// network without TLS (UD-22; `listen` absent is 1.5.5's default, 0.0.0.0:8080), as the writer emits it.
pub(crate) const CARRIED_LISTEN: &str = "listen_insecure_transport:\n  accept:\n  - plaintext\n  \
     reason: served without TLS by 1.5.5, carried by the 1.6.0 upgrade\n";

/// The `auth:` block the upgrade writes, at its schema position, into a 1.5.5 config that has none
/// (MIG-155-SHAPES, owner 20 Nov: old settings are migrated, never refused; docs/migration-1.6.md):
/// the explicit open chain 1.5.5 served and the binding that keeps its reach (every pool), as the
/// writer emits it.
pub(crate) const OPEN_CHAIN_1_5_5: &str = "auth:\n  chain:\n  - anonymous\n  role_bindings:\n    \
     anonymous:\n      \"*\":\n        allowed_pools:\n        - \"*\"\n";

/// The report lines the 1.5.5 -> 1 step's passes write beside [`OPEN_CHAIN_1_5_5`], in order: the
/// loud BUSBAR-8014 line, the added binding, and its BUSBAR-3408 audit line.
pub(crate) const OPEN_CHAIN_LINES: [&str; 3] = [
    "BUSBAR-8014: no `auth:` block: 1.5.5 ran this config as an open relay, so the upgrade wrote \
     `auth: { chain: [anonymous] }` and a `role_bindings.anonymous` binding granting every item, \
     which keeps serving callers that present no credential exactly as 1.5.5 did. Anyone who can \
     reach the listener can spend the configured provider credentials: add `auth: { chain: \
     [anonymous] }` explicitly to serve callers that present no credential, naming under \
     `auth.role_bindings.anonymous` what such a caller may reach (each role an `allowed_<root \
     term>` grant; `[]` for none), or configure a chain (`auth: { chain: [keys] }` with virtual \
     keys minted through the admin API)",
    "auth.role_bindings.anonymous.\"*\": added a binding granting every item (no group, no \
     budget). 1.5.5 admitted every principal it identifies with no grant; 1.6.0 refuses such a \
     principal (401) unless a binding grants it, and a binding that names no grant reaches \
     nothing, so this binding keeps 1.5.5's access",
    "BUSBAR-3408: auth.role_bindings.anonymous.\"*\" was written by the migration to keep 1.5.5's \
     access: every principal it identifies is admitted on every pool with no budget, as 1.5.5 \
     admitted them. Tighten it (allowed_pools, a group with limits) or remove it to refuse them. \
     See https://getbusbar.com/docs/1.6/errors/BUSBAR-3408",
];

/// A strict parse that accepts every document.
pub(crate) fn accept(_: &str, _: Option<&str>) -> Result<(), String> {
    Ok(())
}
