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

    /// Write `name` (a path relative to the directory, parents created) with `text`; its path.
    pub(crate) fn file(&self, name: &str, text: &str) -> PathBuf {
        let path = self.dir.join(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("parent dir");
        }
        std::fs::write(&path, text).expect("write file");
        path
    }

    /// Whether this test process runs as root (a file it creates is owned by uid 0): mode bits
    /// do not stop root, so a mode-0444 leg asserts only when this is false.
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
pub(crate) fn no_env(_: &str) -> Option<String> {
    None
}

/// The boot's facts in a test: no open unit, [`CATALOG_KEYS`], nothing set in the environment.
pub(crate) fn facts() -> crate::Facts {
    crate::Facts {
        open_units: Vec::new(),
        catalog_keys: CATALOG_KEYS.iter().map(|key| (*key).to_owned()).collect(),
        env: no_env,
        providers_env: "BUSBAR_PROVIDERS",
        cwd: std::env::temp_dir(),
        ephemeral_stores: None,
        moves: crate::Moves::default(),
        operator: crate::Operator {
            names: |_| false,
            digest: |_| Err("no secret source resolves in this test".to_owned()),
        },
    }
}

/// The data listener's plaintext acceptance the upgrade writes for a 1.5.5 config that served it to the
/// network without TLS (UD-22; `listen` absent is 1.5.5's default, 0.0.0.0:8080), as the writer emits it.
pub(crate) const CARRIED_LISTEN: &str = "listen_insecure_transport:\n  accept:\n  - plaintext\n  \
     reason: served without TLS by 1.5.5, carried by the 1.6.0 upgrade\n";

/// The `auth:` block the upgrade appends to a 1.5.5 config that has none (MIG-155-SHAPES, owner 20
/// Nov: old settings are migrated, never refused; docs/migration-1.6.md): the explicit open chain
/// 1.5.5 served and the binding that keeps its reach (every pool), as the writer emits it.
pub(crate) const OPEN_CHAIN_1_5_5: &str = "auth:\n  chain:\n  - anonymous\n  role_bindings:\n    \
     anonymous:\n      \"*\":\n        allowed_pools:\n        - \"*\"\n";

/// A strict parse that accepts every document.
pub(crate) fn accept(_: &str, _: Option<&str>) -> Result<(), String> {
    Ok(())
}
