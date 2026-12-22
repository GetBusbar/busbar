// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Runtime config write-back for settled store settings and lifted-secret envelope constants.
//! One-time 1.5.5 -> 1.6.0 migration and rollback live in the standalone `busbar-migrate` binary.

use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use busbar_host::errors::Refusal;
use busbar_plugin_sdk::yaml::{self, prelude::*};

const BOOT_FATAL: u16 = 9007;

/// The variable naming the external 32-byte recovery key that lifted credentials are sealed under.
pub const RECOVERY_KEY_ENV: &str = "BUSBAR_MIGRATION_RECOVERY_KEY_FILE";

/// Envelope context metadata for a lifted credential sealed by `busbar-migrate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Archive {
    pub marker: &'static [u8],
    pub kind: &'static str,
    pub key_id: &'static str,
    pub limit: u64,
}

/// A credential lifted from 1.5.5 config (`busbar-lift-v1:v1:aead:...`, mode 0600).
pub const LIFTED: Archive = Archive {
    marker: b"busbar-lift-v1:",
    kind: "lifted-credential-v1",
    key_id: "lifted-slot",
    limit: 16 * 1024 * 1024,
};

/// A refused config I/O error (`BUSBAR-9007`).
#[must_use]
pub fn fatal(text: String) -> Refusal {
    Refusal::new(BOOT_FATAL, text)
}

/// Refusal of a file step: `CONFIG: <what> <path>: <error>; nothing was written`.
#[must_use]
pub fn io_refusal(path: &Path, what: &str, error: &std::io::Error) -> Refusal {
    let path = path.display();
    let why = format!("CONFIG: {what} {path}: {error}; nothing was written");
    fatal(why)
}

fn sibling(file: &Path, suffix: &str) -> PathBuf {
    let mut name = file.file_name().unwrap_or_default().to_os_string();
    name.push(suffix);
    file.with_file_name(name)
}

/// The directory `file` sits in (`.` for a bare name).
#[must_use]
pub fn directory(file: &Path) -> PathBuf {
    match file.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

fn create_like(like: &Path, target: &Path, bytes: &[u8]) -> Result<PathBuf, Refusal> {
    let fresh = sibling(target, &format!(".busbar-new.{}", std::process::id()));
    let _ = fs::remove_file(&fresh);
    let written = (|| -> std::io::Result<Option<(u32, u32)>> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = options.open(&fresh)?;
        #[cfg(unix)]
        {
            let source = fs::metadata(like)?;
            let mode = source.permissions().mode() & 0o7777;
            file.set_permissions(fs::Permissions::from_mode(mode))?;
            let _ = std::os::unix::fs::fchown(&file, Some(source.uid()), Some(source.gid()));
            let set = file.metadata()?.permissions().mode() & 0o7777;
            if set != mode {
                return Ok(Some((mode, set)));
            }
        }
        #[cfg(not(unix))]
        let _ = like;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(None)
    })();
    match written {
        Ok(None) => Ok(fresh),
        Ok(Some((mode, set))) => {
            let _ = fs::remove_file(&fresh);
            Err(fatal(format!(
                "CONFIG: {} did not take the mode {mode:o} of {} (it has {set:o}); nothing was renamed",
                fresh.display(),
                like.display()
            )))
        }
        Err(error) => {
            let _ = fs::remove_file(&fresh);
            Err(io_refusal(&fresh, "cannot write", &error))
        }
    }
}

fn sync_parent(path: &Path) -> Result<(), Refusal> {
    #[cfg(unix)]
    File::open(directory(path))
        .and_then(|dir| dir.sync_all())
        .map_err(|error| io_refusal(path, "cannot fsync the directory of", &error))?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn replace(fresh: &Path, target: &Path) -> Result<(), Refusal> {
    if let Err(error) = fs::rename(fresh, target) {
        let _ = fs::remove_file(fresh);
        return Err(io_refusal(target, "cannot replace", &error));
    }
    sync_parent(target)
}

fn lock(config: &Path) -> Result<File, Refusal> {
    let path = sibling(config, ".busbar-lock");
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    options.mode(0o600);
    let file = options.open(&path).map_err(|error| {
        fatal(format!(
            "CONFIG: cannot open config lock {}: {error}; nothing was written",
            path.display()
        ))
    })?;
    let started = std::time::Instant::now();
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(fs::TryLockError::WouldBlock)
                if started.elapsed() < std::time::Duration::from_secs(120) =>
            {
                std::thread::sleep(std::time::Duration::from_millis(250));
            }
            Err(fs::TryLockError::WouldBlock) => {
                return Err(fatal(format!(
                    "CONFIG: another busbar is updating this config directory ({}); nothing was written",
                    path.display()
                )));
            }
            Err(fs::TryLockError::Error(error)) => {
                return Err(fatal(format!(
                    "CONFIG: cannot lock {} ({error}); nothing was written",
                    path.display()
                )));
            }
        }
    }
}

impl_one! {
    fn keep_template_slots(existing: &Value, settled: &mut Value) { let (Some(old_map), Some(new_map)) = (existing.as_mapping(), settled.as_mapping_mut()) else { return; }; for (k, new_val) in new_map.iter_mut() { let Some((_, old_val)) = old_map.iter().find(|(ok, _)| ok == k) else { continue; }; if old_val.as_str().is_some_and(|t| t.contains("${")) { *new_val = old_val.clone(); continue; } keep_template_slots(old_val, new_val); } }
    /// Writes a store plugin's settled/migrated settings bag (`tag::CONFIG`) back to `config_path` under the config directory lock, preserving permissions and `${VAR}` slots.
    pub fn write_back_store_settings(config_path: &Path, settled_json: &[u8], expected_settled_source: Option<&str>) -> Result<Option<String>, Refusal> {
        let Ok(settled_text) = std::str::from_utf8(settled_json) else { return Ok(None); };
        let Ok(mut settled_val) = yaml::from_str::<Value>(settled_text) else { return Ok(None); };
        if !settled_val.is_mapping() { return Ok(None); }
        let meta = fs::symlink_metadata(config_path).map_err(|e| io_refusal(config_path, "cannot stat", &e))?;
        if meta.file_type().is_symlink() { return Err(fatal(format!("CONFIG: {} is a symlink; refusing to replace it with settled store settings", config_path.display()))); }
        let _guard = lock(config_path)?;
        let raw = fs::read_to_string(config_path).map_err(|e| io_refusal(config_path, "cannot read", &e))?;
        if let Some(exp) = expected_settled_source {
            let (interp, _) = crate::load::interpolate(&raw)?;
            if !crate::load::same_tree(&interp, exp) { return Err(fatal(format!("CONFIG: {} changed concurrently before store settings write-back; retry", config_path.display()))); }
        }
        let Ok(mut doc) = yaml::from_str::<Value>(&raw) else { return Ok(None); };
        let Some(store_map) = doc.as_mapping_mut().and_then(|m| m.iter_mut().find(|(k, _)| k.as_str() == Some("store")).map(|(_, v)| v)).and_then(Value::as_mapping_mut) else { return Ok(None); };
        if let Some((_, cur)) = store_map.iter().find(|(k, _)| k.as_str() == Some("settings")) {
            keep_template_slots(cur, &mut settled_val);
            let (mut cur_json, mut new_json) = (String::new(), String::new());
            crate::load::json(cur, &mut cur_json);
            crate::load::json(&settled_val, &mut new_json);
            if cur_json == new_json { return Ok(None); }
        }
        if let Some((_, cur)) = store_map.iter_mut().find(|(k, _)| k.as_str() == Some("settings")) { *cur = settled_val; } else { store_map.push((Value::Text("settings".into()), settled_val)); }
        let mut out = String::new();
        crate::load::json(&doc, &mut out);
        out.push('\n');
        let fresh = create_like(config_path, config_path, out.as_bytes())?;
        replace(&fresh, config_path).map(|()| Some(out))
    }
}

#[cfg(test)]
mod fix1_red_tests {
    use super::*;

    /// The config file's text after `settled` is written back over `config`.
    fn written_back(name: &str, config: &str, settled: &str) -> String {
        let dir = std::env::temp_dir().join(format!("busbar-fix1-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create the directory");
        let path = dir.join("config.yaml");
        fs::write(&path, config).expect("write the config");
        write_back_store_settings(&path, settled.as_bytes(), None).expect("writes back");
        let after = fs::read_to_string(&path).expect("read the config");
        let _ = fs::remove_dir_all(&dir);
        after
    }

    #[test]
    fn fix1_a_template_in_a_list_is_never_written_resolved() {
        std::env::set_var("FIX1_STAMP_TOKEN", "resolved-secret");
        let same = written_back(
            "list",
            "store:\n  module: kv\n  settings:\n    nodes: [{url: u, token: \"${FIX1_STAMP_TOKEN}\"}]\n    ttl: 1\n",
            r#"{"nodes":[{"url":"u","token":"resolved-secret"}],"ttl":2}"#,
        );
        assert!(!same.contains("resolved-secret"), "{same}");
        assert!(same.contains("${FIX1_STAMP_TOKEN}"), "{same}");
        assert!(same.contains(r#""ttl":2"#), "{same}");
        let longer = written_back(
            "longer",
            "store:\n  module: kv\n  settings:\n    tokens: [\"${FIX1_STAMP_TOKEN}\"]\n    ttl: 1\n",
            r#"{"tokens":["added","resolved-secret"],"ttl":2}"#,
        );
        assert!(!longer.contains("resolved-secret"), "{longer}");
        assert!(longer.contains("${FIX1_STAMP_TOKEN}"), "{longer}");
    }

    #[test]
    fn fix1_a_write_back_keeps_what_an_unquoted_template_reads_as() {
        std::env::set_var("FIX1_STAMP_FLAG", "false");
        let after = written_back(
            "flag",
            "store:\n  module: kv\n  settings:\n    verify: ${FIX1_STAMP_FLAG}\n    ttl: 1\n",
            r#"{"verify":false,"ttl":2}"#,
        );
        let (text, _) = crate::load::interpolate(&after).expect("interpolates");
        let doc = crate::load::document(&text).expect("a mapping");
        let settings = doc.get("store").and_then(|store| store.get("settings"));
        let verify = settings.and_then(|settings| settings.get("verify"));
        assert_eq!(verify, Some(&Value::Bool(false)), "{after}");
    }

    #[cfg(unix)]
    #[test]
    fn fix1_a_directory_fsync_failure_does_not_say_nothing_was_written() {
        let path = std::env::temp_dir().join("busbar-fix1-no-such-directory/config.yaml");
        let refused = sync_parent(&path).expect_err("no such directory");
        assert!(
            !refused.text.contains("nothing was written"),
            "{}",
            refused.text
        );
    }
}
