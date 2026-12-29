// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Runtime config write-back for settled store settings and lifted-secret envelope constants.
//! One-time 1.5.5 -> 1.6.0 migration and rollback live in the standalone `busbar-migrate` binary.

use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::load::DocExt as _;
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

/// `<file><suffix>` beside `file`.
#[must_use]
pub fn sibling(file: &Path, suffix: &str) -> PathBuf {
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

/// `bytes` written beside `target` with `like`'s mode and owner (its group's bits only when the group was kept), fsynced; its path.
pub fn create_like(like: &Path, target: &Path, bytes: &[u8]) -> Result<PathBuf, Refusal> {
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
            let own = |uid| std::os::unix::fs::fchown(&file, uid, Some(source.gid()));
            let _ = own(Some(source.uid())).or_else(|_| own(None));
            let mode = source.permissions().mode() & 0o7777;
            let mode = kept_mode(mode, source.gid(), file.metadata()?.gid());
            file.set_permissions(fs::Permissions::from_mode(mode))?;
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

/// Fsyncs the directory `path` sits in.
pub fn sync_parent(path: &Path) -> Result<(), Refusal> {
    #[cfg(unix)]
    File::open(directory(path))
        .and_then(|dir| dir.sync_all())
        .map_err(|error| {
            let path = path.display();
            fatal(format!("CONFIG: {path} was replaced, but its directory could not be fsynced: {error}; the new contents may not survive a crash"))
        })?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Renames `fresh` over `target`, then fsyncs the directory.
pub fn replace(fresh: &Path, target: &Path) -> Result<(), Refusal> {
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

/// What writing a store's settled settings back came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WriteBack {
    /// The file already states them (or has no `store:` block to state them in).
    Unchanged,
    /// The file's new text.
    Written(String),
    /// They were not written, and why: the store settles them again at the next boot.
    Skipped(&'static str),
}

impl_one! {
    /// Each `${VAR}` scalar of `raw` with what it was `read` as (the same tree, interpolated).
    fn template_slots<'v>(raw: &'v Value, read: &'v Value, out: &mut Vec<(&'v str, &'v Value)>) { if let Some(text) = raw.as_str().filter(|t| t.contains("${")) { out.push((text, read)); } for (raw, read) in raw.items().iter().zip(read.items()) { template_slots(raw, read, out); } for ((rk, rv), (k, v)) in raw.pairs().iter().zip(read.pairs()) { template_slots(rk, k, out); template_slots(rv, v, out); } }
    /// Whether every `${VAR}` of the rewritten document `new` (as JSON: `text`) reads as it did in `raw` (interpolated: `interp`). JSON quotes each one, so an unquoted `false` would become text and a backslash an escape.
    fn reads_alike(raw: &Value, interp: &str, new: &Value, text: &str) -> bool { let now = crate::load::interpolate(text).and_then(|(text, _)| crate::load::document(&text)); let (Ok(was), Ok(now)) = (crate::load::document(interp), now) else { return false; }; let (mut old, mut slots) = (Vec::new(), Vec::new()); template_slots(raw, &was, &mut old); template_slots(new, &now, &mut slots); slots.iter().all(|(slot, read)| old.iter().all(|(s, r)| s != slot || yaml::same_tree(r, read))) }
    /// Puts `existing`'s `${VAR}` text back over its resolved values in `settled`; a templated value whose new shape no longer lines up is kept whole, so no resolved secret is written.
    fn keep_template_slots(existing: &Value, settled: &mut Value) { if let (Some(old), Some(new)) = (existing.as_mapping(), settled.as_mapping_mut()) { for (k, new) in new.iter_mut() { if let Some((_, old)) = old.iter().find(|(ok, _)| ok == k) { keep_template_slots(old, new); } } return; }; if let (Some(old), Some(new)) = (existing.as_sequence(), settled.as_sequence_mut()) { if old.len() == new.len() { for (old, new) in old.iter().zip(new.iter_mut()) { keep_template_slots(old, new); } return; } } let mut slots = Vec::new(); template_slots(existing, existing, &mut slots); if !slots.is_empty() { *settled = existing.clone(); } }
    /// Whether `settled` still states what a `${VAR}` of `existing` (raw; read as in `interp`) resolves to: its whole value, or a variable's own of 8 characters or more.
    fn writes_resolved(existing: &Value, interp: &str, settled: &Value) -> bool { let was = crate::load::document(interp).ok(); let Some(was) = was.as_ref().and_then(|doc| doc.path("store", "settings")) else { return false; }; let (mut slots, mut read) = (Vec::new(), Vec::new()); template_slots(existing, was, &mut slots); for (slot, value) in slots { read.extend(value.as_str().map(|v| (v.to_owned(), true))); let names = slot.split("${").skip(1).filter_map(|rest| rest.split_once('}')); read.extend(names.filter_map(|(name, _)| std::env::var(name).ok()).filter(|v| v.len() >= 8).map(|v| (v, false))); } states(settled, &read) }
    /// Whether a text of `value` is one of `read` (`true`), or holds one (`false`).
    fn states(value: &Value, read: &[(String, bool)]) -> bool { value.as_str().is_some_and(|text| read.iter().any(|(v, whole)| !v.is_empty() && (text == v || (!whole && text.contains(v.as_str()))))) || value.items().iter().any(|v| states(v, read)) || value.pairs().iter().any(|(k, v)| states(k, read) || states(v, read)) }
    /// The mode the replacement takes: `mode`, less the group's bits when the file could not keep its group.
    #[cfg(unix)]
    fn kept_mode(mode: u32, source_gid: u32, got_gid: u32) -> u32 { if source_gid == got_gid { mode } else { mode & !0o070 } }
    /// Writes a store plugin's settled/migrated settings bag (`tag::CONFIG`) back to `config_path` under the config directory lock, preserving permissions and `${VAR}` slots.
    pub fn write_back_store_settings(config_path: &Path, settled_json: &[u8], expected_settled_source: Option<&str>) -> Result<WriteBack, Refusal> {
        let settled_val = std::str::from_utf8(settled_json).ok().and_then(|text| yaml::from_str::<Value>(text).ok());
        let Some(mut settled_val) = settled_val.filter(Value::is_mapping) else { return Ok(WriteBack::Skipped("the store's settled settings are not a mapping")); };
        let meta = fs::symlink_metadata(config_path).map_err(|e| io_refusal(config_path, "cannot stat", &e))?;
        if meta.file_type().is_symlink() { return Err(fatal(format!("CONFIG: {} is a symlink; refusing to replace it with settled store settings", config_path.display()))); }
        let _guard = lock(config_path)?;
        let raw = fs::read_to_string(config_path).map_err(|e| io_refusal(config_path, "cannot read", &e))?;
        let (interp, _) = crate::load::interpolate(&raw)?;
        if let Some(exp) = expected_settled_source {
            if !crate::load::same_tree(&interp, exp) { return Err(fatal(format!("CONFIG: {} changed concurrently before store settings write-back; retry", config_path.display()))); }
        }
        let Ok(mut doc) = yaml::from_str::<Value>(&raw) else { return Ok(WriteBack::Skipped("the file as written, before its variables are read, is not YAML")); };
        let before = doc.clone();
        let Some(store_map) = doc.as_mapping_mut().and_then(|m| m.iter_mut().find(|(k, _)| k.as_str() == Some("store")).map(|(_, v)| v)).and_then(Value::as_mapping_mut) else { return Ok(WriteBack::Unchanged); };
        if let Some((_, cur)) = store_map.iter().find(|(k, _)| k.as_str() == Some("settings")) {
            keep_template_slots(cur, &mut settled_val);
            if writes_resolved(cur, &interp, &settled_val) { return Ok(WriteBack::Skipped("the store moved a `${VAR}` setting to another key, and its resolved value is never written to the file")); }
            let (mut cur_json, mut new_json) = (String::new(), String::new());
            crate::load::json(cur, &mut cur_json);
            crate::load::json(&settled_val, &mut new_json);
            if cur_json == new_json { return Ok(WriteBack::Unchanged); }
        }
        if let Some((_, cur)) = store_map.iter_mut().find(|(k, _)| k.as_str() == Some("settings")) { *cur = settled_val; } else { store_map.push((Value::Text("settings".into()), settled_val)); }
        let mut out = String::new();
        crate::load::json(&doc, &mut out);
        out.push('\n');
        if !reads_alike(&before, &interp, &doc, &out) { return Ok(WriteBack::Skipped("the rewritten file would not read back as the one it replaces")); }
        let fresh = create_like(config_path, config_path, out.as_bytes())?;
        replace(&fresh, config_path).map(|()| WriteBack::Written(out))
    }
}

#[cfg(all(test, unix))]
mod mode_tests {
    #[test]
    fn a_file_that_lost_its_group_loses_the_groups_bits() {
        assert_eq!(super::kept_mode(0o640, 20, 20), 0o640);
        assert_eq!(super::kept_mode(0o640, 20, 0), 0o600);
        assert_eq!(super::kept_mode(0o664, 20, 0), 0o604);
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
