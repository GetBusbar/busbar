// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Bind the selected historical overlay to the original config, including an environment-selected
//! path. Only the explicit restore operation publishes decrypted bytes.

use super::{
    io_refusal, sibling, sync_parent, At, Read, State, BACKUP_SUFFIX, FOLDING_SUFFIX, MARKER,
    MARKER_TEXT,
};
use crate::files::{self, Archive};
use crate::Refusal;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

const INDEX_SUFFIX: &str = ".1.5.5.overlay-index";
const GUARD_SUFFIX: &str = ".busbar-restoring-overlay";

fn invalid() -> Refusal {
    Refusal::Config(
        "the authenticated overlay rollback record does not match this deployment".into(),
    )
}

fn config_id(source: &[u8]) -> String {
    busbar_contract::crypto::sha256(source)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub(super) struct Created {
    archive: bool,
    index: bool,
}

impl Created {
    /// A live 1.5.5 won the move. Only retire files this attempt created, after authenticating them.
    pub(super) fn abandon(&self, config: &Path, read: &Read, key: &Path) -> Result<(), Refusal> {
        let archive = sibling(&read.selected.path, BACKUP_SUFFIX);
        let index = sibling(config, INDEX_SUFFIX);
        if self.archive {
            let saved = Archive::Overlay.open(&archive, key)?;
            if Some(saved.as_bytes()) != read.bytes() {
                return Err(invalid());
            }
            fs::remove_file(&archive)
                .map_err(|e| io_refusal(&archive, "cannot retire the superseded backup", &e))?;
            sync_parent(&archive)?;
        }
        if self.index {
            Archive::OverlayIndex.open(&index, key)?;
            fs::remove_file(&index)
                .map_err(|e| io_refusal(&index, "cannot retire the superseded index", &e))?;
            sync_parent(&index)?;
        }
        Ok(())
    }
}

/// Publish the authenticated data before 5c moves a historical file or installs its guard.
pub(super) fn prepare(
    config: &Path,
    source: &[u8],
    read: &Read,
    key: &Path,
) -> Result<Created, Refusal> {
    let path = &read.selected.path;
    let backup = sibling(path, BACKUP_SUFFIX);
    let index_path = sibling(config, INDEX_SUFFIX);
    let created = Created {
        archive: read.bytes().is_some() && metadata(&backup)?.is_none(),
        index: metadata(&index_path)?.is_none(),
    };
    match &read.state {
        State::NotWritable => {
            return Ok(Created {
                archive: false,
                index: false,
            })
        }
        State::Absent { .. } => {}
        State::Fold { bytes, at } => {
            let original = match at {
                At::Overlay(_) => path.clone(),
                At::Folding => sibling(path, FOLDING_SUFFIX),
                At::Backup => backup.clone(),
            };
            Archive::Overlay.keep(&original, &backup, bytes, key)?;
        }
    };
    let index = index_text(source, read)?;
    Archive::OverlayIndex.keep(config, &index_path, index.as_bytes(), key)?;
    Ok(created)
}

fn index_text(source: &[u8], read: &Read) -> Result<String, Refusal> {
    let locator = read.selected.path.to_str().ok_or_else(invalid)?;
    let present = if read.bytes().is_some() {
        "present"
    } else {
        "absent"
    };
    let digest = read.bytes().map_or_else(|| "-".into(), config_id);
    Ok(format!(
        "{}\n{present}\n{digest}\n{locator}",
        config_id(source)
    ))
}

pub(super) fn check(
    config: &Path,
    original: &[u8],
    read: &Read,
    key: Option<&Path>,
) -> Result<(), Refusal> {
    if matches!(read.state, State::NotWritable) {
        return Ok(());
    }
    let index = sibling(config, INDEX_SUFFIX);
    if metadata(&index)?.is_none() {
        return Ok(());
    }
    Archive::OverlayIndex.check(&index, index_text(original, read)?.as_bytes(), key)
}

fn metadata(path: &Path) -> Result<Option<fs::Metadata>, Refusal> {
    match fs::symlink_metadata(path) {
        Ok(m) => Ok(Some(m)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io_refusal(path, "cannot inspect", &e)),
    }
}

/// Recognize exactly the marker 5c creates. Do not move or delete operator data.
fn guard(path: &Path) -> Result<bool, Refusal> {
    let Some(meta) = metadata(path)? else {
        return Ok(false);
    };
    if !meta.is_dir() {
        return Ok(false);
    }
    let mut entries =
        fs::read_dir(path).map_err(|e| io_refusal(path, "cannot inspect the fold marker", &e))?;
    let marker = path.join(MARKER);
    let one = entries
        .next()
        .transpose()
        .map_err(|_| invalid())?
        .is_some_and(|e| e.path() == marker);
    if !one
        || entries.next().is_some()
        || !metadata(&marker)?.is_some_and(|m| m.is_file() && m.len() == MARKER_TEXT.len() as u64)
        || fs::read(&marker).map_err(|_| invalid())? != MARKER_TEXT.as_bytes()
    {
        return Err(invalid());
    }
    Ok(true)
}

fn release_guard(path: &Path) -> Result<(), Refusal> {
    let held = sibling(path, GUARD_SUFFIX);
    if metadata(&held)?.is_some_and(|meta| meta.is_dir())
        && fs::read_dir(&held).map_err(|_| invalid())?.next().is_none()
    {
        fs::remove_dir(&held)
            .map_err(|e| io_refusal(&held, "cannot remove the retired fold directory", &e))?;
        return sync_parent(path);
    }
    if !guard(&held)? {
        return Ok(());
    }
    fs::remove_file(held.join(MARKER))
        .map_err(|e| io_refusal(&held, "cannot remove the fold marker", &e))?;
    fs::remove_dir(&held).map_err(|e| io_refusal(&held, "cannot remove the fold directory", &e))?;
    sync_parent(path)
}

pub(crate) struct Recovery {
    path: PathBuf,
    restored: Option<busbar_contract::secure::SecureString>,
}

pub(crate) fn recovery_plan(
    config: &Path,
    original: &str,
    key: &Path,
) -> Result<Option<Recovery>, Refusal> {
    let index = sibling(config, INDEX_SUFFIX);
    if metadata(&index)?.is_none() {
        // Older config-only envelopes have no companion. A visible migration guard or
        // archived overlay requires its authenticated index, even on a retry.
        let selected = super::select(config, original, &|name| std::env::var_os(name), &|text| {
            let template = crate::templates::Template::read(
                text,
                |name| std::env::var(name).ok(),
                "config.yaml",
            )
            .map_err(|_| "cannot resolve the historical overlay selector".to_owned())?;
            busbar_contract::yaml::to_string(template.resolved())
                .map_err(|_| "cannot read the historical overlay selector".to_owned())
        })?;
        if let Some(selected) = selected {
            if super::kind(&selected.path) == super::Kind::Poison
                || metadata(&sibling(&selected.path, FOLDING_SUFFIX))?.is_some()
                || metadata(&sibling(&selected.path, BACKUP_SUFFIX))?.is_some()
            {
                return Err(invalid());
            }
        }
        return Ok(None);
    }
    let index = Archive::OverlayIndex.open(&index, key)?;
    let mut parts = index.splitn(4, '\n');
    if parts.next() != Some(config_id(original.as_bytes()).as_str()) {
        return Err(invalid());
    }
    let present = match parts.next() {
        Some("present") => true,
        Some("absent") => false,
        _ => return Err(invalid()),
    };
    let expected = parts.next().ok_or_else(invalid)?;
    let path = PathBuf::from(parts.next().ok_or_else(invalid)?);
    if !path.is_absolute() || path == config {
        return Err(invalid());
    }
    let backup = sibling(&path, BACKUP_SUFFIX);
    let restored = present
        .then(|| Archive::Overlay.open(&backup, key))
        .transpose()?;
    if restored
        .as_ref()
        .map_or_else(|| "-".into(), |s| config_id(s.as_bytes()))
        != expected
    {
        return Err(invalid());
    }

    Ok(Some(Recovery { path, restored }))
}

impl Recovery {
    pub(crate) fn publish(self) -> Result<(), Refusal> {
        let Self { path, restored } = self;
        let backup = sibling(&path, BACKUP_SUFFIX);
        let folding = sibling(&path, FOLDING_SUFFIX);
        if metadata(&folding)?.is_some_and(|m| !m.is_file()) {
            return Err(invalid());
        }
        if metadata(&folding)?.is_some()
            && !restored
                .as_ref()
                .is_some_and(|s| files::absent_or_matches(&folding, s.as_bytes()).unwrap_or(false))
        {
            return Err(invalid());
        }
        if let Some(meta) = metadata(&path)? {
            if meta.is_file() {
                if !restored
                    .as_ref()
                    .is_some_and(|s| files::absent_or_matches(&path, s.as_bytes()).unwrap_or(false))
                {
                    return Err(invalid());
                }
            } else if guard(&path)? {
                let held = sibling(&path, GUARD_SUFFIX);
                if metadata(&held)?.is_some() {
                    return Err(invalid());
                }
                fs::rename(&path, &held)
                    .map_err(|e| io_refusal(&path, "cannot move the fold marker", &e))?;
                sync_parent(&path)?;
            } else {
                return Err(invalid());
            }
        }
        if metadata(&path)?.is_none() {
            if let Some(value) = &restored {
                let fresh = files::create_like_at(&backup, &path, value.as_bytes())?;
                let result = fs::hard_link(&fresh, &path);
                let cleanup = fs::remove_file(&fresh);
                result
                    .map_err(|e| io_refusal(&path, "cannot restore the historical overlay", &e))?;
                cleanup.map_err(|e| io_refusal(&fresh, "cannot remove the temporary", &e))?;
                sync_parent(&path)?;
            }
        }
        release_guard(&path)?;
        if metadata(&folding)?.is_some() {
            fs::remove_file(&folding)
                .map_err(|e| io_refusal(&folding, "cannot retire the folding copy", &e))?;
            sync_parent(&path)?;
        }
        super::sweep_path(&path);
        Ok(())
    }
}
