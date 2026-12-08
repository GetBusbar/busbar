// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Authenticated rollback storage shared with the standalone migration tool.

use super::{create_like_at, directory, io_refusal, replace, sync_directory, Refusal};
use busbar_contract::records::{CredentialMeta, SecretForm};
use busbar_contract::secure::{SecureString, SecureVec};
use busbar_kernel::governance::at_rest::{self, AtRestKeys};
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::Path;

#[derive(Clone, Copy)]
pub(crate) enum Archive {
    Config,
    Overlay,
    OverlayIndex,
}

impl Archive {
    fn marker(self) -> &'static [u8] {
        match self {
            Self::Config => b"\0busbar-config-rollback-v1\0",
            Self::Overlay => b"\0busbar-overlay-rollback-v1\0",
            Self::OverlayIndex => b"\0busbar-overlay-index-v1\0",
        }
    }

    fn limit(self) -> u64 {
        let plain = match self {
            Self::Config => crate::MAX_CONFIG_BYTES,
            Self::Overlay => crate::overlay::MAX_OVERLAY_BYTES,
            Self::OverlayIndex => 64 * 1024,
        };
        (plain + 16) * 4 / 3 + 256
    }

    fn context(self, backup: &Path) -> Result<CredentialMeta, Refusal> {
        let (kind, public_id) = match self {
            // This context is frozen for interoperability with the standalone migration tool.
            Self::Config => ("original-config-v1", String::new()),
            Self::Overlay | Self::OverlayIndex => {
                let parent = directory(backup)
                    .canonicalize()
                    .map_err(|_| invalid(backup))?;
                let name = backup.file_name().ok_or_else(|| invalid(backup))?;
                let locator = parent
                    .join(name)
                    .into_os_string()
                    .into_string()
                    .map_err(|_| invalid(backup))?;
                let kind = if matches!(self, Self::Overlay) {
                    "original-overlay-v1"
                } else {
                    "overlay-index-v1"
                };
                (kind, locator)
            }
        };
        Ok(CredentialMeta {
            id: "config-migration".into(),
            key_id: "rollback".into(),
            kind: kind.into(),
            public_id,
            slot: 0,
            secret_form: SecretForm::Recoverable,
            created_at: 0,
            updated_at: 0,
            expires_at: None,
            revoked_at: None,
            revoke_reason: None,
            revision: 0,
        })
    }
}

pub(super) fn key(protected: &Path, path: &Path) -> Result<AtRestKeys, Refusal> {
    let what = "cannot use the external recovery key to protect";
    at_rest::lifted::keys(protected, path).map_err(|e| io_refusal(protected, what, &e))
}

fn invalid(backup: &Path) -> Refusal {
    io_refusal(
        backup,
        "cannot authenticate the rollback copy",
        &ErrorKind::InvalidData.into(),
    )
}

fn read(backup: &Path, archive: Archive) -> Result<Option<SecureVec>, Refusal> {
    let metadata = match fs::symlink_metadata(backup) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        result => result.map_err(|e| io_refusal(backup, "cannot inspect", &e))?,
    };
    if !metadata.is_file() {
        return Err(invalid(backup));
    }
    let file = File::open(backup).map_err(|e| io_refusal(backup, "cannot open", &e))?;
    let opened = file
        .metadata()
        .map_err(|e| io_refusal(backup, "cannot inspect", &e))?;
    if !opened.is_file() || opened.len() > archive.limit() {
        return Err(invalid(backup));
    }
    #[cfg(unix)]
    if (opened.dev(), opened.ino()) != (metadata.dev(), metadata.ino()) {
        return Err(invalid(backup));
    }
    let mut bytes = Vec::new();
    let result = file.take(archive.limit() + 1).read_to_end(&mut bytes);
    let bytes = SecureVec::from(bytes);
    result.map_err(|e| io_refusal(backup, "cannot read", &e))?;
    if bytes.len() as u64 > archive.limit() {
        return Err(invalid(backup));
    }
    Ok(Some(bytes))
}

fn decrypt(
    archive: Archive,
    backup: &Path,
    bytes: &[u8],
    keys: &AtRestKeys,
) -> Result<SecureString, Refusal> {
    let envelope = bytes
        .strip_prefix(archive.marker())
        .and_then(|s| std::str::from_utf8(s).ok())
        .filter(|s| s.starts_with("v1:aead:"))
        .ok_or_else(|| invalid(backup))?;
    at_rest::open(Some(keys), &archive.context(backup)?, envelope).ok_or_else(|| invalid(backup))
}

pub(crate) fn original(backup: &Path, key_file: &Path) -> Result<SecureString, Refusal> {
    Archive::Config.open(backup, key_file)
}

pub(crate) fn backup_absent_or_equal(
    backup: &Path,
    source: &[u8],
    key: Option<&Path>,
) -> Result<(), Refusal> {
    Archive::Config.check(backup, source, key)
}

pub(crate) fn keep_encrypted_backup(
    config: &Path,
    backup: &Path,
    source: &[u8],
    key: &Path,
) -> Result<(), Refusal> {
    Archive::Config.keep(config, backup, source, key)
}

impl Archive {
    pub(crate) fn open(self, backup: &Path, key_file: &Path) -> Result<SecureString, Refusal> {
        let ciphertext = read(backup, self)?.ok_or_else(|| invalid(backup))?;
        decrypt(self, backup, &ciphertext, &key(backup, key_file)?)
    }

    pub(crate) fn check(
        self,
        backup: &Path,
        source: &[u8],
        key_file: Option<&Path>,
    ) -> Result<(), Refusal> {
        let Some(bytes) = read(backup, self)? else {
            return Ok(());
        };
        // A matching pre-envelope backup is converted under the write lock before the stamp.
        let matches = if bytes.starts_with(self.marker()) {
            let path = key_file.ok_or_else(|| invalid(backup))?;
            decrypt(self, backup, &bytes, &key(backup, path)?)?.as_bytes() == source
        } else {
            bytes.as_slice() == source
        };
        if matches {
            Ok(())
        } else {
            Err(Refusal::Config(format!("{} is present and holds other bytes than config.yaml; it is the 1.5.5 backup this upgrade keeps. Move it away (it may be an earlier rollback's copy), then boot again; nothing was written", backup.display())))
        }
    }

    pub(crate) fn keep(
        self,
        config: &Path,
        backup: &Path,
        source: &[u8],
        key_file: &Path,
    ) -> Result<(), Refusal> {
        let keys = key(backup, key_file)?;
        let sealed = keys
            .seal(&self.context(backup)?, source)
            .map_err(Refusal::Config)?;
        let copy = create_like_at(config, backup, &[self.marker(), sealed.as_bytes()].concat())?;
        let publish = match fs::hard_link(&copy, backup) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => (|| {
                let bytes = read(backup, self)?.ok_or_else(|| invalid(backup))?;
                if bytes.starts_with(self.marker()) {
                    if decrypt(self, backup, &bytes, &keys)?.as_bytes() == source {
                        return Ok(());
                    }
                } else if bytes.as_slice() == source {
                    return replace(&copy, backup);
                }
                Err(invalid(backup))
            })(),
            Err(e) => Err(io_refusal(backup, "cannot keep the backup", &e)),
        };
        let _ = fs::remove_file(copy);
        publish?;
        let bytes = read(backup, self)?.ok_or_else(|| invalid(backup))?;
        if decrypt(self, backup, &bytes, &keys)?.as_bytes() != source {
            return Err(invalid(backup));
        }
        sync_directory(&directory(backup))
            .map_err(|e| io_refusal(backup, "cannot sync the rollback directory", &e))
    }
}
