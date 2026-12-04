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

const FORMAT: &[u8] = b"\0busbar-config-rollback-v1\0";
const LIMIT: u64 = (crate::MAX_CONFIG_BYTES + 16) * 4 / 3 + 256;

fn context() -> CredentialMeta {
    CredentialMeta {
        id: "config-migration".into(),
        key_id: "rollback".into(),
        kind: "original-config-v1".into(),
        public_id: String::new(),
        slot: 0,
        secret_form: SecretForm::Recoverable,
        created_at: 0,
        updated_at: 0,
        expires_at: None,
        revoked_at: None,
        revoke_reason: None,
        revision: 0,
    }
}

pub(super) fn key(backup: &Path, path: &Path) -> Result<AtRestKeys, Refusal> {
    at_rest::lifted::keys(backup, path)
        .map_err(|e| io_refusal(backup, "cannot read the external recovery key", &e))
}

fn invalid(backup: &Path) -> Refusal {
    io_refusal(
        backup,
        "cannot authenticate the rollback copy",
        &ErrorKind::InvalidData.into(),
    )
}

fn read(backup: &Path) -> Result<Option<SecureVec>, Refusal> {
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
    if !opened.is_file() || opened.len() > LIMIT {
        return Err(invalid(backup));
    }
    #[cfg(unix)]
    if (opened.dev(), opened.ino()) != (metadata.dev(), metadata.ino()) {
        return Err(invalid(backup));
    }
    let mut bytes = Vec::new();
    let result = file.take(LIMIT + 1).read_to_end(&mut bytes);
    let bytes = SecureVec::from(bytes);
    result.map_err(|e| io_refusal(backup, "cannot read", &e))?;
    if bytes.len() as u64 > LIMIT {
        return Err(invalid(backup));
    }
    Ok(Some(bytes))
}

fn decrypt(backup: &Path, bytes: &[u8], keys: &AtRestKeys) -> Result<SecureString, Refusal> {
    let envelope = bytes
        .strip_prefix(FORMAT)
        .and_then(|s| std::str::from_utf8(s).ok())
        .filter(|s| s.starts_with("v1:aead:"))
        .ok_or_else(|| invalid(backup))?;
    at_rest::open(Some(keys), &context(), envelope).ok_or_else(|| invalid(backup))
}

pub(crate) fn original(backup: &Path, key_file: &Path) -> Result<SecureString, Refusal> {
    let ciphertext = read(backup)?.ok_or_else(|| invalid(backup))?;
    decrypt(backup, &ciphertext, &key(backup, key_file)?)
}

pub(crate) fn backup_absent_or_equal(
    backup: &Path,
    source: &[u8],
    key_file: Option<&Path>,
) -> Result<(), Refusal> {
    let Some(bytes) = read(backup)? else {
        return Ok(());
    };
    // A matching pre-envelope backup is converted under the write lock before the stamp.
    let matches = if bytes.starts_with(FORMAT) {
        let path = key_file.ok_or_else(|| invalid(backup))?;
        decrypt(backup, &bytes, &key(backup, path)?)?.as_bytes() == source
    } else {
        bytes.as_slice() == source
    };
    if matches {
        Ok(())
    } else {
        Err(Refusal::Config(format!("{} is present and holds other bytes than config.yaml; it is the 1.5.5 backup this upgrade keeps. Move it away (it may be an earlier rollback's copy), then boot again; nothing was written", backup.display())))
    }
}

pub(crate) fn keep_encrypted_backup(
    config: &Path,
    backup: &Path,
    source: &[u8],
    key_file: &Path,
) -> Result<(), Refusal> {
    let keys = key(backup, key_file)?;
    let sealed = keys.seal(&context(), source).map_err(Refusal::Config)?;
    let copy = create_like_at(config, backup, &[FORMAT, sealed.as_bytes()].concat())?;
    let publish = match fs::hard_link(&copy, backup) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => (|| {
            let bytes = read(backup)?.ok_or_else(|| invalid(backup))?;
            if bytes.starts_with(FORMAT) {
                if decrypt(backup, &bytes, &keys)?.as_bytes() == source {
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
    let bytes = read(backup)?.ok_or_else(|| invalid(backup))?;
    if decrypt(backup, &bytes, &keys)?.as_bytes() != source {
        return Err(invalid(backup));
    }
    sync_directory(&directory(backup))
        .map_err(|e| io_refusal(backup, "cannot sync the rollback directory", &e))
}
