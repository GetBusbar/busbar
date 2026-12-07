// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Authenticated files for credential slots lifted from historical configuration.

use super::{AtRestKeys, AEAD};
use busbar_contract::records::{CredentialMeta, SecretForm};
use busbar_contract::secure::{SecureArray, SecureString};
use std::fs::File;
use std::io::{self, ErrorKind, Read};
use std::path::Path;

pub const KEY_ENV: &str = "BUSBAR_MIGRATION_RECOVERY_KEY_FILE";
pub const EXTENSION: &str = "busbar-sealed";
/// The admitted file provider reserves 64 bytes of its 16 MiB reply for framing.
pub const MAX_FILE_BYTES: usize = (16 << 20) - 64;
const PREFIX: &str = "busbar-lift-v1:";

fn invalid() -> io::Error {
    ErrorKind::InvalidData.into()
}

/// Load an exact 32-byte deployment recovery key from outside the protected file's directory.
pub fn keys(protected: &Path, external: &Path) -> io::Result<AtRestKeys> {
    let dir = protected
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .canonicalize()?;
    let key = external.canonicalize()?;
    if key.starts_with(dir) || !key.metadata()?.is_file() {
        return Err(invalid());
    }
    let mut file = File::open(key)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() != 32 {
        return Err(invalid());
    }
    let mut raw = SecureArray::<32>::zeroed();
    file.read_exact(&mut raw[..])?;
    Ok(AtRestKeys::from_signing_secret(&raw))
}

fn context(path: &Path) -> io::Result<CredentialMeta> {
    if !path.is_absolute() || path.extension().and_then(|s| s.to_str()) != Some(EXTENSION) {
        return Err(invalid());
    }
    Ok(CredentialMeta {
        id: "config-migration".into(),
        key_id: "lifted-slot".into(),
        kind: "lifted-credential-v1".into(),
        public_id: path.to_str().ok_or_else(invalid)?.into(),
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

/// Seal a planned value with its authored slot path as authenticated associated data.
pub fn seal(path: &Path, plain: &[u8], key: &Path) -> io::Result<String> {
    let meta = context(path)?;
    let mut value = keys(path, key)?.seal(&meta, plain).map_err(|_| invalid())?;
    if PREFIX.len() + value.len() > MAX_FILE_BYTES {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "the sealed credential exceeds the file source reply limit",
        ));
    }
    value.insert_str(0, PREFIX);
    Ok(value)
}

/// Authenticate a managed file response for exactly the authorized slot.
pub fn open(path: &Path, bytes: &[u8], key: &Path) -> io::Result<SecureString> {
    open_with_keys(path, bytes, &keys(path, key)?)
}

/// Authenticate a managed slot with the external key loaded when its source opened.
pub fn open_with_keys(path: &Path, bytes: &[u8], keys: &AtRestKeys) -> io::Result<SecureString> {
    let meta = context(path)?;
    let sealed = std::str::from_utf8(bytes)
        .ok()
        .and_then(|s| s.strip_prefix(PREFIX))
        .and_then(|s| s.strip_prefix(AEAD))
        .ok_or_else(invalid)?;
    keys.open_sealed(&meta, sealed)
        .map(|(value, _)| value)
        .ok_or_else(invalid)
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "b")]
#[path = "lifted_tests.rs"]
mod tests;
