// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Authenticated files for credential slots lifted from historical configuration.

use super::{AtRestKeys, AEAD};
use busbar_contract::confined_path::{ConfinedRoot, TrustedPath};
use busbar_contract::records::{CredentialMeta, SecretForm};
use busbar_contract::secure::{SecureArray, SecureString};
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
///
/// A symlinked protected file has two directories, the link's and its target's; a key in either is refused.
///
/// The key path is operator configuration ([`KEY_ENV`]). It is resolved once and refused if it
/// lands in the protected directory; the open is then confined to the directory it resolved into,
/// never follows a link at its name and keeps only the inode that was checked, so a link swapped
/// in after the check cannot carry the read anywhere else.
pub fn keys(protected: &Path, external: &Path) -> io::Result<AtRestKeys> {
    let link = protected.parent().filter(|p| !p.as_os_str().is_empty());
    let dir = link.unwrap_or_else(|| Path::new(".")).canonicalize()?;
    // A protected file not yet written (a planned sealed slot) is judged by its own directory.
    let real = match protected.canonicalize() {
        Err(e) if e.kind() == ErrorKind::NotFound && !protected.is_symlink() => dir.join("new"),
        real => real?,
    };
    let inside = |p: &Path| p.starts_with(&dir) || real.parent().is_none_or(|d| p.starts_with(d));
    let key = external.canonicalize()?;
    let (Some(parent), Some(name)) = (key.parent(), key.file_name()) else {
        return Err(invalid());
    };
    // Operator configuration, not request data: the custody directory the key resolved into.
    let custody = ConfinedRoot::new(TrustedPath::internal(parent).as_path())?;
    if inside(&key) || inside(custody.as_path()) {
        let why = "the key is inside a protected directory: move it to a directory of its own";
        return Err(io::Error::new(ErrorKind::InvalidData, why));
    }
    let mut file = custody.open(name)?;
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
