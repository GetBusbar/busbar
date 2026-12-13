// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The kept 1.5.5 original's seal (rc1's at-rest envelope, frozen for its `restore_original`): the external
//! recovery key (rc1's `lifted::keys`: exactly 32 bytes, outside config.yaml's directory) gives the AES-256-GCM key
//! (HKDF-SHA256 under rc1's label) and its id; the original is kept as `\0busbar-config-rollback-v1\0` and
//! `v1:aead:<kid>:<nonce>:<ciphertext and tag>` (URL-safe base64, no padding), its associated data rc1's frozen
//! rollback context. busbar-config's write-back holds no key: it calls this through [`busbar_config::stamp::Seal`].

use std::{
    fs::File,
    io::{ErrorKind, Read},
    path::Path,
};

use busbar_config::stamp::{directory, fatal, io_refusal, Archive};
use busbar_errors::Refusal;
use busbar_plugin_sdk::codec::{base64url_decode, base64url_encode, hex_lower};
use busbar_plugin_sdk::secure::SecureVec;

pub const AEAD: &str = "v1:aead:";
pub const AT_REST_INSTANCE: &str = "busbar.boot";
pub const AT_REST_KID_SCHEMA: &str = "busbar.at_rest_kid.v1";
pub const AT_REST_KIDS_KEY: &[u8] = b"kids";
pub const SIGNING_KEY_IN_USE: &str =
    "BUSBAR-8040 signing-key-in-use: the store has an at-rest sealing fence, \
     so auth.signing_key cannot be removed or downgraded to plaintext";

pub fn decode_marker(bytes: &[u8]) -> Result<Vec<String>, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "the at-rest key marker is malformed")?;
    Ok(text
        .split(',')
        .filter(|kid| !kid.is_empty())
        .map(str::to_owned)
        .collect())
}
/// rc1's at-rest key derivation labels.
const LABEL: &[u8] = b"busbar credential-at-rest v1";
const KID_LABEL: &[u8] = b"busbar credential-at-rest kid v1";
/// rc1's frozen rollback context: its id and key id (the kind and public id are the archive's).
const CONTEXT: [&str; 2] = ["config-migration", "rollback"];

/// The at-rest key and its id derived from the external recovery key (rc1's `CredentialKek::derive`).
pub struct Sealer {
    kid: String,
    key: busbar_crypto::Aes256Gcm,
}

impl Sealer {
    /// rc1's `lifted::keys`: an exact 32-byte key from outside config.yaml's directory.
    pub fn load(config: &Path, external: &Path) -> Result<Self, Refusal> {
        let refused = |error: std::io::Error| {
            io_refusal(config, "cannot read the external recovery key for", &error)
        };
        let dir = directory(config).canonicalize().map_err(refused)?;
        let key = external.canonicalize().map_err(refused)?;
        let meta = std::fs::symlink_metadata(&key).map_err(refused)?;
        if key.starts_with(&dir) || !meta.file_type().is_file() || meta.len() != 32 {
            return Err(refused(ErrorKind::InvalidData.into()));
        }
        // The opened handle is judged too (rc1: a regular file of exactly 32 bytes), not only the path.
        let mut file = File::open(&key).map_err(refused)?;
        let opened = file.metadata().map_err(refused)?;
        if !opened.is_file() || opened.len() != 32 {
            return Err(refused(ErrorKind::InvalidData.into()));
        }
        let mut raw = SecureVec::zeroed(32);
        file.read_exact(&mut raw).map_err(refused)?;
        Self::of_material(&raw).map_err(|e| fatal(format!("CONFIG: {e}")))
    }

    /// rc1's `CredentialKek::derive` over `material`: the AES-256-GCM key (HKDF-SHA256, no salt, info [`LABEL`]) and
    /// its id (the first 8 bytes, hex, of SHA-256 of the HKDF under [`KID_LABEL`]).
    pub fn of_material(material: &[u8]) -> Result<Self, String> {
        let expand = |label: &[u8]| {
            let mut out = SecureVec::zeroed(32);
            busbar_crypto::hkdf_sha256(&[], material, label, &mut out).map(|()| out)
        };
        let (secret, kid) = expand(LABEL)
            .and_then(|key| expand(KID_LABEL).map(|kid| (key, kid)))
            .map_err(|e| format!("{e:?}"))?;
        let digest = busbar_crypto::sha256(&kid);
        let key_bytes: &[u8; 32] = secret.as_slice().try_into().map_err(|_| "bad key len")?;
        let key = busbar_crypto::Aes256Gcm::new(key_bytes).map_err(|e| format!("{e:?}"))?;
        Ok(Self {
            kid: hex_lower(digest.get(..8).unwrap_or_default()),
            key,
        })
    }

    /// rc1's credential associated data: each of (id, key id, kind, public id) as its length (u64 BE) and bytes.
    fn credential_aad(meta: [&str; 4]) -> Vec<u8> {
        let mut aad = Vec::new();
        for part in meta {
            aad.extend_from_slice(&(part.len() as u64).to_be_bytes());
            aad.extend_from_slice(part.as_bytes());
        }
        aad
    }

    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// rc1's `KeyCustody::seal`: `v1:aead:<kid>:<nonce>:<ciphertext and tag>` of `plain` under `meta`.
    pub fn seal_credential(&self, meta: [&str; 4], plain: &[u8]) -> Result<String, String> {
        let mut buf = SecureVec::from(plain.to_vec());
        let (nonce, tag) = self
            .key
            .seal_random_nonce(&Self::credential_aad(meta), &mut buf)
            .map_err(|e| format!("{e:?}"))?;
        buf.extend_from_slice(&tag);
        Ok(format!(
            "{AEAD}{}:{}:{}",
            self.kid,
            base64url_encode(&nonce),
            base64url_encode(&buf)
        ))
    }

    /// The plaintext of an envelope [`Self::seal_credential`] wrote under this key and `meta`; `None` otherwise.
    pub fn open_credential(
        &self,
        meta: [&str; 4],
        envelope: &str,
    ) -> Option<busbar_plugin_sdk::secure::SecureVec> {
        let mut parts = envelope.strip_prefix(AEAD)?.splitn(3, ':');
        let (kid, nonce, body) = (parts.next()?, parts.next()?, parts.next()?);
        let nonce = <[u8; 12]>::try_from(base64url_decode(nonce.as_bytes())?.as_slice()).ok()?;
        let mut buf = base64url_decode(body.as_bytes())?;
        let split = buf.len().checked_sub(16)?;
        let tag = <[u8; 16]>::try_from(buf.get(split..)?).ok()?;
        let aad = Self::credential_aad(meta);
        let opened = self
            .key
            .open_in_place(&nonce, &aad, buf.get_mut(..split)?, &tag);
        (kid == self.kid && opened.is_ok()).then(|| {
            buf.truncate(split);
            buf
        })
    }
}

/// A kept original's context: rc1's migration id, the archive's key id and kind, and `public_id`.
fn context<'a>(archive: &'a Archive, public_id: &'a str) -> [&'a str; 4] {
    [CONTEXT[0], archive.key_id, archive.kind, public_id]
}

impl busbar_config::stamp::Seal for Sealer {
    fn seal(&self, archive: &Archive, public_id: &str, plain: &[u8]) -> Result<Vec<u8>, Refusal> {
        let envelope = self
            .seal_credential(context(archive, public_id), plain)
            .map_err(|e| fatal(format!("CONFIG: the original could not be sealed: {e}")))?;
        Ok([archive.marker, envelope.as_bytes()].concat())
    }

    fn holds(&self, archive: &Archive, public_id: &str, sealed: &[u8], plain: &[u8]) -> bool {
        self.open(archive, public_id, sealed)
            .is_ok_and(|opened| opened.as_slice() == plain)
    }

    fn open(&self, archive: &Archive, public_id: &str, sealed: &[u8]) -> Result<Vec<u8>, Refusal> {
        sealed
            .strip_prefix(archive.marker)
            .and_then(|rest| std::str::from_utf8(rest).ok())
            .and_then(|envelope| self.open_credential(context(archive, public_id), envelope))
            .map(|opened| opened.as_slice().to_vec())
            .ok_or_else(|| fatal("CONFIG: rollback copy authentication failed".into()))
    }

    fn digest(&self, bytes: &[u8]) -> String {
        hex_lower(&busbar_crypto::sha256(bytes))
    }
}
