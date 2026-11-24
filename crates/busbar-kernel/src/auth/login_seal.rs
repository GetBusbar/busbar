// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE PLUGIN-STATE SEAL of a hosted redirect login (FINISH-g4-plugin-login D).
//!
//! A redirect plugin answers BEGIN with its own STATE (for example its PKCE verifier), which core
//! keeps and hands back, byte for byte, on COMPLETE. Core keeps it in the browser's login cookie,
//! sealed: `iv ‖ AES-256-CTR(STATE) ‖ HMAC-SHA256(binding ‖ iv ‖ ciphertext)`, base64url, the
//! layout caller connections seal their rows in (`connections/store.rs`). Both keys are derived
//! with HKDF-SHA256 from the signing key under their own label, so every node that resolves the
//! same signing key opens what another sealed; without a signing key one random key per process
//! is used (as the login-state cookie's MAC key), and a callback that lands on another node fails
//! closed. The binding is the method and the login's state key, length-framed, so a sealed STATE
//! moved to another method or another login does not open.

use std::sync::Arc;

use base64::Engine as _;
use busbar_contract::crypto;
use busbar_contract::secure::SecureVec;

use super::login_limits::key::PLUGIN_STATE_LABEL;

const IV: usize = 16;
const MAC: usize = 32;
const KEY: usize = 32;

const B64: base64::engine::general_purpose::GeneralPurpose =
    base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// The key pair a plugin STATE is sealed under. No `Debug` of the keys, no `Clone`; both are wiped
/// when dropped.
pub struct LoginSeal {
    enc: SecureVec,
    mac: SecureVec,
}

impl std::fmt::Debug for LoginSeal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LoginSeal(..)")
    }
}

impl LoginSeal {
    /// Derive from the node's signing-key material; `None` only if the KDF refuses.
    #[must_use]
    pub fn derive(material: &[u8]) -> Option<Self> {
        let mut enc = SecureVec::zeroed(KEY);
        let mut mac = SecureVec::zeroed(KEY);
        crypto::hkdf_sha256(PLUGIN_STATE_LABEL, material, b"enc", &mut enc[..]).ok()?;
        crypto::hkdf_sha256(PLUGIN_STATE_LABEL, material, b"mac", &mut mac[..]).ok()?;
        Some(Self { enc, mac })
    }

    /// `plain` sealed under `binding`, as base64url text; `None` if randomness or the cipher fails.
    #[must_use]
    pub fn seal(&self, binding: &[u8], plain: &[u8]) -> Option<String> {
        let iv: [u8; IV] = crypto::random::<IV>().ok()?;
        let mut out = Vec::with_capacity(IV + plain.len() + MAC);
        out.extend_from_slice(&iv);
        out.resize(IV + plain.len(), 0);
        crypto::aes_ctr::apply(self.enc.as_slice(), &iv, plain, out.get_mut(IV..)?).ok()?;
        let tag =
            crypto::hmac_sha256_parts(self.mac.as_slice(), &[binding, out.as_slice()]).ok()?;
        out.extend_from_slice(&tag);
        Some(B64.encode(&out))
    }

    /// The plaintext of `sealed` if it was sealed under this key and `binding` and is unaltered;
    /// the MAC is checked (constant time) before anything is decrypted.
    #[must_use]
    pub fn open(&self, binding: &[u8], sealed: &str) -> Option<SecureVec> {
        let raw = B64.decode(sealed).ok()?;
        let body_len = raw.len().checked_sub(MAC)?;
        if body_len < IV {
            return None;
        }
        let (body, tag) = raw.split_at(body_len);
        crypto::hmac_sha256_parts_verify(self.mac.as_slice(), &[binding, body], tag).ok()?;
        let (iv, ciphertext) = body.split_at(IV);
        let iv: [u8; IV] = iv.try_into().ok()?;
        let mut plain = SecureVec::zeroed(ciphertext.len());
        crypto::aes_ctr::apply(self.enc.as_slice(), &iv, ciphertext, &mut plain[..]).ok()?;
        Some(plain)
    }
}

/// What a plugin STATE is bound to: the method and the login's state key, each length-framed
/// (u32 big-endian length, then the bytes).
#[must_use]
pub fn binding(method: &str, state_key: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + method.len() + state_key.len());
    for field in [method.as_bytes(), state_key.as_bytes()] {
        let len = u32::try_from(field.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(field);
    }
    out
}

/// The seal key of `app`: derived from the signing key, or (no signing key) one random key per
/// process, as [`super::login_limits::state_key`].
#[must_use]
pub fn seal_key(app: &crate::state::App) -> Arc<LoginSeal> {
    static PROCESS: std::sync::LazyLock<Arc<LoginSeal>> = std::sync::LazyLock::new(|| {
        let mut material = SecureVec::zeroed(KEY);
        busbar_contract::crypto::fill(&mut material[..])
            .expect("OS randomness for the login plugin-state seal key");
        Arc::new(
            LoginSeal::derive(material.as_slice())
                .expect("a 32-byte HKDF-SHA256 output is always derived"),
        )
    });
    app.governance
        .as_deref()
        .and_then(|g| g.login_seal_key())
        .map_or_else(|| PROCESS.clone(), Arc::new)
}
