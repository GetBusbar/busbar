// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! [`RowSeal`]: core's sealing of a stored row under its at-rest key, shared by caller connections
//! (`connections/store.rs`, label `busbar.connections.v1`) and sealed plugin records (REC_SEALED,
//! `plugin_records/store.rs`, label `busbar.records.sealed.v1`).
//!
//! `iv ‖ AES-256-CTR(plain) ‖ HMAC-SHA256(binding ‖ iv ‖ ciphertext)`; the encryption and MAC keys are both
//! HKDF-SHA256-derived from the at-rest key under the caller's label (info `enc` / `mac`), all through
//! `busbar_contract::crypto` (the busbar-crypto facade). The binding is the caller's, length-framed with
//! [`framed`], so a row copied under another binding does not open. The MAC is checked before anything is
//! decrypted.

use busbar_contract::crypto;
use busbar_contract::secure::SecureVec;

const IV: usize = 16;
const MAC: usize = 32;
/// The shortest at-rest key a seal is derived from.
const MIN_KEY: usize = 32;

/// AES-256-CTR + HMAC-SHA256 under keys derived from core's at-rest key. No `Debug` of the keys, no `Clone`;
/// both are wiped when dropped.
pub(crate) struct RowSeal {
    enc: SecureVec,
    mac: SecureVec,
}

impl std::fmt::Debug for RowSeal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RowSeal(..)")
    }
}

impl RowSeal {
    /// The seal of `label` under `at_rest_key`; `None` for a key shorter than 32 bytes or a refused KDF.
    pub(crate) fn new(label: &[u8], at_rest_key: &[u8]) -> Option<Self> {
        if at_rest_key.len() < MIN_KEY {
            return None;
        }
        let mut enc = SecureVec::zeroed(32);
        let mut mac = SecureVec::zeroed(32);
        crypto::hkdf_sha256(label, at_rest_key, b"enc", &mut enc[..]).ok()?;
        crypto::hkdf_sha256(label, at_rest_key, b"mac", &mut mac[..]).ok()?;
        Some(Self { enc, mac })
    }

    /// `iv ‖ ciphertext ‖ HMAC(binding ‖ iv ‖ ciphertext)`; `None` if randomness or the cipher fails.
    pub(crate) fn seal(&self, binding: &[u8], plain: &[u8]) -> Option<Vec<u8>> {
        let iv: [u8; IV] = crypto::random::<IV>().ok()?;
        let mut out = Vec::with_capacity(IV + plain.len() + MAC);
        out.extend_from_slice(&iv);
        out.resize(IV + plain.len(), 0);
        crypto::aes_ctr::apply(self.enc.as_slice(), &iv, plain, &mut out[IV..]).ok()?;
        let tag =
            crypto::hmac_sha256(self.mac.as_slice(), &[binding, out.as_slice()].concat()).ok()?;
        out.extend_from_slice(&tag);
        Some(out)
    }

    /// The plaintext of `sealed` if it was sealed under this key and `binding` and is unaltered.
    pub(crate) fn open(&self, binding: &[u8], sealed: &[u8]) -> Option<SecureVec> {
        if sealed.len() < IV + MAC {
            return None;
        }
        let (body, tag) = sealed.split_at(sealed.len() - MAC);
        crypto::hmac_sha256_verify(self.mac.as_slice(), &[binding, body].concat(), tag).ok()?;
        let iv: [u8; IV] = body[..IV].try_into().ok()?;
        let mut plain = SecureVec::zeroed(body.len() - IV);
        crypto::aes_ctr::apply(self.enc.as_slice(), &iv, &body[IV..], &mut plain[..]).ok()?;
        Some(plain)
    }
}

/// Length-framed fields (u32 BE length, then the bytes).
pub(crate) fn framed(fields: &[&[u8]]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(fields.iter().map(|f| 4 + f.len()).sum());
    for field in fields {
        out.extend_from_slice(&u32::try_from(field.len()).ok()?.to_be_bytes());
        out.extend_from_slice(field);
    }
    Some(out)
}

/// The inverse of [`framed`] for exactly `N` fields.
pub(crate) fn unframed<const N: usize>(bytes: &[u8]) -> Option<[Vec<u8>; N]> {
    let (out, rest) = unframed_prefix::<N>(bytes)?;
    rest.is_empty().then_some(out)
}

/// The first `N` [`framed`] fields of `bytes`, and what follows them (a v2 connect row's TLV tail, C5).
pub(crate) fn unframed_prefix<const N: usize>(mut bytes: &[u8]) -> Option<([Vec<u8>; N], &[u8])> {
    let mut out: [Vec<u8>; N] = std::array::from_fn(|_| Vec::new());
    for field in &mut out {
        let (len, rest) = bytes.split_at_checked(4)?;
        let len = usize::try_from(u32::from_be_bytes(len.try_into().ok()?)).ok()?;
        let (text, rest) = rest.split_at_checked(len)?;
        *field = text.to_vec();
        bytes = rest;
    }
    Some((out, bytes))
}
