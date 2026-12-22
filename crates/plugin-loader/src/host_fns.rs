// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Host callback table wiring core crypto (`busbar-crypto`) into SDK host hooks.

use core::sync::atomic::Ordering::Relaxed;

use busbar_contract::crypto::{self, Error};
use busbar_plugin_sdk::ffi::Host;
use busbar_plugin_sdk::host::{alg, crypto_status as status, key_form};
use busbar_plugin_sdk::host_side::host_vt::{
    host, CryptoOut, HostCrypto, Req, StreamDigest, HOST_FAULTS, SELF_TEST,
};

/// Core crypto callback provider backed by `busbar-crypto`.
pub struct CoreCrypto;

impl HostCrypto for CoreCrypto {
    fn crypto(r: &Req<'_>) -> CryptoOut {
        crypto_body(r)
    }

    fn random(out: &mut [u8]) -> Result<(), u32> {
        crypto::fill_checked(out).map_err(status_of)
    }

    fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> Result<[u8; 32], u32> {
        crypto::hmac_sha256_parts(key, parts).map_err(status_of)
    }

    /// Incremental SHA-256/384/512 streams; SHA-1 is `UNAVAILABLE` (one-shot only) and others are `INVALID`.
    fn digest_stream(digest: u32) -> Result<Box<dyn StreamDigest>, u32> {
        match digest {
            alg::SHA256 => Ok(Box::new(Stream::Sha256(crypto::Sha256::new()))),
            alg::SHA384 => Ok(Box::new(Stream::Sha384(crypto::Sha384::new()))),
            alg::SHA512 => Ok(Box::new(Stream::Sha512(crypto::Sha512::new()))),
            alg::SHA1 => Err(status::UNAVAILABLE),
            _ => Err(status::INVALID),
        }
    }
}

/// Incremental SHA-2 stream; AWS-LC cleanses digest state on drop.
enum Stream {
    Sha256(crypto::Sha256),
    Sha384(crypto::Sha384),
    Sha512(crypto::Sha512),
}

impl StreamDigest for Stream {
    fn update(&mut self, data: &[u8]) {
        match self {
            Stream::Sha256(hash) => hash.update(data),
            Stream::Sha384(hash) => hash.update(data),
            Stream::Sha512(hash) => hash.update(data),
        }
    }

    fn finish(self: Box<Self>) -> CryptoOut {
        match *self {
            Stream::Sha256(hash) => fixed(|| Ok(hash.finish())),
            Stream::Sha384(hash) => fixed(|| Ok(hash.finish())),
            Stream::Sha512(hash) => fixed(|| Ok(hash.finish())),
        }
    }
}

/// The process-wide host table; Store recovery authority comes from the current open operation.
pub static HOST: Host = host::<CoreCrypto>();

/// Register core's SHA-256 implementation with the SDK redactor (called once at startup).
pub fn install() {
    busbar_plugin_sdk::host_side::scrub::set_digest(sha256_feed);
}

type Feed<'f> = dyn FnMut(&mut dyn FnMut(&[u8])) + 'f;

fn sha256_feed(feed: &mut Feed<'_>) -> [u8; 32] {
    let mut hash = crypto::Sha256::new();
    feed(&mut |bytes| hash.update(bytes));
    hash.finish()
}

const PBKDF2_ITERATIONS: core::ops::RangeInclusive<u32> = 1..=10_000_000;

/// Map `busbar-crypto` errors to ABI `crypto_status`; `SelfTest` increments `HOST_FAULTS[SELF_TEST]`.
fn status_of(error: Error) -> u32 {
    match error {
        Error::Mismatch => status::BAD,
        Error::Invalid(_) => status::INVALID,
        Error::Unsupported(_) => status::UNAVAILABLE,
        Error::Rng(_) | Error::ProviderUnavailable => status::RNG,
        Error::SelfTest(_) => {
            HOST_FAULTS[SELF_TEST].fetch_add(1, Relaxed);
            status::RNG
        }
    }
}

fn written(len: usize, write: impl FnOnce(&mut [u8]) -> Result<(), Error>) -> CryptoOut {
    CryptoOut::written(len, |out| write(out).map_err(status_of))
}

fn fixed<const N: usize>(call: impl FnOnce() -> Result<[u8; N], Error>) -> CryptoOut {
    written(N, |out| {
        out.copy_from_slice(&call()?);
        Ok(())
    })
}

fn copied(result: Result<Vec<u8>, Error>) -> CryptoOut {
    match result {
        Ok(bytes) => written(bytes.len(), |out| {
            out.copy_from_slice(&bytes);
            Ok(())
        }),
        Err(error) => CryptoOut::status(status_of(error)),
    }
}

fn verified(result: Result<(), Error>) -> CryptoOut {
    CryptoOut::status(result.map_or_else(status_of, |()| status::OK))
}

fn crypto_body(r: &Req<'_>) -> CryptoOut {
    use crypto::rsa::Scheme;
    use key_form::{EC_POINT, PKCS8, RAW, RSA_COMPONENTS, RSA_PKCS1_DER, SPKI_DER};
    let forms: &[u32] = match r.alg {
        alg::SHA256 | alg::SHA384 | alg::SHA512 | alg::SHA1 | alg::MD5 => &[],
        alg::HMAC_SHA256 | alg::HMAC_SHA384 | alg::HMAC_SHA512 | alg::HMAC_SHA1 => &[RAW],
        alg::PBKDF2_HMAC_SHA256 | alg::PBKDF2_HMAC_SHA512 | alg::AES_CTR => &[RAW],
        alg::AES_CBC_ENCRYPT | alg::AES_CBC_DECRYPT => &[RAW],
        alg::AEAD_SEAL | alg::AEAD_OPEN | alg::AEAD_SEAL_EXPLICIT => &[RAW],
        alg::VERIFY_RS256
        | alg::VERIFY_RS384
        | alg::VERIFY_RS512
        | alg::VERIFY_PS256
        | alg::VERIFY_PS384
        | alg::VERIFY_PS512 => &[RSA_COMPONENTS, RSA_PKCS1_DER, SPKI_DER],
        alg::VERIFY_ES256 | alg::VERIFY_ES384 => &[EC_POINT, SPKI_DER],
        alg::VERIFY_ED25519 => &[RAW, SPKI_DER],
        alg::SIGN_RS256 | alg::SIGN_ES256 | alg::SIGN_ED25519 => &[PKCS8],
        alg::RSA_OAEP_SHA1_ENCRYPT => &[SPKI_DER],
        _ => return CryptoOut::status(status::INVALID),
    };
    if !forms.is_empty() && !forms.contains(&r.key_form) {
        return CryptoOut::status(status::INVALID);
    }
    match r.alg {
        alg::SHA256 => fixed(|| Ok(crypto::sha256(r.data))),
        alg::SHA384 => fixed(|| Ok(crypto::sha384(r.data))),
        alg::SHA512 => fixed(|| Ok(crypto::sha512(r.data))),
        alg::SHA1 => fixed(|| crypto::legacy::sha1(r.data)),
        alg::MD5 => fixed(|| crypto::legacy::md5(r.data)),
        alg::HMAC_SHA256 => fixed(|| crypto::hmac_sha256(r.key, r.data)),
        alg::HMAC_SHA384 => fixed(|| crypto::hmac_sha384(r.key, r.data)),
        alg::HMAC_SHA512 => fixed(|| crypto::hmac_sha512(r.key, r.data)),
        alg::HMAC_SHA1 => fixed(|| crypto::legacy::hmac_sha1(r.key, r.data)),
        alg::PBKDF2_HMAC_SHA256 => match u32::try_from(r.param) {
            Ok(iterations) if PBKDF2_ITERATIONS.contains(&iterations) => written(32, |out| {
                crypto::pbkdf2_hmac_sha256(r.key, r.data, iterations, out)
            }),
            _ => CryptoOut::status(status::INVALID),
        },
        alg::PBKDF2_HMAC_SHA512 => match u32::try_from(r.param) {
            Ok(iterations) if PBKDF2_ITERATIONS.contains(&iterations) => written(64, |out| {
                crypto::pbkdf2_hmac_sha512(r.key, r.data, iterations, out)
            }),
            _ => CryptoOut::status(status::INVALID),
        },
        alg::VERIFY_RS256 => rsa_verify(Scheme::Pkcs1Sha256, r),
        alg::VERIFY_RS384 => rsa_verify(Scheme::Pkcs1Sha384, r),
        alg::VERIFY_RS512 => rsa_verify(Scheme::Pkcs1Sha512, r),
        alg::VERIFY_PS256 => rsa_verify(Scheme::PssSha256, r),
        alg::VERIFY_PS384 => rsa_verify(Scheme::PssSha384, r),
        alg::VERIFY_PS512 => rsa_verify(Scheme::PssSha512, r),
        alg::VERIFY_ES256 => verified(if r.key_form == EC_POINT {
            crypto::ecdsa_p256::verify_fixed(r.key, r.data, r.aux)
        } else {
            crypto::ecdsa_p256::verify_fixed_spki(r.key, r.data, r.aux)
        }),
        alg::VERIFY_ES384 => verified(if r.key_form == EC_POINT {
            crypto::ecdsa_p384::verify_fixed(r.key, r.data, r.aux)
        } else {
            crypto::ecdsa_p384::verify_fixed_spki(r.key, r.data, r.aux)
        }),
        alg::VERIFY_ED25519 => verified(ed25519_verify(r)),
        alg::SIGN_RS256 => copied(crypto::rsa::sign_pkcs1_sha256(r.key, r.data)),
        alg::SIGN_ES256 => fixed(|| crypto::ecdsa_p256::from_pkcs8(r.key)?.sign_fixed(r.data)),
        alg::SIGN_ED25519 => {
            fixed(|| Ok(crypto::ed25519::SigningKey::from_pkcs8(r.key)?.sign(r.data)))
        }
        alg::AEAD_SEAL => aead_seal(r),
        alg::AEAD_OPEN => aead_open(r),
        alg::AEAD_SEAL_EXPLICIT => aead_seal_explicit(r),
        alg::AES_CTR => match <&[u8; 16]>::try_from(r.aux) {
            Ok(iv) => written(r.data.len(), |out| {
                crypto::aes_ctr::apply(r.key, iv, r.data, out)
            }),
            Err(_) => CryptoOut::status(status::INVALID),
        },
        // Decrypted plaintext key material uses `written`'s zero-on-drop scratch buffer.
        alg::AES_CBC_ENCRYPT => {
            match (<&[u8; 32]>::try_from(r.key), <&[u8; 16]>::try_from(r.aux)) {
                (Ok(key), Ok(iv)) => written(r.data.len(), |out| {
                    crypto::aes_cbc::encrypt(key, iv, r.data, out)
                }),
                _ => CryptoOut::status(status::INVALID),
            }
        }
        alg::AES_CBC_DECRYPT => {
            match (<&[u8; 32]>::try_from(r.key), <&[u8; 16]>::try_from(r.aux)) {
                (Ok(key), Ok(iv)) => written(r.data.len(), |out| {
                    crypto::aes_cbc::decrypt(key, iv, r.data, out)
                }),
                _ => CryptoOut::status(status::INVALID),
            }
        }
        alg::RSA_OAEP_SHA1_ENCRYPT => copied(crypto::legacy::rsa_oaep_sha1_encrypt(r.key, r.data)),
        _ => CryptoOut::status(status::INVALID),
    }
}

fn rsa_verify(scheme: crypto::rsa::Scheme, r: &Req<'_>) -> CryptoOut {
    verified(match r.key_form {
        key_form::RSA_COMPONENTS => match rsa_components(r.key) {
            Some((n, e)) => crypto::rsa::verify_components(scheme, n, e, r.data, r.aux),
            None => return CryptoOut::status(status::INVALID),
        },
        key_form::RSA_PKCS1_DER => crypto::rsa::verify(scheme, r.key, r.data, r.aux),
        _ => crypto::rsa::verify_spki(scheme, r.key, r.data, r.aux),
    })
}

// `u32 LE n_len || n || e` (`key_form::RSA_COMPONENTS`), both non-empty.
fn rsa_components(key: &[u8]) -> Option<(&[u8], &[u8])> {
    let (n_len, rest) = key.split_first_chunk::<4>()?;
    let (n, e) = rest.split_at_checked(usize::try_from(u32::from_le_bytes(*n_len)).ok()?)?;
    (!n.is_empty() && !e.is_empty()).then_some((n, e))
}

fn ed25519_verify(r: &Req<'_>) -> Result<(), Error> {
    let signature =
        <&[u8; 64]>::try_from(r.aux).map_err(|_| Error::Invalid("Ed25519 signature length"))?;
    let key = if r.key_form == key_form::RAW {
        let raw = <&[u8; 32]>::try_from(r.key).map_err(|_| Error::Invalid("Ed25519 key length"))?;
        crypto::ed25519::VerifyingKey::from_bytes(raw)?
    } else {
        crypto::ed25519::VerifyingKey::from_spki(r.key)?
    };
    key.verify_strict(r.data, signature)
}

/// AES-GCM under a 16- or 32-byte key.
enum Gcm {
    A128(crypto::Aes128Gcm),
    A256(crypto::Aes256Gcm),
}

impl Gcm {
    fn new(key: &[u8]) -> Result<Gcm, Error> {
        if let Ok(key) = <&[u8; 16]>::try_from(key) {
            return crypto::Aes128Gcm::new(key).map(Gcm::A128);
        }
        let key = <&[u8; 32]>::try_from(key).map_err(|_| Error::Invalid("AES-GCM key length"))?;
        crypto::Aes256Gcm::new(key).map(Gcm::A256)
    }
}

/// AEAD_SEAL: the module's nonce. Out = nonce(12) || ciphertext || tag(16).
fn aead_seal(r: &Req<'_>) -> CryptoOut {
    if !r.aux.is_empty() {
        return CryptoOut::status(status::INVALID);
    }
    let gcm = match Gcm::new(r.key) {
        Ok(gcm) => gcm,
        Err(error) => return CryptoOut::status(status_of(error)),
    };
    let Some(len) = r.data.len().checked_add(12 + 16) else {
        return CryptoOut::status(status::LIMIT);
    };
    written(len, |out| {
        let (nonce_out, rest) = out.split_at_mut(12);
        let (body, tag_out) = rest.split_at_mut(r.data.len());
        body.copy_from_slice(r.data);
        let (nonce, tag) = match &gcm {
            Gcm::A128(gcm) => gcm.seal_random_nonce(r.aad, body)?,
            Gcm::A256(gcm) => gcm.seal_random_nonce(r.aad, body)?,
        };
        nonce_out.copy_from_slice(&nonce);
        tag_out.copy_from_slice(&tag);
        Ok(())
    })
}

// AEAD_OPEN: aux = 12-byte nonce, data = ciphertext || tag. Out = plaintext (zeroed on arena exit).
fn aead_open(r: &Req<'_>) -> CryptoOut {
    let Ok(nonce) = <&[u8; 12]>::try_from(r.aux) else {
        return CryptoOut::status(status::INVALID);
    };
    let Some((sealed, tag)) = r.data.split_last_chunk::<16>() else {
        return CryptoOut::status(status::INVALID);
    };
    let gcm = match Gcm::new(r.key) {
        Ok(gcm) => gcm,
        Err(error) => return CryptoOut::status(status_of(error)),
    };
    written(sealed.len(), |out| {
        out.copy_from_slice(sealed);
        match &gcm {
            Gcm::A128(gcm) => gcm.open_in_place(nonce, r.aad, out, tag),
            Gcm::A256(gcm) => gcm.open_in_place(nonce, r.aad, out, tag),
        }
    })
}

/// AEAD_SEAL_EXPLICIT: aux = 12-byte nonce, data = plaintext. Out = ciphertext || tag.
fn aead_seal_explicit(r: &Req<'_>) -> CryptoOut {
    let Ok(nonce) = <&[u8; 12]>::try_from(r.aux) else {
        return CryptoOut::status(status::INVALID);
    };
    let gcm = match Gcm::new(r.key) {
        Ok(gcm) => gcm,
        Err(error) => return CryptoOut::status(status_of(error)),
    };
    let Some(len) = r.data.len().checked_add(16) else {
        return CryptoOut::status(status::LIMIT);
    };
    written(len, |out| {
        let (body, tag_out) = out.split_at_mut(r.data.len());
        body.copy_from_slice(r.data);
        let tag = match &gcm {
            Gcm::A128(gcm) => gcm.seal_in_place(nonce, r.aad, body)?,
            Gcm::A256(gcm) => gcm.seal_in_place(nonce, r.aad, body)?,
        };
        tag_out.copy_from_slice(&tag);
        Ok(())
    })
}
