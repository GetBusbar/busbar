// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The host crypto bodies (IF §5.2): the one part of the host table that is core's. Each algorithm is exactly
//! one `busbar-crypto` call; an algorithm or key form this table does not serve is INVALID before any call.

use core::sync::atomic::Ordering::Relaxed;

use busbar_crypto::{self as crypto, Error};
use busbar_plugin_sdk::host::{alg, crypto_status as cs, key_form};
use busbar_plugin_sdk::host_side::host_vt::{HOST_FAULTS, SELF_TEST};
use busbar_plugin_sdk::host_side::{CryptoOut, HostCrypto, Req, StreamDigest};

/// PBKDF2 iteration ceiling (§5 `alg::PBKDF2_HMAC_SHA256` and core 2.2 `alg::PBKDF2_HMAC_SHA512`).
const PBKDF2_ITERATIONS: core::ops::RangeInclusive<u32> = 1..=10_000_000;

/// The linked crypto backend's name and optional root config section (`busbar-config` reads them through host).
pub const BACKEND: &str = crypto::BACKEND;
pub const CONFIG_SECTION: Option<&'static str> = crypto::CONFIG_SECTION;

pub fn accept_section(block: Option<&str>) -> Result<(), String> {
    crypto::accept_section(block).map_err(|e| e.to_string())
}

/// Whether `raw` is an Ed25519 public key that is a point on the curve (rc1's `signed::root_key` check): config judges a
/// `trust:` root key with it at load, as the trust book reads it.
pub fn ed25519_point(raw: &[u8; 32]) -> bool {
    crypto::ed25519::validate_public_key(raw).is_ok()
        && crypto::ed25519::VerifyingKey::from_bytes(raw).is_ok()
}

/// Gives the SDK's redactor core's SHA-256 for its value digest once per process.
pub fn install() {
    busbar_plugin_sdk::host_side::scrub::set_digest(sha256_feed);
}

type Feed<'f> = dyn FnMut(&mut dyn FnMut(&[u8])) + 'f;

fn sha256_feed(feed: &mut Feed<'_>) -> [u8; 32] {
    let mut hash = crypto::Sha256::new();
    feed(&mut |bytes| hash.update(bytes));
    hash.finish()
}

/// rc3's crypto bodies over the `busbar-crypto` facade.
#[derive(Debug)]
pub struct Core;

/// The facade's error as the `crypto_status` a plugin sees.
fn status(e: Error) -> u32 {
    match e {
        Error::Mismatch => cs::BAD,
        Error::Invalid(_) => cs::INVALID,
        Error::Unsupported(_) => cs::UNAVAILABLE,
        Error::Rng(_) | Error::ProviderUnavailable => cs::RNG,
        Error::SelfTest(_) => {
            HOST_FAULTS[SELF_TEST].fetch_add(1, Relaxed);
            cs::RNG
        }
    }
}

fn written(len: usize, write: impl FnOnce(&mut [u8]) -> Result<(), Error>) -> CryptoOut {
    CryptoOut::written(len, |out| write(out).map_err(status))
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
        Err(e) => CryptoOut::status(status(e)),
    }
}

fn verified(result: Result<(), Error>) -> CryptoOut {
    CryptoOut::status(result.map_or_else(status, |()| cs::OK))
}

enum Stream {
    Sha256(crypto::Sha256),
    Sha384(crypto::Sha384),
    Sha512(crypto::Sha512),
}

impl StreamDigest for Stream {
    fn update(&mut self, data: &[u8]) {
        match self {
            Stream::Sha256(h) => h.update(data),
            Stream::Sha384(h) => h.update(data),
            Stream::Sha512(h) => h.update(data),
        }
    }

    fn finish(self: Box<Self>) -> CryptoOut {
        match *self {
            Stream::Sha256(h) => fixed(|| Ok(h.finish())),
            Stream::Sha384(h) => fixed(|| Ok(h.finish())),
            Stream::Sha512(h) => fixed(|| Ok(h.finish())),
        }
    }
}

fn rsa_components(key: &[u8]) -> Option<(&[u8], &[u8])> {
    let (n_len, rest) = key.split_first_chunk::<4>()?;
    let (n, e) = rest.split_at_checked(usize::try_from(u32::from_le_bytes(*n_len)).ok()?)?;
    (!n.is_empty() && !e.is_empty()).then_some((n, e))
}

fn rsa_verify(scheme: crypto::rsa::Scheme, r: &Req<'_>) -> CryptoOut {
    verified(match r.key_form {
        key_form::RSA_COMPONENTS => match rsa_components(r.key) {
            Some((n, e)) => crypto::rsa::verify_components(scheme, n, e, r.data, r.aux),
            None => return CryptoOut::status(cs::INVALID),
        },
        key_form::RSA_PKCS1_DER => crypto::rsa::verify(scheme, r.key, r.data, r.aux),
        _ => crypto::rsa::verify_spki(scheme, r.key, r.data, r.aux),
    })
}

fn ed25519_verify(r: &Req<'_>) -> Result<(), Error> {
    let sig =
        <&[u8; 64]>::try_from(r.aux).map_err(|_| Error::Invalid("Ed25519 signature length"))?;
    let key = if r.key_form == key_form::RAW {
        let raw = <&[u8; 32]>::try_from(r.key).map_err(|_| Error::Invalid("Ed25519 key length"))?;
        crypto::ed25519::VerifyingKey::from_bytes(raw)?
    } else {
        crypto::ed25519::VerifyingKey::from_spki(r.key)?
    };
    key.verify_strict(r.data, sig)
}

enum Gcm {
    A128(crypto::Aes128Gcm),
    A256(crypto::Aes256Gcm),
}

impl Gcm {
    fn new(key: &[u8]) -> Result<Self, Error> {
        if let Ok(key) = <&[u8; 16]>::try_from(key) {
            return crypto::Aes128Gcm::new(key).map(Self::A128);
        }
        let key = <&[u8; 32]>::try_from(key).map_err(|_| Error::Invalid("AES-GCM key length"))?;
        crypto::Aes256Gcm::new(key).map(Self::A256)
    }
}

#[derive(Default)]
struct SealGcmCache {
    entries: std::collections::HashMap<[u8; 32], std::sync::Arc<Gcm>>,
    order: std::collections::VecDeque<[u8; 32]>,
}

static SEAL_GCM_CACHE: std::sync::LazyLock<std::sync::Mutex<SealGcmCache>> =
    std::sync::LazyLock::new(Default::default);

fn cached_seal_gcm(key: &[u8]) -> Result<std::sync::Arc<Gcm>, u32> {
    const MAX_CACHED_KEYS: usize = 1024;
    let id = crypto::sha256_parts(&[&(key.len() as u64).to_be_bytes(), key]);
    let mut cache = crate::lock_of(&SEAL_GCM_CACHE);
    if let Some(existing) = cache.entries.get(&id) {
        return Ok(std::sync::Arc::clone(existing));
    }
    let gcm = std::sync::Arc::new(Gcm::new(key).map_err(status)?);
    while cache.entries.len() >= MAX_CACHED_KEYS {
        if let Some(old) = cache.order.pop_front() {
            cache.entries.remove(&old);
        } else {
            break;
        }
    }
    cache.order.push_back(id);
    cache.entries.insert(id, std::sync::Arc::clone(&gcm));
    Ok(gcm)
}

fn aead_seal(r: &Req<'_>) -> CryptoOut {
    if !r.aux.is_empty() {
        return CryptoOut::status(cs::INVALID);
    }
    let gcm = match cached_seal_gcm(r.key) {
        Ok(g) => g,
        Err(code) => return CryptoOut::status(code),
    };
    let Some(len) = r.data.len().checked_add(12 + 16) else {
        return CryptoOut::status(cs::LIMIT);
    };
    written(len, |out| {
        let (nonce_out, rest) = out.split_at_mut(12);
        let (body, tag_out) = rest.split_at_mut(r.data.len());
        body.copy_from_slice(r.data);
        let (nonce, tag) = match &*gcm {
            Gcm::A128(g) => g.seal_random_nonce(r.aad, body)?,
            Gcm::A256(g) => g.seal_random_nonce(r.aad, body)?,
        };
        nonce_out.copy_from_slice(&nonce);
        tag_out.copy_from_slice(&tag);
        Ok(())
    })
}

fn aead_open(r: &Req<'_>) -> CryptoOut {
    let Ok(nonce) = <&[u8; 12]>::try_from(r.aux) else {
        return CryptoOut::status(cs::INVALID);
    };
    let Some((sealed, tag)) = r.data.split_last_chunk::<16>() else {
        return CryptoOut::status(cs::INVALID);
    };
    let gcm = match Gcm::new(r.key) {
        Ok(g) => g,
        Err(e) => return CryptoOut::status(status(e)),
    };
    written(sealed.len(), |out| {
        out.copy_from_slice(sealed);
        match &gcm {
            Gcm::A128(g) => g.open_in_place(nonce, r.aad, out, tag),
            Gcm::A256(g) => g.open_in_place(nonce, r.aad, out, tag),
        }
    })
}

fn aead_seal_explicit(r: &Req<'_>) -> CryptoOut {
    let Ok(nonce) = <&[u8; 12]>::try_from(r.aux) else {
        return CryptoOut::status(cs::INVALID);
    };
    let gcm = match Gcm::new(r.key) {
        Ok(g) => g,
        Err(e) => return CryptoOut::status(status(e)),
    };
    let Some(len) = r.data.len().checked_add(16) else {
        return CryptoOut::status(cs::LIMIT);
    };
    written(len, |out| {
        let (body, tag_out) = out.split_at_mut(r.data.len());
        body.copy_from_slice(r.data);
        let tag = match &gcm {
            Gcm::A128(g) => g.seal_in_place(nonce, r.aad, body)?,
            Gcm::A256(g) => g.seal_in_place(nonce, r.aad, body)?,
        };
        tag_out.copy_from_slice(&tag);
        Ok(())
    })
}

impl HostCrypto for Core {
    fn crypto(r: &Req<'_>) -> CryptoOut {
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
            _ => return CryptoOut::status(cs::INVALID),
        };
        if !forms.is_empty() && !forms.contains(&r.key_form) {
            return CryptoOut::status(cs::INVALID);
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
                Ok(n) if PBKDF2_ITERATIONS.contains(&n) => {
                    written(32, |out| crypto::pbkdf2_hmac_sha256(r.key, r.data, n, out))
                }
                _ => CryptoOut::status(cs::INVALID),
            },
            alg::PBKDF2_HMAC_SHA512 => match u32::try_from(r.param) {
                Ok(n) if PBKDF2_ITERATIONS.contains(&n) => {
                    written(64, |out| crypto::pbkdf2_hmac_sha512(r.key, r.data, n, out))
                }
                _ => CryptoOut::status(cs::INVALID),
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
                Err(_) => CryptoOut::status(cs::INVALID),
            },
            alg::AES_CBC_ENCRYPT => {
                match (<&[u8; 32]>::try_from(r.key), <&[u8; 16]>::try_from(r.aux)) {
                    (Ok(key), Ok(iv)) => written(r.data.len(), |out| {
                        crypto::aes_cbc::encrypt(key, iv, r.data, out)
                    }),
                    _ => CryptoOut::status(cs::INVALID),
                }
            }
            alg::AES_CBC_DECRYPT => {
                match (<&[u8; 32]>::try_from(r.key), <&[u8; 16]>::try_from(r.aux)) {
                    (Ok(key), Ok(iv)) => written(r.data.len(), |out| {
                        crypto::aes_cbc::decrypt(key, iv, r.data, out)
                    }),
                    _ => CryptoOut::status(cs::INVALID),
                }
            }
            alg::RSA_OAEP_SHA1_ENCRYPT => {
                copied(crypto::legacy::rsa_oaep_sha1_encrypt(r.key, r.data))
            }
            _ => CryptoOut::status(cs::INVALID),
        }
    }

    fn random(out: &mut [u8]) -> Result<(), u32> {
        crypto::fill_checked(out).map_err(status)
    }

    fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> Result<[u8; 32], u32> {
        crypto::hmac_sha256_parts(key, parts).map_err(status)
    }

    fn digest_stream(digest: u32) -> Result<Box<dyn StreamDigest>, u32> {
        match digest {
            alg::SHA256 => Ok(Box::new(Stream::Sha256(crypto::Sha256::new()))),
            alg::SHA384 => Ok(Box::new(Stream::Sha384(crypto::Sha384::new()))),
            alg::SHA512 => Ok(Box::new(Stream::Sha512(crypto::Sha512::new()))),
            alg::SHA1 => Err(cs::UNAVAILABLE),
            _ => Err(cs::INVALID),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(alg: u32, key: &'static [u8], data: &'static [u8]) -> Req<'static> {
        Req {
            alg,
            key_form: 0,
            param: 0,
            key,
            data,
            aux: &[],
            aad: &[],
        }
    }

    #[test]
    fn sha256_is_the_facades_digest() {
        let out = Core::crypto(&req(alg::SHA256, &[], b"abc"));
        assert_eq!(out.bytes(), crypto::sha256(b"abc"));
    }

    #[test]
    fn digest_stream_matches_one_shot_sha256() {
        let mut s = Core::digest_stream(alg::SHA256).expect("sha256 stream");
        s.update(b"ab");
        s.update(b"c");
        assert_eq!(s.finish().bytes(), crypto::sha256(b"abc"));
    }

    #[test]
    fn an_unserved_algorithm_is_invalid_with_no_output() {
        let out = Core::crypto(&req(0xffff, &[], b"abc"));
        assert!(out.bytes().is_empty());
    }

    #[test]
    fn random_fills_the_buffer() {
        let mut a = [0u8; 32];
        Core::random(&mut a).expect("random");
        assert_ne!(a, [0u8; 32]);
    }

    #[test]
    fn aead_seal_reuses_persistent_gcm_instance_per_key() {
        let key = [0x42u8; 32];
        let a = cached_seal_gcm(&key).expect("first gcm");
        let b = cached_seal_gcm(&key).expect("second gcm");
        assert!(
            std::sync::Arc::ptr_eq(&a, &b),
            "AEAD_SEAL must reuse persistent Gcm instance so SP 800-38D counter is never reset"
        );
        for i in 0u32..1100 {
            let mut k = [0u8; 32];
            k[..4].copy_from_slice(&i.to_le_bytes());
            k[4] = 0x99;
            assert!(
                cached_seal_gcm(&k).is_ok(),
                "AEAD_SEAL cache must evict FIFO past 1024 keys instead of returning LIMIT"
            );
        }
    }
}
