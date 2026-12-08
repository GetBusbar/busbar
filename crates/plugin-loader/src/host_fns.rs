// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Core's `Host` table (IF §5, §5.2): busbar-plugin-sdk's host-side glue (`host_side::host_vt`) with core's own
//! crypto bodies plugged in. The sdk owns the codec (the arena, `contain`, the entry rules, the HMAC-over-parts
//! framing, the trampolines); this module owns only what is core's: exactly one call of core's crypto facade
//! (`busbar_contract::crypto`, i.e. busbar-crypto) per request, the map from its `Error` to `crypto_status`, and
//! the SHA-256 the redactor's value digest is taken with. [`HOST`] is the one process-wide table every image
//! core opens is handed; [`install`] gives the redactor its hash, with the loader's other sinks.

use core::sync::atomic::Ordering::Relaxed;

use busbar_contract::crypto::{self, Error};
use busbar_plugin_sdk::ffi::Host;
use busbar_plugin_sdk::host::{alg, crypto_status as status, key_form};
use busbar_plugin_sdk::host_side::host_vt::{
    host, CryptoOut, HostCrypto, Req, StreamDigest, HOST_FAULTS, SELF_TEST,
};

/// Core's crypto bodies, through busbar-crypto (round 21: every backend error through the facade's map).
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

    /// rc.2 HOSTDIGEST: the facade's incremental SHA-256, SHA-384 and SHA-512 (`busbar_contract::crypto`'s
    /// `Sha256`/`Sha384`/`Sha512`, the backend's `Sha*State`, backend API 5), the same backend the
    /// one-shot digests use. SHA-1 has no incremental form in the contract (no shipped plugin streams
    /// it), so it is UNAVAILABLE (never served over a buffered copy); MD5 and every other number are no
    /// stream (INVALID).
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

/// One plugin digest stream over the facade's incremental SHA-2. AWS-LC cleanses the digest context when
/// it is dropped, which is how the stream's state is wiped on finish, abort and instance close.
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

/// Gives the sdk's redactor core's SHA-256 for its value digest (`Scrub::register`), once; called with the
/// loader's other process sinks.
pub fn install() {
    busbar_plugin_sdk::host_side::scrub::set_digest(sha256_feed);
}

/// What `scrub` hands a digest: a call that feeds it every slice, in order.
type Feed<'f> = dyn FnMut(&mut dyn FnMut(&[u8])) + 'f;

/// SHA-256 over every slice `feed` hands it, in order.
fn sha256_feed(feed: &mut Feed<'_>) -> [u8; 32] {
    let mut hash = crypto::Sha256::new();
    feed(&mut |bytes| hash.update(bytes));
    hash.finish()
}

/// PBKDF2's iteration bound (§5 `alg::PBKDF2_HMAC_SHA256`, and core 2.2's `alg::PBKDF2_HMAC_SHA512`).
const PBKDF2_ITERATIONS: core::ops::RangeInclusive<u32> = 1..=10_000_000;

/// The one map from the facade's `Error` to `crypto_status` (§5.2). Round 23: a self-test failure is RNG (a
/// backend failure, never a verdict) and the only arm that moves `HOST_FAULTS[SELF_TEST]`; the backend's text
/// is dropped here.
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

/// One output of `len` bytes, written by `write` into a scratch buffer that `CryptoOut`'s drop zeroes.
fn written(len: usize, write: impl FnOnce(&mut [u8]) -> Result<(), Error>) -> CryptoOut {
    CryptoOut::written(len, |out| write(out).map_err(status_of))
}

/// A fixed-size output (digest, MAC, signature).
fn fixed<const N: usize>(call: impl FnOnce() -> Result<[u8; N], Error>) -> CryptoOut {
    written(N, |out| {
        out.copy_from_slice(&call()?);
        Ok(())
    })
}

/// An output the facade returns as its own `Vec` (an RSA signature or ciphertext: public bytes).
fn copied(result: Result<Vec<u8>, Error>) -> CryptoOut {
    match result {
        Ok(bytes) => written(bytes.len(), |out| {
            out.copy_from_slice(&bytes);
            Ok(())
        }),
        Err(error) => CryptoOut::status(status_of(error)),
    }
}

/// A verification: OK or BAD, no output.
fn verified(result: Result<(), Error>) -> CryptoOut {
    CryptoOut::status(result.map_or_else(status_of, |()| status::OK))
}

/// One crypto operation: exactly one `busbar-crypto` call per request (§5.2 table). A `key_form` not listed for
/// the alg, or an alg number §5 does not define, is INVALID before any call. No DER, PEM or JWK parsing and no
/// block-mode or MAC construction here: an RSA_COMPONENTS key is split at its length prefix, nothing more.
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
        // Core 2.2.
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
        // Core 2.2: raw AES-256-CBC. The decrypted output is plaintext key material: `written`'s scratch is zeroed
        // on drop, as AEAD_OPEN's is.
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

/// `u32 LE n_len, n, e` (§5 `key_form::RSA_COMPONENTS`), both non-empty.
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

/// AEAD_OPEN: aux = 12-byte nonce, data = ciphertext || tag. Out = plaintext (zeroed by the arena rule, I11).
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

#[cfg(test)]
mod tests {
    //! The core arms of C-CRYPTO-SELFTEST and C-RANDOM and the crypto KATs (IF §5, §5.2, §14), over the bodies
    //! [`HOST`] points at (moved here from busbar-plugin-sdk's `host_vt` with the bodies).

    use super::*;
    use busbar_plugin_sdk::ffi::{Bytes, Call, CryptoReq, RawOut, Status};
    use busbar_plugin_sdk::host_side::entry;

    fn req<'a>(alg: u32, key_form: u32, key: &'a [u8], data: &'a [u8], aux: &'a [u8]) -> Req<'a> {
        Req {
            alg,
            key_form,
            param: 0,
            key,
            data,
            aux,
            aad: b"",
        }
    }

    /// The bytes of an answer.
    fn bytes(out: CryptoOut) -> Vec<u8> {
        assert_eq!(out.crypto_status(), status::OK, "{out:?}");
        out.bytes().to_vec()
    }

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
            .collect()
    }

    fn faults(index: usize) -> u64 {
        HOST_FAULTS[index].load(Relaxed)
    }

    /// Runs `f` on a fresh thread, so it starts with an empty arena.
    fn fresh<R: Send + 'static>(f: impl FnOnce() -> R + Send + 'static) -> R {
        std::thread::spawn(f).join().expect("test thread")
    }

    /// Runs `f` inside an outermost entry of `slot` (the entry guard sets the owner and resets the arena at its
    /// exit), with `HOST`'s brand.
    fn within<R>(slot: u32, f: impl FnOnce(busbar_plugin_sdk::ffi::Ctx<'_>) -> R) -> R {
        let mut buf = [0u8; 64];
        entry::guard_fixed(slot, 0, &mut buf, |_lease| HOST.scoped(f)).expect("entry")
    }

    #[test]
    fn c_crypto_selftest_answers_rng_and_counts_only_the_self_test() {
        let before = faults(SELF_TEST);
        assert_eq!(status_of(Error::SelfTest("pct")), status::RNG);
        assert_eq!(faults(SELF_TEST), before + 1);
        assert_eq!(status_of(Error::Rng(crypto::RngError)), status::RNG);
        let faults_before = HOST_FAULTS[SELF_TEST].load(Relaxed);
        assert_eq!(status_of(Error::ProviderUnavailable), status::RNG);
        assert_eq!(HOST_FAULTS[SELF_TEST].load(Relaxed), faults_before);
        assert_eq!(status_of(Error::Mismatch), status::BAD);
        assert_eq!(status_of(Error::Invalid("x")), status::INVALID);
        let refused = crypto::Unsupported {
            alg: "HMAC-SHA384",
            backend: crypto::BACKEND,
            reason: "test",
        };
        assert_eq!(status_of(Error::Unsupported(refused)), status::UNAVAILABLE);
        assert_eq!(
            faults(SELF_TEST),
            before + 1,
            "only SelfTest moves the counter"
        );

        // The mapping has no panic path, and `random` reaches the backend through `fill_checked` alone.
        let source = include_str!("host_fns.rs");
        let production = &source[..source.find("#[cfg(test)]\nmod tests").expect("test module")];
        for banned in ["unreachable!(", "panic!(", ".expect(", "crypto::fill("] {
            assert!(!production.contains(banned), "host_fns.rs holds {banned}");
        }
        assert!(production.contains("crypto::fill_checked"));
    }

    #[test]
    fn c_random_answers_distinct_outputs_from_the_backend() {
        fresh(|| {
            within(1, |ctx| {
                let random = HOST.fns().random.expect("random");
                let a = random(ctx, 32).out.get().to_vec();
                let b = random(ctx, 32).out.get().to_vec();
                assert_eq!(a.len(), 32);
                assert_ne!(a, b);
                assert_ne!(a, [0; 32]);
                let full = random(ctx, 65_536);
                assert_eq!(full.status, status::OK);
                assert!(full.out.get().iter().any(|&b| b != 0));
            });
        });
    }

    #[test]
    fn the_host_static_answers_the_published_sha256() {
        fresh(|| {
            let crypto = HOST.fns().crypto.expect("crypto");
            within(3, |ctx| {
                let req = CryptoReq {
                    alg: alg::SHA256,
                    key_form: key_form::RAW,
                    param: 0,
                    key: Bytes::EMPTY,
                    data: Bytes::new(b"abc"),
                    aux: Bytes::EMPTY,
                    aad: Bytes::EMPTY,
                };
                assert_eq!(
                    crypto(ctx, &req).out.get(),
                    unhex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
                );
            });
        });
    }

    #[test]
    fn crypto_key_forms_and_parameters_are_checked_before_any_call() {
        let invalid = CryptoOut::status(status::INVALID);
        let k16 = [7_u8; 16];
        for (alg, form, key, aux) in [
            (alg::HMAC_SHA256, key_form::SPKI_DER, &k16[..], &[][..]),
            (alg::SIGN_ES256, key_form::RAW, &k16[..], &[][..]),
            (alg::VERIFY_ES256, key_form::RAW, &k16[..], &[0; 64][..]),
            (
                alg::RSA_OAEP_SHA1_ENCRYPT,
                key_form::RSA_PKCS1_DER,
                &k16[..],
                &[][..],
            ),
            (7, key_form::RAW, &k16[..], &[][..]),
            (alg::AEAD_SEAL, key_form::RAW, &[1_u8; 20][..], &[][..]),
            (alg::AEAD_SEAL, key_form::RAW, &k16[..], &[0; 12][..]),
            (alg::AEAD_OPEN, key_form::RAW, &k16[..], &[0; 12][..]),
            (alg::AEAD_OPEN, key_form::RAW, &k16[..], &[0; 11][..]),
            (alg::AES_CTR, key_form::RAW, &k16[..], &[0; 15][..]),
            (
                alg::VERIFY_ED25519,
                key_form::RAW,
                &[0; 32][..],
                &[0; 63][..],
            ),
            (
                alg::VERIFY_RS256,
                key_form::RSA_COMPONENTS,
                &[9, 0, 0, 0, 1][..],
                &[][..],
            ),
        ] {
            assert_eq!(
                crypto_body(&req(alg, form, key, b"short", aux)),
                invalid,
                "alg {alg}"
            );
        }
        for iterations in [0, 10_000_001, u64::MAX] {
            let mut r = req(
                alg::PBKDF2_HMAC_SHA256,
                key_form::RAW,
                b"password",
                b"salt",
                b"",
            );
            r.param = iterations;
            assert_eq!(crypto_body(&r), invalid);
        }
        assert_eq!(
            rsa_components(&[1, 0, 0, 0, 0xab, 1, 0, 1]),
            Some((&[0xab][..], &[1, 0, 1][..]))
        );
        assert_eq!(rsa_components(&[2, 0, 0, 0, 0xab, 0xcd]), None);
    }

    #[test]
    fn crypto_round_trips_through_the_facade() {
        fresh(|| {
            let sha = crypto_body(&req(alg::SHA256, key_form::RAW, b"", b"abc", b""));
            assert_eq!(
                bytes(sha),
                unhex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
            );
            let mut r = req(
                alg::PBKDF2_HMAC_SHA256,
                key_form::RAW,
                b"password",
                b"salt",
                b"",
            );
            r.param = 1;
            assert_eq!(
                bytes(crypto_body(&r)),
                unhex("120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b")
            );

            // AEAD: seal, open, tamper.
            let key = [3_u8; 32];
            let sealed = bytes(crypto_body(&req(
                alg::AEAD_SEAL,
                key_form::RAW,
                &key,
                b"plain text",
                b"",
            )));
            assert_eq!(sealed.len(), 12 + 10 + 16);
            let (nonce, body) = sealed.split_at(12);
            let opened = crypto_body(&req(alg::AEAD_OPEN, key_form::RAW, &key, body, nonce));
            assert_eq!(bytes(opened), b"plain text");
            let mut bad = body.to_vec();
            bad[0] ^= 1;
            let refused = crypto_body(&req(alg::AEAD_OPEN, key_form::RAW, &key, &bad, nonce));
            assert_eq!(refused, CryptoOut::status(status::BAD));
            let explicit = bytes(crypto_body(&req(
                alg::AEAD_SEAL_EXPLICIT,
                key_form::RAW,
                &[4; 16],
                b"srtp",
                &[9; 12],
            )));
            let back = crypto_body(&req(
                alg::AEAD_OPEN,
                key_form::RAW,
                &[4; 16],
                &explicit,
                &[9; 12],
            ));
            assert_eq!(bytes(back), b"srtp");

            // AES-CTR is its own inverse.
            let once = bytes(crypto_body(&req(
                alg::AES_CTR,
                key_form::RAW,
                &[5; 16],
                b"counter mode",
                &[0; 16],
            )));
            let twice = crypto_body(&req(alg::AES_CTR, key_form::RAW, &[5; 16], &once, &[0; 16]));
            assert_eq!(bytes(twice), b"counter mode");

            // Sign and verify: P-256 from PKCS#8, Ed25519 from a raw public key.
            let pkcs8 = crypto::ecdsa_p256::generate_pkcs8().expect("P-256 key");
            let point = crypto::ecdsa_p256::from_pkcs8(&pkcs8)
                .expect("P-256 key")
                .public_key();
            let sig = bytes(crypto_body(&req(
                alg::SIGN_ES256,
                key_form::PKCS8,
                &pkcs8,
                b"msg",
                b"",
            )));
            let ok = crypto_body(&req(
                alg::VERIFY_ES256,
                key_form::EC_POINT,
                &point,
                b"msg",
                &sig,
            ));
            assert_eq!(ok, CryptoOut::status(status::OK));
            let no = crypto_body(&req(
                alg::VERIFY_ES256,
                key_form::EC_POINT,
                &point,
                b"msh",
                &sig,
            ));
            assert_eq!(no, CryptoOut::status(status::BAD));
            let ed = crypto::ed25519::SigningKey::generate().expect("Ed25519 key");
            let public = ed.verifying_key().to_bytes();
            let signature = ed.sign(b"msg");
            let ok = crypto_body(&req(
                alg::VERIFY_ED25519,
                key_form::RAW,
                &public,
                b"msg",
                &signature,
            ));
            assert_eq!(ok, CryptoOut::status(status::OK));
            let no = crypto_body(&req(
                alg::VERIFY_ED25519,
                key_form::RAW,
                &public,
                b"msh",
                &signature,
            ));
            assert_eq!(no, CryptoOut::status(status::BAD));
        });
    }

    /// One HMAC_PARTS service call through `HOST`'s service entry, inside an entry: the entry status and what was
    /// written into an answer block of `room` bytes.
    fn hmac_parts(alg: u32, key: &[u8], parts: &[&[u8]], room: usize) -> (Status, Vec<u8>) {
        let head = alg.to_le_bytes();
        let mut blobs = vec![Bytes::new(key)];
        blobs.extend(parts.iter().map(|part| Bytes::new(part)));
        let call = Call::new(0, &head, &[], &blobs);
        let mut block = vec![0xa5_u8; room];
        let mut out = RawOut::over(&mut block);
        let service = HOST.fns().service.expect("service");
        let status = within(7, |ctx| {
            service(
                ctx,
                busbar_plugin_sdk::host::core_service::HMAC_PARTS,
                &call,
                &mut out,
            )
        });
        let written = out.len();
        (status, block[..written].to_vec())
    }

    /// An OK answer: the OK `crypto_status`, then `tag`.
    fn ok_tag(tag: &[u8]) -> (Status, Vec<u8>) {
        let mut block = status::OK.to_le_bytes().to_vec();
        block.extend_from_slice(tag);
        (Status::OK, block)
    }

    /// E.1: the service's MAC of the parts is the one-shot MAC of their concatenation, wherever the message
    /// is cut, by the published answers of RFC 4231 (test cases 1, 2, 3 and 7).
    #[test]
    fn hmac_parts_is_the_one_shot_mac_of_the_concatenation_at_every_cut() {
        fresh(|| {
            let long_key = [0xaa_u8; 131];
            let vectors: [(&[u8], Vec<u8>, &str); 4] = [
                (
                    &[0x0b; 20],
                    b"Hi There".to_vec(),
                    "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
                ),
                (
                    b"Jefe",
                    b"what do ya want for nothing?".to_vec(),
                    "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
                ),
                (
                    &[0xaa; 20],
                    vec![0xdd; 50],
                    "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
                ),
                (
                    &long_key,
                    b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.".to_vec(),
                    "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
                ),
            ];
            {
                for (key, msg, tag) in &vectors {
                    let (key, msg): (&[u8], &[u8]) = (key, msg);
                    let want = ok_tag(&unhex(tag));
                    let one_shot =
                        crypto_body(&req(alg::HMAC_SHA256, key_form::RAW, key, msg, b""));
                    assert_eq!(ok_tag(&bytes(one_shot)), want);
                    assert_eq!(hmac_parts(alg::HMAC_SHA256, key, &[msg], 80), want);
                    for i in 0..=msg.len() {
                        let (head, tail) = msg.split_at(i);
                        assert_eq!(
                            hmac_parts(alg::HMAC_SHA256, key, &[head, tail], 80),
                            want,
                            "cut at {i}"
                        );
                        for j in 0..=tail.len() {
                            let (mid, end) = tail.split_at(j);
                            assert_eq!(
                                hmac_parts(alg::HMAC_SHA256, key, &[head, b"", mid, end], 80),
                                want,
                                "cut at {i} and {}",
                                i + j
                            );
                        }
                    }
                    // The most parts one call takes: seven single bytes and the rest (the vectors are longer).
                    let (singles, rest) =
                        msg.split_at(busbar_plugin_sdk::host::core_service::HMAC_PARTS_MAX - 1);
                    let mut most: Vec<&[u8]> = singles.chunks(1).collect();
                    most.push(rest);
                    assert_eq!(hmac_parts(alg::HMAC_SHA256, key, &most, 80), want);
                }
            }
        });
    }

    #[test]
    fn hmac_parts_of_no_parts_and_of_empty_parts_is_the_mac_of_the_empty_message() {
        fresh(|| {
            {
                let key = [0x0b_u8; 20];
                let want = ok_tag(&unhex(
                    "999a901219f032cd497cadb5e6051e97b6a29ab297bd6ae722bd6062a2f59542",
                ));
                assert_eq!(hmac_parts(alg::HMAC_SHA256, &key, &[], 80), want);
                assert_eq!(hmac_parts(alg::HMAC_SHA256, &key, &[b""], 80), want);
                assert_eq!(
                    hmac_parts(alg::HMAC_SHA256, &key, &[b"", b"", b""], 80),
                    want
                );
                // The smallest block that holds the answer: the status and the 32-byte tag, exactly.
                assert_eq!(hmac_parts(alg::HMAC_SHA256, &key, &[], 36), want);
            }
        });
    }

    /// HOSTDIGEST over core's real backend: a plugin's SHA-256 stream, fed in chunks across separate
    /// entries of its instance, is the facade's one-shot SHA-256 of the whole message (and the FIPS 180-2
    /// "abc" vector); SHA-1 streams are UNAVAILABLE (one-shot only), MD5 INVALID.
    #[test]
    fn a_sha256_stream_over_the_backend_is_the_one_shot_digest() {
        use busbar_plugin_sdk::host::{CryptoErr, Digest, Hash, HostExt as _};
        use busbar_plugin_sdk::host_side::digest_streams::open_count;
        fresh(|| {
            let slot = 0x00B0_0001;
            let mut abc = within(slot, |_| HOST.hash_stream(Hash::Sha256)).expect("a stream");
            for chunk in [&b"a"[..], b"", b"bc"] {
                within(slot, |_| abc.update(chunk)).expect("an update");
            }
            let mut out = Digest::empty();
            within(slot, |_| abc.finish_into(&mut out)).expect("the digest");
            assert_eq!(
                out.as_slice(),
                unhex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
            );

            let message: Vec<u8> = (0..100_003_u32).map(|i| (i % 251) as u8).collect();
            within(slot, |_| {
                let mut stream = HOST.hash_stream(Hash::Sha256).expect("a stream");
                for chunk in message.chunks(4_093) {
                    assert_eq!(stream.update(chunk), Ok(()));
                }
                let mut streamed = Digest::empty();
                assert_eq!(stream.finish_into(&mut streamed), Ok(()));
                assert_eq!(streamed.as_slice(), crypto::sha256(&message));
                let mut one_shot = Digest::empty();
                assert_eq!(
                    HOST.digest_into(Hash::Sha256, &message, &mut one_shot),
                    Ok(())
                );
                assert_eq!(streamed.as_slice(), one_shot.as_slice());

                // No shipped plugin streams SHA-1 (all its uses hash one small buffer): one-shot only.
                assert_eq!(
                    HOST.hash_stream(Hash::Sha1).err(),
                    Some(CryptoErr::Unavailable)
                );
                assert_eq!(HOST.hash_stream(Hash::Md5).err(), Some(CryptoErr::Invalid));
            });
            assert_eq!(open_count(slot), 0);
        });
    }

    /// HOSTDIGEST (backend API 5): SHA-384 and SHA-512 streams over the backend's incremental states are
    /// the one-shot digests of the whole message, and the FIPS 180-2 "abc" vectors.
    #[test]
    fn sha384_and_sha512_streams_over_the_backend_are_the_one_shot_digests() {
        use busbar_plugin_sdk::host::{Digest, Hash, HostExt as _};
        use busbar_plugin_sdk::host_side::digest_streams::open_count;
        fresh(|| {
            let slot = 0x00B0_0002;
            let message: Vec<u8> = (0..70_001_u32).map(|i| (i % 253) as u8).collect();
            for (h, abc) in [
                (
                    Hash::Sha384,
                    "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed\
                     8086072ba1e7cc2358baeca134c825a7",
                ),
                (
                    Hash::Sha512,
                    "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
                     2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
                ),
            ] {
                within(slot, |_| {
                    let mut stream = HOST.hash_stream(h).expect("a stream");
                    for chunk in message.chunks(1_021) {
                        assert_eq!(stream.update(chunk), Ok(()));
                    }
                    let mut streamed = Digest::empty();
                    assert_eq!(stream.finish_into(&mut streamed), Ok(()));
                    let mut one_shot = Digest::empty();
                    assert_eq!(HOST.digest_into(h, &message, &mut one_shot), Ok(()));
                    assert_eq!(streamed.as_slice(), one_shot.as_slice(), "{h:?}");

                    let mut stream = HOST.hash_stream(h).expect("a stream");
                    assert_eq!(stream.update(b"ab"), Ok(()));
                    assert_eq!(stream.update(b"c"), Ok(()));
                    let mut out = Digest::empty();
                    assert_eq!(stream.finish_into(&mut out), Ok(()));
                    assert_eq!(out.as_slice(), unhex(abc), "{h:?} of abc");
                });
            }
            assert_eq!(open_count(slot), 0);
        });
    }

    /// HOSTDIGEST: a stream's state lives in the process-wide table and is reached from any worker
    /// thread, so every facade incremental digest core streams over must be `Send`. Checked by the
    /// compiler: this does not build if one is not.
    #[test]
    fn the_streamed_backend_states_are_send() {
        fn send<T: Send + 'static>() {}
        send::<crypto::Sha256>();
        send::<crypto::Sha384>();
        send::<crypto::Sha512>();
    }

    /// HOSTDIGEST: releasing an instance's slot wipes every stream it left open, so the slot's next lease
    /// starts with none and reaches none of them.
    #[test]
    fn releasing_a_slot_wipes_the_streams_its_instance_left_open() {
        use crate::instance::{ErrorBook, SlotRecord, SlotTable};
        use busbar_plugin_sdk::host::{Hash, HostExt as _};
        use busbar_plugin_sdk::host_side::digest_streams::open_count;
        use busbar_plugin_sdk::host_side::scrub::Scrub;
        use busbar_plugin_sdk::types::KindCode;
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;

        fresh(|| {
            let record = || SlotRecord {
                kind: KindCode::Export,
                name: Arc::from("streams"),
                scrub: Arc::new(Scrub::new()),
                errors: &ErrorBook::None,
                undeclared_warned: AtomicBool::new(false),
            };
            let table = Arc::new(SlotTable::new());
            let lease = table.alloc(record(), &[5_000_000; 64]);
            let slot = lease.slot();
            let streams: Vec<_> = (0..3)
                .map(|_| within(slot, |_| HOST.hash_stream(Hash::Sha256)).expect("a stream"))
                .collect();
            assert_eq!(open_count(slot), 3);
            drop(lease);
            assert_eq!(open_count(slot), 0, "the release wiped them");
            let next = table.alloc(record(), &[5_000_000; 64]);
            assert_eq!(next.slot(), slot, "the slot is leased again");
            for mut stream in streams {
                assert!(within(slot, |_| stream.update(b"x")).is_err());
            }
            assert_eq!(open_count(slot), 0);
        });
    }

    /// Core 2.2 (owner, rc1 stage 2): PBKDF2-HMAC-SHA512 and raw AES-256-CBC, each exactly one facade call. Known
    /// answers: PBKDF2-HMAC-SHA512 over RFC 6070's long inputs (c = 4096, inside SP 800-132, so every backend
    /// answers), NIST SP 800-38A F.2.5 (encrypt) and F.2.6 (decrypt). The iteration bound, the RAW key form, a
    /// 32-byte key, a 16-byte IV in `aux` and whole blocks are checked; anything else is INVALID. A number beside
    /// them stays INVALID, as a core 2.1 Engine answers all three.
    #[test]
    fn core_2_2_pbkdf2_sha512_and_aes_cbc_answer_through_the_facade() {
        let password: &[u8] = b"passwordPASSWORDpassword";
        let salt: &[u8] = b"saltSALTsaltSALTsaltSALTsaltSALTsalt";
        let pbkdf2 = |param: u64, form: u32| {
            crypto_body(&Req {
                param,
                ..req(33, form, password, salt, b"")
            })
        };
        assert_eq!(
            bytes(pbkdf2(4096, key_form::RAW)),
            unhex("8c0511f4c6e597c6ac6315d8f0362e225f3c501495ba23b868c005174dc4ee71115b59f9e60cd9532fa33e0f75aefe30225c583a186cd82bd4daea9724a3d3b8")
        );
        for param in [0, 10_000_001, u64::from(u32::MAX) + 1] {
            assert_eq!(
                pbkdf2(param, key_form::RAW).crypto_status(),
                status::INVALID,
                "{param}"
            );
        }
        assert_eq!(
            pbkdf2(4096, key_form::SPKI_DER).crypto_status(),
            status::INVALID
        );

        let key = unhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
        let iv = unhex("000102030405060708090a0b0c0d0e0f");
        let pt = unhex(concat!(
            "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51",
            "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710"
        ));
        let ct = unhex(concat!(
            "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d",
            "39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b"
        ));
        let enc = crypto_body(&req(100, key_form::RAW, &key, &pt, &iv));
        assert_eq!(bytes(enc), ct, "F.2.5");
        let dec = crypto_body(&req(101, key_form::RAW, &key, &ct, &iv));
        assert_eq!(bytes(dec), pt, "F.2.6");
        for cbc in [100, 101] {
            for (form, k, data, aux) in [
                (key_form::SPKI_DER, &key[..], &pt[..], &iv[..]),
                (key_form::RAW, &key[..16], &pt[..], &iv[..]),
                (key_form::RAW, &key[..], &pt[..], &iv[..12]),
                (key_form::RAW, &key[..], &pt[..], &[][..]),
                (key_form::RAW, &key[..], &pt[..17], &iv[..]),
            ] {
                assert_eq!(
                    crypto_body(&req(cbc, form, k, data, aux)).crypto_status(),
                    status::INVALID,
                    "alg {cbc}: form {form}, key {}, data {}, aux {}",
                    k.len(),
                    data.len(),
                    aux.len()
                );
            }
        }
        for unknown in [34, 102, 103] {
            assert_eq!(
                crypto_body(&req(unknown, key_form::RAW, &key, &pt, &iv)).crypto_status(),
                status::INVALID,
                "alg {unknown} is no algorithm"
            );
        }
    }
}
