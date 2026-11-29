// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

// shared by several test binaries; each uses a subset
#![allow(dead_code)]

//! The test caller's media-stack crypto. The webrtc framer runs str0m with DTLS handed to the host; a far
//! end has to run DTLS itself, so the caller runs str0m's own DTLS engine (dimpl) on a provider whose
//! every primitive is the engine's crypto facade (`busbar_contract::crypto`, AWS-LC): P-256 ECDHE and
//! ECDSA, AES-GCM, SHA-2 and HMAC. No other crypto library enters the test graph.
//!
//! Only what a WebRTC handshake on loopback needs: DTLS 1.2 `ECDHE_ECDSA_AES128_GCM_SHA256` on P-256 (and
//! the DTLS 1.3 `AES_128_GCM_SHA256` suite dimpl's provider check requires to exist), a self-signed P-256
//! certificate minted here, and the SRTP ciphers str0m asks for once keys are exported.

use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::time::Instant;

use busbar_contract::crypto as c;
use dimpl::crypto::{
    Aad, ActiveKeyExchange, Buf, Cipher, CryptoProvider as DtlsCrypto, Dtls12CipherSuite,
    Dtls13CipherSuite, HashAlgorithm, HashContext, HashProvider, HmacProvider, KeyProvider,
    NamedGroup, Nonce, SecureRandom, SignatureAlgorithm, SignatureVerifier, SigningKey,
    SupportedDtls12CipherSuite, SupportedDtls13CipherSuite, SupportedKxGroup, TmpBuf,
};
use dimpl::{CryptoError as DimplError, CryptoOperation};
use str0m::crypto::dtls::{
    DtlsCert, DtlsImplError, DtlsInstance, DtlsOutput, DtlsProvider, DtlsVersion, KeyingMaterial,
    ProtocolVersion, SrtpProfile,
};
use str0m::crypto::{
    AeadAes128GcmCipher, AeadAes256GcmCipher, Aes128CmSha1_80Cipher, CryptoError, CryptoProvider,
    Sha1HmacProvider, Sha256Provider, SrtpProvider, SupportedAeadAes128Gcm, SupportedAeadAes256Gcm,
    SupportedAes128CmSha1_80,
};

/// The AES-GCM tag length, bytes.
const TAG: usize = 16;

/// The media stack's crypto provider for one caller or provider peer.
pub(super) fn provider() -> CryptoProvider {
    CryptoProvider {
        srtp_provider: &Srtp,
        sha1_hmac_provider: &Sha1,
        sha256_provider: &Sha256,
        dtls_provider: &Dtls,
    }
}

/// The random source str0m's non-DTLS draws (ICE credentials, SSRCs) read: the facade's.
pub(super) fn fill(buf: &mut [u8]) {
    c::fill(buf).expect("the crypto facade's random source");
}

// ---- The certificate ------------------------------------------------------------------------------

/// DER SEQUENCE.
const SEQ: u8 = 0x30;
/// The contents of the `AlgorithmIdentifier` of a P-256 public key: id-ecPublicKey, prime256v1.
const EC_P256_ALG: [u8; 19] = [
    0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d,
    0x03, 0x01, 0x07,
];
/// ecdsa-with-SHA256.
const ECDSA_SHA256_OID: [u8; 8] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
/// id-at-commonName.
const CN_OID: [u8; 3] = [0x55, 0x04, 0x03];

/// One DER TLV.
fn der(tag: u8, body: &[u8]) -> Vec<u8> {
    let n = body.len();
    let mut out = Vec::with_capacity(n + 4);
    out.push(tag);
    if n < 0x80 {
        out.push(n as u8);
    } else if n <= 0xff {
        out.extend_from_slice(&[0x81, n as u8]);
    } else {
        out.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]);
    }
    out.extend_from_slice(body);
    out
}

/// A fresh self-signed X.509 v3 certificate on a fresh P-256 key (the key as PKCS#8 DER): what a
/// browser presents. The far end checks it only against the fingerprint in the description.
pub(super) fn mint() -> DtlsCert {
    let pkcs8 = c::ecdsa_p256::generate_pkcs8().expect("a P-256 key from the crypto facade");
    let key = c::ecdsa_p256::from_pkcs8(&pkcs8).expect("the P-256 key just generated");
    let point = key.public_key();
    let mut serial = [0_u8; 8];
    fill(&mut serial);
    // A positive, minimally encoded INTEGER.
    serial[0] = (serial[0] & 0x7f) | 0x01;

    let name = der(
        SEQ,
        &der(
            0x31,
            &der(
                SEQ,
                &[der(0x06, &CN_OID), der(0x0c, b"busbar-e2e-peer")].concat(),
            ),
        ),
    );
    let validity = der(
        SEQ,
        &[der(0x17, b"200101000000Z"), der(0x17, b"491231235959Z")].concat(),
    );
    let sig_alg = der(SEQ, &der(0x06, &ECDSA_SHA256_OID));
    let mut bits = vec![0_u8];
    bits.extend_from_slice(&point);
    let spki = der(SEQ, &[der(SEQ, &EC_P256_ALG), der(0x03, &bits)].concat());
    let tbs = der(
        SEQ,
        &[
            der(0xa0, &der(0x02, &[2])),
            der(0x02, &serial),
            sig_alg.clone(),
            name.clone(),
            validity,
            name,
            spki,
        ]
        .concat(),
    );
    let signature = key.sign_asn1(&tbs).expect("the certificate signed");
    let mut sig_bits = vec![0_u8];
    sig_bits.extend_from_slice(&signature);
    let certificate = der(SEQ, &[tbs, sig_alg, der(0x03, &sig_bits)].concat());
    DtlsCert {
        certificate,
        private_key: pkcs8,
    }
}

/// One DER TLV off the front of `input`: (tag, contents, the rest).
fn tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let len = rest[..n]
            .iter()
            .fold(0_usize, |acc, b| (acc << 8) | usize::from(*b));
        (len, &rest[n..])
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

/// The SEC 1 uncompressed point of a certificate's P-256 public key; `None` for anything else.
fn p256_point(cert: &[u8]) -> Option<&[u8]> {
    let (tag, cert, _) = tlv(cert)?;
    if tag != SEQ {
        return None;
    }
    let (tag, tbs, _) = tlv(cert)?;
    if tag != SEQ {
        return None;
    }
    let mut rest = tbs;
    if rest.first() == Some(&0xa0) {
        rest = tlv(rest)?.2;
    }
    // serialNumber, signature, issuer, validity, subject.
    for _ in 0..5 {
        rest = tlv(rest)?.2;
    }
    let (tag, spki, _) = tlv(rest)?;
    if tag != SEQ {
        return None;
    }
    let (tag, alg, after) = tlv(spki)?;
    if tag != SEQ || alg != EC_P256_ALG {
        return None;
    }
    let (tag, bits, _) = tlv(after)?;
    match bits.split_first() {
        Some((0, point)) if tag == 0x03 && point.len() == 65 && point[0] == 0x04 => Some(point),
        _ => None,
    }
}

// ---- AES-GCM ---------------------------------------------------------------------------------------

/// Seal `buf` in place under a 16- or 32-byte `key`; the tag.
fn gcm_seal(key: &[u8], nonce: &[u8; 12], aad: &[u8], buf: &mut [u8]) -> Option<[u8; TAG]> {
    match key.len() {
        16 => c::Aes128Gcm::new(<&[u8; 16]>::try_from(key).ok()?)
            .ok()?
            .seal_in_place(nonce, aad, buf)
            .ok(),
        32 => c::Aes256Gcm::new(<&[u8; 32]>::try_from(key).ok()?)
            .ok()?
            .seal_in_place(nonce, aad, buf)
            .ok(),
        _ => None,
    }
}

/// Open `buf` in place under `key` after checking `tag`.
fn gcm_open(key: &[u8], nonce: &[u8; 12], aad: &[u8], buf: &mut [u8], tag: &[u8; TAG]) -> bool {
    let opened = match key.len() {
        16 => <&[u8; 16]>::try_from(key)
            .ok()
            .and_then(|k| c::Aes128Gcm::new(k).ok())
            .map(|k| k.open_in_place(nonce, aad, buf, tag).is_ok()),
        32 => <&[u8; 32]>::try_from(key)
            .ok()
            .and_then(|k| c::Aes256Gcm::new(k).ok())
            .map(|k| k.open_in_place(nonce, aad, buf, tag).is_ok()),
        _ => None,
    };
    opened == Some(true)
}

/// A DTLS record cipher (the key is held as bytes; each record builds the facade's cipher).
#[derive(Debug)]
struct Gcm(Vec<u8>);

impl Gcm {
    fn new(key: &[u8]) -> Result<Self, DimplError> {
        match key.len() {
            16 | 32 => Ok(Self(key.to_vec())),
            n => Err(DimplError::InvalidAesGcmKeySize { actual: n as u16 }),
        }
    }
}

impl Cipher for Gcm {
    fn encrypt(&mut self, plaintext: &mut Buf, aad: Aad, nonce: Nonce) -> Result<(), DimplError> {
        let tag = gcm_seal(&self.0, &nonce.0, &aad, plaintext.as_mut())
            .ok_or(DimplError::OperationFailed(CryptoOperation::Encrypt))?;
        plaintext.extend_from_slice(&tag);
        Ok(())
    }

    fn decrypt(
        &mut self,
        ciphertext: &mut TmpBuf,
        aad: Aad,
        nonce: Nonce,
    ) -> Result<(), DimplError> {
        let len = ciphertext.len();
        if len < TAG {
            return Err(DimplError::CiphertextTooShort {
                minimum: TAG as u8,
                actual: len as u8,
            });
        }
        let body = len - TAG;
        let (sealed, tag) = ciphertext.as_mut().split_at_mut(body);
        let tag: [u8; TAG] = (&*tag)
            .try_into()
            .map_err(|_| DimplError::OperationFailed(CryptoOperation::Decrypt))?;
        if !gcm_open(&self.0, &nonce.0, &aad, sealed, &tag) {
            return Err(DimplError::OperationFailed(CryptoOperation::Decrypt));
        }
        ciphertext.truncate(body);
        Ok(())
    }
}

// ---- The DTLS engine's provider ----------------------------------------------------------------------

#[derive(Debug)]
struct Suite12;

impl SupportedDtls12CipherSuite for Suite12 {
    fn suite(&self) -> Dtls12CipherSuite {
        Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256
    }

    fn hash_algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::SHA256
    }

    fn key_lengths(&self) -> (usize, usize, usize) {
        (0, 16, 4)
    }

    fn explicit_nonce_len(&self) -> usize {
        8
    }

    fn tag_len(&self) -> usize {
        TAG
    }

    fn create_cipher(&self, key: &[u8]) -> Result<Box<dyn Cipher>, DimplError> {
        Ok(Box::new(Gcm::new(key)?))
    }
}

#[derive(Debug)]
struct Suite13;

impl SupportedDtls13CipherSuite for Suite13 {
    fn suite(&self) -> Dtls13CipherSuite {
        Dtls13CipherSuite::AES_128_GCM_SHA256
    }

    fn hash_algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::SHA256
    }

    fn key_len(&self) -> usize {
        16
    }

    fn iv_len(&self) -> usize {
        12
    }

    fn tag_len(&self) -> usize {
        TAG
    }

    fn create_cipher(&self, key: &[u8]) -> Result<Box<dyn Cipher>, DimplError> {
        Ok(Box::new(Gcm::new(key)?))
    }

    fn encrypt_sn(&self, sn_key: &[u8], sample: &[u8; 16]) -> [u8; 16] {
        <&[u8; 16]>::try_from(sn_key)
            .ok()
            .and_then(|k| c::aes_block_encrypt(k, sample).ok())
            .unwrap_or([0; 16])
    }
}

#[derive(Debug)]
struct P256;

impl SupportedKxGroup for P256 {
    fn name(&self) -> NamedGroup {
        NamedGroup::Secp256r1
    }

    fn start_exchange(&self, _buf: Buf) -> Result<Box<dyn ActiveKeyExchange>, DimplError> {
        let key = c::ecdh_p256::EphemeralKey::generate()
            .map_err(|_| DimplError::OperationFailed(CryptoOperation::GenerateEphemeralKey))?;
        Ok(Box::new(Exchange(AssertUnwindSafe(key))))
    }
}

#[derive(Debug)]
struct Exchange(AssertUnwindSafe<c::ecdh_p256::EphemeralKey>);

impl ActiveKeyExchange for Exchange {
    fn pub_key(&self) -> &[u8] {
        self.0 .0.public_key()
    }

    fn complete(self: Box<Self>, peer_pub: &[u8], out: &mut Buf) -> Result<(), DimplError> {
        let Exchange(AssertUnwindSafe(key)) = *self;
        let secret = c::ecdh_p256::agree(key, peer_pub)
            .map_err(|_| DimplError::InvalidPublicKey(NamedGroup::Secp256r1))?;
        out.clear();
        out.extend_from_slice(&secret);
        Ok(())
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::Secp256r1
    }
}

/// The certificate's key, held as its PKCS#8 bytes (each signature loads it through the facade).
#[derive(Debug)]
struct Signer(Vec<u8>);

impl SigningKey for Signer {
    fn sign(
        &mut self,
        data: &[u8],
        hash_alg: HashAlgorithm,
        out: &mut Buf,
    ) -> Result<(), DimplError> {
        if hash_alg != HashAlgorithm::SHA256 {
            return Err(DimplError::SigningKeyHashMismatch {
                key_hash: HashAlgorithm::SHA256,
                requested: hash_alg,
            });
        }
        let key = c::ecdsa_p256::from_pkcs8(&self.0)
            .map_err(|_| DimplError::OperationFailed(CryptoOperation::Sign))?;
        let signature = key
            .sign_asn1(data)
            .map_err(|_| DimplError::OperationFailed(CryptoOperation::Sign))?;
        out.clear();
        out.extend_from_slice(&signature);
        Ok(())
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }

    fn hash_algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::SHA256
    }

    fn supported_hash_algorithms(&self) -> &[HashAlgorithm] {
        &[HashAlgorithm::SHA256]
    }
}

#[derive(Debug)]
struct Keys;

impl KeyProvider for Keys {
    fn load_private_key(&self, key_der: &[u8]) -> Result<Box<dyn SigningKey>, DimplError> {
        c::ecdsa_p256::from_pkcs8(key_der).map_err(|_| DimplError::InvalidPrivateKey)?;
        Ok(Box::new(Signer(key_der.to_vec())))
    }
}

#[derive(Debug)]
struct Verifier;

impl SignatureVerifier for Verifier {
    fn verify_signature(
        &self,
        cert_der: &[u8],
        data: &[u8],
        signature: &[u8],
        hash_alg: HashAlgorithm,
        sig_alg: SignatureAlgorithm,
    ) -> Result<(), DimplError> {
        if sig_alg != SignatureAlgorithm::ECDSA {
            return Err(DimplError::UnsupportedSignatureAlgorithm(sig_alg));
        }
        let point = p256_point(cert_der).ok_or(DimplError::CertificateParseFailed)?;
        dimpl::crypto::check_verify_scheme(sig_alg, hash_alg, NamedGroup::Secp256r1)?;
        if hash_alg != HashAlgorithm::SHA256 {
            return Err(DimplError::UnsupportedSignatureVerification {
                signature: sig_alg,
                hash: hash_alg,
                group: NamedGroup::Secp256r1,
            });
        }
        c::ecdsa_p256::verify_asn1(point, data, signature).map_err(|_| {
            DimplError::SignatureVerificationFailed {
                signature: sig_alg,
                hash: hash_alg,
                group: NamedGroup::Secp256r1,
            }
        })
    }
}

#[derive(Debug)]
struct Random;

impl SecureRandom for Random {
    fn fill(&self, buf: &mut [u8]) -> Result<(), DimplError> {
        c::fill(buf).map_err(|_| DimplError::OperationFailed(CryptoOperation::FillRandom))
    }
}

/// A handshake transcript hash: the transcript is short, so it is kept and hashed at each read.
#[derive(Debug)]
struct Transcript {
    alg: HashAlgorithm,
    data: Vec<u8>,
}

impl HashContext for Transcript {
    fn update(&mut self, data: &[u8]) {
        self.data.extend_from_slice(data);
    }

    fn clone_and_finalize(&self, out: &mut Buf) {
        out.clear();
        if self.alg == HashAlgorithm::SHA384 {
            out.extend_from_slice(&c::sha384(&self.data));
        } else {
            out.extend_from_slice(&c::sha256(&self.data));
        }
    }
}

#[derive(Debug)]
struct Hashes;

impl HashProvider for Hashes {
    fn create_hash(&self, algorithm: HashAlgorithm) -> Box<dyn HashContext> {
        Box::new(Transcript {
            alg: algorithm,
            data: Vec::new(),
        })
    }
}

#[derive(Debug)]
struct Hmacs;

impl HmacProvider for Hmacs {
    fn hmac(
        &self,
        hash: HashAlgorithm,
        key: &[u8],
        data: &[u8],
        out: &mut [u8],
    ) -> Result<usize, DimplError> {
        let failed = || DimplError::OperationFailed(CryptoOperation::ComputeHmac);
        if hash == HashAlgorithm::SHA256 {
            let tag = c::hmac_sha256(key, data).map_err(|_| failed())?;
            out.get_mut(..tag.len())
                .ok_or_else(failed)?
                .copy_from_slice(&tag);
            Ok(tag.len())
        } else if hash == HashAlgorithm::SHA384 {
            let tag = c::hmac_sha384(key, data).map_err(|_| failed())?;
            out.get_mut(..tag.len())
                .ok_or_else(failed)?
                .copy_from_slice(&tag);
            Ok(tag.len())
        } else {
            Err(DimplError::UnsupportedHmacHash(hash))
        }
    }
}

static SUITES_12: &[&dyn SupportedDtls12CipherSuite] = &[&Suite12];
static SUITES_13: &[&dyn SupportedDtls13CipherSuite] = &[&Suite13];
static KX_GROUPS: &[&dyn SupportedKxGroup] = &[&P256];

/// The DTLS engine's provider: every primitive the facade's.
fn dtls_crypto() -> DtlsCrypto {
    DtlsCrypto {
        kx_groups: KX_GROUPS,
        signature_verification: &Verifier,
        key_provider: &Keys,
        secure_random: &Random,
        hash_provider: &Hashes,
        hmac_provider: &Hmacs,
        cipher_suites: SUITES_12,
        dtls13_cipher_suites: SUITES_13,
    }
}

/// str0m's DTLS factory: a dimpl endpoint per association, on [`dtls_crypto`].
#[derive(Debug)]
struct Dtls;

impl DtlsProvider for Dtls {
    fn generate_certificate(&self) -> Option<DtlsCert> {
        Some(mint())
    }

    fn new_dtls(
        &self,
        cert: &DtlsCert,
        now: Instant,
        dtls_version: DtlsVersion,
        mtu: Option<usize>,
    ) -> Result<Box<dyn DtlsInstance>, CryptoError> {
        // The connectivity checks proved the path before DTLS starts: no server cookie (as str0m's own
        // providers configure it).
        let mut builder = dimpl::Config::builder()
            .use_server_cookie(false)
            .with_crypto_provider(dtls_crypto());
        if let Some(mtu) = mtu {
            builder = builder.mtu(mtu);
        }
        let config = Arc::new(
            builder
                .build()
                .map_err(|e| CryptoError::Other(format!("dimpl config: {e}")))?,
        );
        // str0m owns its provider values; the engine takes its own certificate type.
        let cert = dimpl::DtlsCertificate {
            certificate: cert.certificate.clone(),
            private_key: cert.private_key.clone(),
        };
        let dtls = match dtls_version {
            DtlsVersion::Dtls13 => dimpl::Dtls::new_13(config, cert, now),
            DtlsVersion::Auto => dimpl::Dtls::new_auto(config, cert, now),
            _ => dimpl::Dtls::new_12(config, cert, now),
        };
        Ok(Box::new(Endpoint(dtls)))
    }
}

struct Endpoint(dimpl::Dtls);

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Endpoint").finish_non_exhaustive()
    }
}

/// The engine's error as str0m's provider error: its control category kept, any other the engine's own
/// (str0m's `dtls-dimpl` adapter, which this build does not turn on). dimpl 0.8 dropped its
/// `HandshakePending` error: a send it cannot take yet is now `Ok(0)` ([`Endpoint::send_application_data`]).
fn dtls_error(error: dimpl::Error) -> DtlsImplError {
    match error {
        dimpl::Error::ConnectionClosed => DtlsImplError::ConnectionClosed,
        other => DtlsImplError::Other(Box::new(other)),
    }
}

/// The engine's output as str0m's provider output.
fn dtls_output(output: dimpl::Output<'_>) -> Result<DtlsOutput<'_>, DtlsImplError> {
    Ok(match output {
        dimpl::Output::Packet(v) => DtlsOutput::Packet(v),
        dimpl::Output::BufferTooSmall { needed } => DtlsOutput::BufferTooSmall { needed },
        dimpl::Output::Timeout(t) => DtlsOutput::Timeout(t),
        dimpl::Output::Connected => DtlsOutput::Connected,
        dimpl::Output::PeerCert(v) => DtlsOutput::PeerCert(v),
        dimpl::Output::KeyingMaterial(material, profile) => {
            let profile = match profile {
                dimpl::SrtpProfile::AES128_CM_SHA1_80 => SrtpProfile::AES128_CM_SHA1_80,
                dimpl::SrtpProfile::AEAD_AES_128_GCM => SrtpProfile::AEAD_AES_128_GCM,
                dimpl::SrtpProfile::AEAD_AES_256_GCM => SrtpProfile::AEAD_AES_256_GCM,
                _ => return Err(DtlsImplError::UnsupportedSrtpProfile),
            };
            DtlsOutput::KeyingMaterial(KeyingMaterial::new(&material), profile)
        }
        dimpl::Output::ApplicationData(v) => DtlsOutput::ApplicationData(v),
        dimpl::Output::CloseNotify => DtlsOutput::CloseNotify,
        _ => return Err(DtlsImplError::UnsupportedProviderOutput),
    })
}

impl DtlsInstance for Endpoint {
    fn set_active(&mut self, active: bool) {
        self.0.set_active(active);
    }

    fn handle_packet(&mut self, packet: &[u8]) -> Result<(), DtlsImplError> {
        self.0.handle_packet(packet).map_err(dtls_error)
    }

    fn poll_output<'a>(&mut self, buf: &'a mut [u8]) -> Result<DtlsOutput<'a>, DtlsImplError> {
        dtls_output(self.0.poll_output(buf))
    }

    fn handle_timeout(&mut self, now: Instant) -> Result<(), DtlsImplError> {
        self.0.handle_timeout(now).map_err(dtls_error)
    }

    /// dimpl takes the whole slice or none of it; none (an auto-sense endpoint not yet on a version) is
    /// str0m's `HandshakePending`, which it retries, as dimpl 0.7's error was.
    fn send_application_data(&mut self, data: &[u8]) -> Result<(), DtlsImplError> {
        let accepted = self.0.send_application_data(data).map_err(dtls_error)?;
        if accepted < data.len() {
            return Err(DtlsImplError::HandshakePending);
        }
        Ok(())
    }

    fn is_active(&self) -> bool {
        self.0.is_active()
    }

    fn protocol_version(&self) -> Option<ProtocolVersion> {
        self.0
            .protocol_version()
            .map(|version| ProtocolVersion::from_u16(version.as_u16()))
    }

    fn is_closing(&self) -> bool {
        self.0.is_closing()
    }

    fn is_closed(&self) -> bool {
        self.0.is_closed()
    }

    fn close(&mut self) -> Result<(), DtlsImplError> {
        self.0.close().map_err(dtls_error)
    }
}

// ---- SRTP, STUN integrity, fingerprints --------------------------------------------------------------

#[derive(Debug)]
struct Srtp;

/// `output[..16] = AES_key(input[..16])` under a 16- or 32-byte key (one CTR block over zeros).
fn ecb_round(key: &[u8], input: &[u8], output: &mut [u8]) {
    let (Some(Ok(block)), Some(out)) = (
        input.get(..16).map(<&[u8; 16]>::try_from),
        output.get_mut(..16),
    ) else {
        return;
    };
    if c::aes_ctr::apply(key, block, &[0_u8; 16], out).is_err() {
        out.fill(0);
    }
}

impl SrtpProvider for Srtp {
    fn aes_128_cm_sha1_80(&self) -> &'static dyn SupportedAes128CmSha1_80 {
        &Srtp
    }

    fn aead_aes_128_gcm(&self) -> &'static dyn SupportedAeadAes128Gcm {
        &Srtp
    }

    fn aead_aes_256_gcm(&self) -> &'static dyn SupportedAeadAes256Gcm {
        &Srtp
    }

    fn srtp_aes_128_ecb_round(&self, key: &[u8], input: &[u8], output: &mut [u8]) {
        ecb_round(key, input, output);
    }

    fn srtp_aes_256_ecb_round(&self, key: &[u8], input: &[u8], output: &mut [u8]) {
        ecb_round(key, input, output);
    }
}

impl SupportedAes128CmSha1_80 for Srtp {
    fn create_cipher(&self, key: [u8; 16], _encrypt: bool) -> Box<dyn Aes128CmSha1_80Cipher> {
        Box::new(Cm(key))
    }
}

impl SupportedAeadAes128Gcm for Srtp {
    fn create_cipher(&self, key: [u8; 16], _encrypt: bool) -> Box<dyn AeadAes128GcmCipher> {
        Box::new(SrtpGcm(key.to_vec()))
    }
}

impl SupportedAeadAes256Gcm for Srtp {
    fn create_cipher(&self, key: [u8; 32], _encrypt: bool) -> Box<dyn AeadAes256GcmCipher> {
        Box::new(SrtpGcm(key.to_vec()))
    }
}

/// SRTP AES-CM (counter mode under the packet's IV).
#[derive(Debug)]
struct Cm([u8; 16]);

impl Cm {
    fn apply(&self, iv: &[u8; 16], input: &[u8], output: &mut [u8]) -> Result<(), CryptoError> {
        let out = output
            .get_mut(..input.len())
            .ok_or_else(|| CryptoError::Other("SRTP AES-CM: output too short".into()))?;
        c::aes_ctr::apply(&self.0, iv, input, out)
            .map_err(|_| CryptoError::Other("SRTP AES-CM failed".into()))
    }
}

impl Aes128CmSha1_80Cipher for Cm {
    fn encrypt(
        &mut self,
        iv: &[u8; 16],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<(), CryptoError> {
        self.apply(iv, input, output)
    }

    fn decrypt(
        &mut self,
        iv: &[u8; 16],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<(), CryptoError> {
        self.apply(iv, input, output)
    }
}

/// SRTP AEAD-AES-GCM (RFC 7714) under a 16- or 32-byte key.
#[derive(Debug)]
struct SrtpGcm(Vec<u8>);

impl SrtpGcm {
    fn seal(
        &self,
        iv: &[u8; 12],
        aad: &[u8],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<(), CryptoError> {
        let n = input.len();
        let out = output
            .get_mut(..n + TAG)
            .ok_or_else(|| CryptoError::Other("SRTP GCM: output too short".into()))?;
        out[..n].copy_from_slice(input);
        let tag = gcm_seal(&self.0, iv, aad, &mut out[..n])
            .ok_or_else(|| CryptoError::Other("SRTP GCM seal failed".into()))?;
        out[n..].copy_from_slice(&tag);
        Ok(())
    }

    fn open(
        &self,
        iv: &[u8; 12],
        aads: &[&[u8]],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        let n = input
            .len()
            .checked_sub(TAG)
            .ok_or_else(|| CryptoError::Other("SRTP GCM: input too short".into()))?;
        let out = output
            .get_mut(..n)
            .ok_or_else(|| CryptoError::Other("SRTP GCM: output too short".into()))?;
        out.copy_from_slice(&input[..n]);
        let tag: [u8; TAG] = input[n..]
            .try_into()
            .map_err(|_| CryptoError::Other("SRTP GCM: tag".into()))?;
        if !gcm_open(&self.0, iv, &aads.concat(), out, &tag) {
            return Err(CryptoError::Other("SRTP GCM: authentication failed".into()));
        }
        Ok(n)
    }
}

impl AeadAes128GcmCipher for SrtpGcm {
    fn encrypt(
        &mut self,
        iv: &[u8; 12],
        aad: &[u8],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<(), CryptoError> {
        self.seal(iv, aad, input, output)
    }

    fn decrypt(
        &mut self,
        iv: &[u8; 12],
        aads: &[&[u8]],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.open(iv, aads, input, output)
    }
}

impl AeadAes256GcmCipher for SrtpGcm {
    fn encrypt(
        &mut self,
        iv: &[u8; 12],
        aad: &[u8],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<(), CryptoError> {
        self.seal(iv, aad, input, output)
    }

    fn decrypt(
        &mut self,
        iv: &[u8; 12],
        aads: &[&[u8]],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.open(iv, aads, input, output)
    }
}

/// STUN message integrity (HMAC-SHA1, RFC 8489), the facade's legacy primitive.
#[derive(Debug)]
struct Sha1;

impl Sha1HmacProvider for Sha1 {
    fn sha1_hmac(&self, key: &[u8], payloads: &[&[u8]]) -> [u8; 20] {
        c::legacy::hmac_sha1(key, &payloads.concat()).unwrap_or([0; 20])
    }
}

/// The certificate fingerprint (SHA-256).
#[derive(Debug)]
struct Sha256;

impl Sha256Provider for Sha256 {
    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        c::sha256(data)
    }
}

/// The provider's own proof, for the harness's test (`tests/e2e_harness_caller.rs`): a minted certificate
/// parses back to its key, a signature by that key verifies under the certificate and a signature over
/// other bytes does not, and dimpl's provider validation (hash, PRF, signature, AEAD and record-number
/// vectors, a key exchange) passes, so a wrong primitive refuses here rather than mid-handshake.
pub(super) fn self_check() -> Result<(), String> {
    let cert = mint();
    let point =
        p256_point(&cert.certificate).ok_or("the minted certificate's key does not parse")?;
    let mut signer = Keys
        .load_private_key(&cert.private_key)
        .map_err(|e| format!("the minted key does not load: {e:?}"))?;
    let mut sig = Buf::new();
    signer
        .sign(b"transcript", HashAlgorithm::SHA256, &mut sig)
        .map_err(|e| format!("the minted key does not sign: {e:?}"))?;
    c::ecdsa_p256::verify_asn1(point, b"transcript", &sig)
        .map_err(|_| "the signature does not verify under the parsed key".to_owned())?;
    let verify = |data: &[u8]| {
        Verifier.verify_signature(
            &cert.certificate,
            data,
            &sig,
            HashAlgorithm::SHA256,
            SignatureAlgorithm::ECDSA,
        )
    };
    verify(&b"transcript"[..])
        .map_err(|e| format!("the verifier refuses a good signature: {e:?}"))?;
    if verify(&b"another transcript"[..]).is_ok() {
        return Err("the verifier accepts a signature over other bytes".into());
    }
    dimpl::Config::builder()
        .with_crypto_provider(dtls_crypto())
        .build()
        .map_err(|e| format!("dimpl refuses the provider: {e}"))?;
    Ok(())
}
