// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Test-only X.509 certificate generation over `x509-cert` and [`crate`]'s key pairs and
//! signers (replaces `rcgen` for test fixtures without introducing a second ASN.1/X.509 stack).

use core::borrow::Borrow;
use core::fmt::{self, Write as _};
use core::net::IpAddr;
use core::ops::Add;
use std::borrow::Cow;
use std::time::Duration;

use rustls_pki_types::CertificateDer;
use x509_cert::certificate::Rfc5280;
use x509_cert::der::asn1::{BitStringRef, Ia5String, ObjectIdentifier, Utf8StringRef};
use x509_cert::der::flagset::FlagSet;
use x509_cert::der::{self, DateTime, Decode as _, Encode as _, Header, Length, Tag, TagNumber};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{
    BasicConstraints as PkixBasicConstraints, KeyUsage, KeyUsages, SubjectAltName,
};
use x509_cert::ext::{Extension, ToExtension as _};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::{Time, Validity};
use x509_cert::Certificate as X509Certificate;
use zeroize::Zeroize as _;

/// Error returned while constructing test keys or X.509 certificates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertError(String);

impl fmt::Display for CertError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CertError {}

impl From<der::Error> for CertError {
    fn from(e: der::Error) -> Self {
        Self(e.to_string())
    }
}

impl From<crate::Error> for CertError {
    fn from(e: crate::Error) -> Self {
        Self(e.to_string())
    }
}

/// UTC timestamp for certificate validity bounds (`notBefore` and `notAfter`).
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
pub struct CertTime(DateTime);

impl CertTime {
    fn to_x509(self) -> Time {
        Time::from(self.0)
    }
}

impl Add<Duration> for CertTime {
    type Output = Self;

    fn add(self, rhs: Duration) -> Self {
        let secs = self
            .0
            .unix_duration()
            .as_secs()
            .saturating_add(rhs.as_secs());
        let dt =
            DateTime::from_unix_duration(Duration::from_secs(secs)).unwrap_or(DateTime::INFINITY);
        Self(dt)
    }
}

/// Construct a [`CertTime`] at `00:00:00Z` on `(year, month, day)`.
///
/// # Panics
/// Panics if the date is invalid or before 1970.
#[must_use]
pub fn date_time_ymd(year: i32, month: u8, day: u8) -> CertTime {
    let year = u16::try_from(year).expect("certificate year must fit u16 (>= 1970)");
    let dt = DateTime::new(year, month, day, 0, 0, 0).expect("valid calendar date");
    CertTime(dt)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeyKind {
    EcdsaP256,
    EcdsaP384,
    Ed25519,
    RsaSha256,
}

/// Signature and public-key algorithm pair supported by [`KeyPair`] and [`CertificateParams`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignatureAlgorithm {
    kind: KeyKind,
    spki_alg_der: &'static [u8],
    sig_alg_der: &'static [u8],
}

/// ECDSA over NIST P-256 with SHA-256.
pub static PKCS_ECDSA_P256_SHA256: SignatureAlgorithm = SignatureAlgorithm {
    kind: KeyKind::EcdsaP256,
    spki_alg_der: &[
        0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86,
        0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
    ],
    sig_alg_der: &[
        0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
    ],
};

/// ECDSA over NIST P-384 with SHA-384.
pub static PKCS_ECDSA_P384_SHA384: SignatureAlgorithm = SignatureAlgorithm {
    kind: KeyKind::EcdsaP384,
    spki_alg_der: &[
        0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, 0x81,
        0x04, 0x00, 0x22,
    ],
    sig_alg_der: &[
        0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03,
    ],
};

/// Ed25519 (RFC 8410).
pub static PKCS_ED25519: SignatureAlgorithm = SignatureAlgorithm {
    kind: KeyKind::Ed25519,
    spki_alg_der: &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70],
    sig_alg_der: &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70],
};

/// RSASSA-PKCS1-v1_5 with SHA-256.
pub static PKCS_RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm {
    kind: KeyKind::RsaSha256,
    spki_alg_der: &[
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    ],
    sig_alg_der: &[
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
    ],
};

/// RSA key bit sizes supported by [`KeyPair::generate_rsa_for`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RsaKeySize {
    /// 2048-bit RSA modulus.
    _2048,
}

/// Public key bytes and algorithm carried into an X.509 `SubjectPublicKeyInfo`.
pub trait PublicKeyData {
    /// Raw public key octets encoded inside `subjectPublicKey` `BIT STRING`.
    fn der_bytes(&self) -> &[u8];

    /// Signature algorithm identifier of this key.
    fn algorithm(&self) -> &'static SignatureAlgorithm;

    /// Full DER-encoded X.509 `SubjectPublicKeyInfo`.
    fn subject_public_key_info(&self) -> Vec<u8> {
        let bits = BitStringRef::new(0, self.der_bytes())
            .and_then(|b| b.to_der())
            .unwrap_or_default();
        tlv(Tag::Sequence, &[self.algorithm().spki_alg_der, &bits]).unwrap_or_default()
    }
}

/// RFC 8410 PKCS#8 v1 prefix for a 32-byte Ed25519 seed.
const ED25519_PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// Generated key pair backed by [`crate`]'s crypto module.
pub struct KeyPair {
    alg: &'static SignatureAlgorithm,
    pkcs8_der: Vec<u8>,
    pub_raw: Vec<u8>,
}

impl fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyPair")
            .field("alg", &self.alg.kind)
            .finish_non_exhaustive()
    }
}

impl Drop for KeyPair {
    fn drop(&mut self) {
        self.pkcs8_der.zeroize();
    }
}

impl KeyPair {
    /// Generate a fresh ECDSA P-256 key pair.
    pub fn generate() -> Result<Self, CertError> {
        Self::generate_for(&PKCS_ECDSA_P256_SHA256)
    }

    /// Generate a fresh key pair for a non-RSA [`SignatureAlgorithm`].
    pub fn generate_for(alg: &'static SignatureAlgorithm) -> Result<Self, CertError> {
        match alg.kind {
            KeyKind::EcdsaP256 => {
                let pkcs8_der = crate::ecdsa_p256::generate_pkcs8()?;
                let kp = crate::ecdsa_p256::from_pkcs8(&pkcs8_der)?;
                Ok(Self {
                    alg,
                    pkcs8_der,
                    pub_raw: kp.public_key().to_vec(),
                })
            }
            KeyKind::EcdsaP384 => {
                let pkcs8_der = crate::ecdsa_p384::generate_pkcs8()?;
                let kp = crate::ecdsa_p384::from_pkcs8(&pkcs8_der)?;
                Ok(Self {
                    alg,
                    pkcs8_der,
                    pub_raw: kp.public_key().to_vec(),
                })
            }
            KeyKind::Ed25519 => {
                let sk = crate::ed25519::SigningKey::generate()?;
                let mut seed = *sk.seed();
                let mut pkcs8_der = Vec::with_capacity(ED25519_PKCS8_PREFIX.len() + seed.len());
                pkcs8_der.extend_from_slice(&ED25519_PKCS8_PREFIX);
                pkcs8_der.extend_from_slice(&seed);
                seed.zeroize();
                let pub_raw = sk.verifying_key().to_bytes().to_vec();
                Ok(Self {
                    alg,
                    pkcs8_der,
                    pub_raw,
                })
            }
            KeyKind::RsaSha256 => Self::generate_rsa_for(alg, RsaKeySize::_2048),
        }
    }

    /// Generate a fresh RSA key pair of `size` for `alg`.
    pub fn generate_rsa_for(
        alg: &'static SignatureAlgorithm,
        size: RsaKeySize,
    ) -> Result<Self, CertError> {
        if alg.kind != KeyKind::RsaSha256 {
            return Err(CertError(
                "generate_rsa_for requires PKCS_RSA_SHA256".into(),
            ));
        }
        let RsaKeySize::_2048 = size;
        let pkcs8_der = crate::rsa::generate_pkcs8_2048()?;
        let sk = crate::rsa::SigningKey::from_pkcs8(&pkcs8_der)?;
        let pub_raw = sk.public_key();
        Ok(Self {
            alg,
            pkcs8_der,
            pub_raw,
        })
    }

    /// PKCS#8 private key DER bytes.
    #[must_use]
    pub fn serialize_der(&self) -> Vec<u8> {
        self.pkcs8_der.clone()
    }

    /// PKCS#8 private key PEM (`-----BEGIN PRIVATE KEY-----`).
    #[must_use]
    pub fn serialize_pem(&self) -> String {
        encode_pem("PRIVATE KEY", &self.pkcs8_der)
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, CertError> {
        match self.alg.kind {
            KeyKind::EcdsaP256 => {
                let kp = crate::ecdsa_p256::from_pkcs8(&self.pkcs8_der)?;
                Ok(kp.sign_asn1(msg)?)
            }
            KeyKind::EcdsaP384 => {
                let kp = crate::ecdsa_p384::from_pkcs8(&self.pkcs8_der)?;
                Ok(kp.sign_asn1(msg)?)
            }
            KeyKind::Ed25519 => {
                let sk = crate::ed25519::SigningKey::from_pkcs8(&self.pkcs8_der)?;
                Ok(sk.sign(msg).to_vec())
            }
            KeyKind::RsaSha256 => Ok(crate::rsa::sign_pkcs1_sha256(&self.pkcs8_der, msg)?),
        }
    }
}

impl PublicKeyData for KeyPair {
    fn der_bytes(&self) -> &[u8] {
        &self.pub_raw
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        self.alg
    }
}

/// Distinguished name attribute types.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnType {
    /// Common name (`id-at-commonName`, OID 2.5.4.3).
    CommonName,
    /// Country name (`id-at-countryName`, OID 2.5.4.6).
    CountryName,
    /// Locality name (`id-at-localityName`, OID 2.5.4.7).
    LocalityName,
    /// State or province name (`id-at-stateOrProvinceName`, OID 2.5.4.8).
    StateOrProvinceName,
    /// Organization name (`id-at-organizationName`, OID 2.5.4.10).
    OrganizationName,
    /// Organizational unit name (`id-at-organizationalUnitName`, OID 2.5.4.11).
    OrganizationalUnitName,
}

impl DnType {
    fn oid(self) -> ObjectIdentifier {
        match self {
            Self::CommonName => ObjectIdentifier::new_unwrap("2.5.4.3"),
            Self::CountryName => ObjectIdentifier::new_unwrap("2.5.4.6"),
            Self::LocalityName => ObjectIdentifier::new_unwrap("2.5.4.7"),
            Self::StateOrProvinceName => ObjectIdentifier::new_unwrap("2.5.4.8"),
            Self::OrganizationName => ObjectIdentifier::new_unwrap("2.5.4.10"),
            Self::OrganizationalUnitName => ObjectIdentifier::new_unwrap("2.5.4.11"),
        }
    }
}

/// X.501 Distinguished Name (`RDNSequence`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DistinguishedName {
    entries: Vec<(DnType, String)>,
}

impl DistinguishedName {
    /// An empty distinguished name.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Set or replace `ty` with `value`.
    pub fn push(&mut self, ty: DnType, value: impl Into<String>) {
        let value = value.into();
        if let Some((_, existing)) = self.entries.iter_mut().find(|(k, _)| *k == ty) {
            *existing = value;
        } else {
            self.entries.push((ty, value));
        }
    }

    fn to_der(&self) -> Result<Vec<u8>, CertError> {
        let mut rdns = Vec::with_capacity(self.entries.len());
        for (ty, value) in &self.entries {
            let oid = ty.oid().to_der()?;
            let text = Utf8StringRef::new(value)?.to_der()?;
            let atv = tlv(Tag::Sequence, &[&oid, &text])?;
            rdns.push(tlv(Tag::Set, &[&atv])?);
        }
        let slices: Vec<&[u8]> = rdns.iter().map(Vec::as_slice).collect();
        Ok(tlv(Tag::Sequence, &slices)?)
    }
}

/// Path-length constraints for CA certificates (`basicConstraints`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BasicConstraints {
    /// CA with no `pathLenConstraint`.
    Unconstrained,
    /// CA with `pathLenConstraint = n`.
    Constrained(u8),
}

/// Whether a certificate is a Certification Authority (`basicConstraints`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IsCa {
    /// A CA certificate (`cA = TRUE`).
    Ca(BasicConstraints),
    /// Explicitly not a CA (`basicConstraints cA = FALSE`).
    ExplicitNoCa,
    /// Omit the `basicConstraints` extension.
    NoCa,
}

/// X.509 `KeyUsage` extension bits (RFC 5280 §4.2.1.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyUsagePurpose {
    /// Signing data (`digitalSignature`).
    DigitalSignature,
    /// Non-repudiation / content commitment (`contentCommitment`).
    ContentCommitment,
    /// Key encipherment (`keyEncipherment`).
    KeyEncipherment,
    /// Data encipherment (`dataEncipherment`).
    DataEncipherment,
    /// Key agreement (`keyAgreement`).
    KeyAgreement,
    /// Signing certificates (`keyCertSign`).
    KeyCertSign,
    /// Signing CRLs (`cRLSign`).
    CrlSign,
    /// Encipher only during key agreement (`encipherOnly`).
    EncipherOnly,
    /// Decipher only during key agreement (`decipherOnly`).
    DecipherOnly,
}

impl KeyUsagePurpose {
    fn flag(self) -> KeyUsages {
        match self {
            Self::DigitalSignature => KeyUsages::DigitalSignature,
            Self::ContentCommitment => KeyUsages::NonRepudiation,
            Self::KeyEncipherment => KeyUsages::KeyEncipherment,
            Self::DataEncipherment => KeyUsages::DataEncipherment,
            Self::KeyAgreement => KeyUsages::KeyAgreement,
            Self::KeyCertSign => KeyUsages::KeyCertSign,
            Self::CrlSign => KeyUsages::CRLSign,
            Self::EncipherOnly => KeyUsages::EncipherOnly,
            Self::DecipherOnly => KeyUsages::DecipherOnly,
        }
    }
}

/// Parameters controlling an issued or self-signed test X.509 certificate.
#[derive(Clone, Debug)]
pub struct CertificateParams {
    /// Subject (and self-signed issuer) distinguished name. Default: `CN=rcgen self signed cert`.
    pub distinguished_name: DistinguishedName,
    /// DNS names and IP literals placed in `subjectAltName`.
    pub subject_alt_names: Vec<String>,
    /// `basicConstraints` setting. Default: [`IsCa::NoCa`].
    pub is_ca: IsCa,
    /// `keyUsage` bits. Empty omits the extension.
    pub key_usages: Vec<KeyUsagePurpose>,
    /// Start of validity window. Default: `1975-01-01T00:00:00Z`.
    pub not_before: CertTime,
    /// End of validity window. Default: `4096-01-01T00:00:00Z`.
    pub not_after: CertTime,
}

impl CertificateParams {
    /// Construct certificate parameters with `subject_alt_names` (`DnsName` or `IpAddress`).
    pub fn new(subject_alt_names: Vec<String>) -> Result<Self, CertError> {
        // Validate every SAN upfront just as `GeneralName` encoding requires.
        for name in &subject_alt_names {
            if name.parse::<IpAddr>().is_err() {
                Ia5String::new(name)?;
            }
        }
        let mut distinguished_name = DistinguishedName::new();
        distinguished_name.push(DnType::CommonName, "rcgen self signed cert");
        Ok(Self {
            distinguished_name,
            subject_alt_names,
            is_ca: IsCa::NoCa,
            key_usages: Vec::new(),
            not_before: date_time_ymd(1975, 1, 1),
            not_after: date_time_ymd(4096, 1, 1),
        })
    }

    /// Issue a self-signed certificate under `signing_key`.
    pub fn self_signed(&self, signing_key: &KeyPair) -> Result<Certificate, CertError> {
        build_certificate(self, &self.distinguished_name, signing_key, signing_key)
    }

    /// Issue a certificate for `subject_key`, signed by `issuer`.
    pub fn signed_by<S: Borrow<KeyPair>>(
        &self,
        subject_key: &impl PublicKeyData,
        issuer: &Issuer<'_, S>,
    ) -> Result<Certificate, CertError> {
        build_certificate(
            self,
            &issuer.params.distinguished_name,
            issuer.signing_key.borrow(),
            subject_key,
        )
    }
}

/// Certification Authority identity and key used to sign leaf or intermediate certificates.
#[derive(Debug)]
pub struct Issuer<'a, S> {
    params: Cow<'a, CertificateParams>,
    signing_key: S,
}

impl<'a, S> Issuer<'a, S> {
    /// Construct an owned issuer from `params` and `signing_key`.
    #[must_use]
    pub fn new(params: CertificateParams, signing_key: S) -> Self {
        Self {
            params: Cow::Owned(params),
            signing_key,
        }
    }

    /// Construct an issuer borrowing `params`.
    #[must_use]
    pub fn from_params(params: &'a CertificateParams, signing_key: S) -> Self {
        Self {
            params: Cow::Borrowed(params),
            signing_key,
        }
    }
}

/// Generated X.509 certificate in DER and PEM encodings.
#[derive(Clone, Debug)]
pub struct Certificate {
    der: CertificateDer<'static>,
}

impl Certificate {
    /// Borrow the certificate as DER (`CertificateDer<'static>`).
    #[must_use]
    pub fn der(&self) -> &CertificateDer<'static> {
        &self.der
    }

    /// Format the certificate as PEM (`-----BEGIN CERTIFICATE-----`).
    #[must_use]
    pub fn pem(&self) -> String {
        encode_pem("CERTIFICATE", self.der.as_ref())
    }
}

/// Self-signed certificate paired with its private key.
#[derive(Debug)]
pub struct CertifiedKey {
    /// Generated end-entity certificate.
    pub cert: Certificate,
    /// Private key corresponding to `cert`.
    pub signing_key: KeyPair,
}

/// Generate a fresh P-256 key pair and self-signed certificate covering `subject_alt_names`.
pub fn generate_simple_self_signed(
    subject_alt_names: Vec<String>,
) -> Result<CertifiedKey, CertError> {
    let signing_key = KeyPair::generate()?;
    let cert = CertificateParams::new(subject_alt_names)?.self_signed(&signing_key)?;
    Ok(CertifiedKey { cert, signing_key })
}

fn build_certificate(
    params: &CertificateParams,
    issuer_dn: &DistinguishedName,
    issuer_key: &KeyPair,
    subject_key: &dyn PublicKeyData,
) -> Result<Certificate, CertError> {
    let digest = crate::sha256(subject_key.der_bytes());
    let mut serial = [0_u8; 20];
    serial.copy_from_slice(&digest[..20]);
    serial[0] &= 0x7f;
    if serial.iter().all(|&b| b == 0) {
        serial[19] = 1;
    }
    let serial_der = SerialNumber::<Rfc5280>::new(&serial)?.to_der()?;

    let issuer_der = issuer_dn.to_der()?;
    let subject_der = params.distinguished_name.to_der()?;
    let x509_subject = Name::from_der(&subject_der)?;
    let validity_der =
        Validity::<Rfc5280>::new(params.not_before.to_x509(), params.not_after.to_x509())
            .to_der()?;
    let spki_der = subject_key.subject_public_key_info();

    let mut extensions: Vec<Extension> = Vec::new();
    match params.is_ca {
        IsCa::Ca(bc) => {
            let path_len_constraint = match bc {
                BasicConstraints::Unconstrained => None,
                BasicConstraints::Constrained(n) => Some(n),
            };
            extensions.push(
                PkixBasicConstraints {
                    ca: true,
                    path_len_constraint,
                }
                .to_extension(&x509_subject, &extensions)?,
            );
        }
        IsCa::ExplicitNoCa => {
            extensions.push(
                PkixBasicConstraints {
                    ca: false,
                    path_len_constraint: None,
                }
                .to_extension(&x509_subject, &extensions)?,
            );
        }
        IsCa::NoCa => {}
    }

    if !params.key_usages.is_empty() {
        let mut flags = FlagSet::<KeyUsages>::default();
        for usage in &params.key_usages {
            flags |= usage.flag();
        }
        extensions.push(KeyUsage(flags).to_extension(&x509_subject, &extensions)?);
    }

    if !params.subject_alt_names.is_empty() {
        let mut names = Vec::with_capacity(params.subject_alt_names.len());
        for san in &params.subject_alt_names {
            if let Ok(ip) = san.parse::<IpAddr>() {
                names.push(GeneralName::from(ip));
            } else {
                names.push(GeneralName::DnsName(Ia5String::new(san)?));
            }
        }
        extensions.push(SubjectAltName(names).to_extension(&x509_subject, &extensions)?);
    }

    let version_der = tlv(
        Tag::ContextSpecific {
            constructed: true,
            number: TagNumber(0),
        },
        &[&2_u8.to_der()?],
    )?;
    let sig_alg_der = issuer_key.algorithm().sig_alg_der;
    let exts_tlv = if extensions.is_empty() {
        None
    } else {
        Some(tlv(
            Tag::ContextSpecific {
                constructed: true,
                number: TagNumber(3),
            },
            &[&extensions.to_der()?],
        )?)
    };

    let mut tbs_parts: Vec<&[u8]> = vec![
        &version_der,
        &serial_der,
        sig_alg_der,
        &issuer_der,
        &validity_der,
        &subject_der,
        &spki_der,
    ];
    if let Some(ref ext) = exts_tlv {
        tbs_parts.push(ext);
    }
    let tbs_der = tlv(Tag::Sequence, &tbs_parts)?;
    let signature = issuer_key.sign(&tbs_der)?;
    let sig_bits = BitStringRef::new(0, &signature)?.to_der()?;
    let cert_der = tlv(Tag::Sequence, &[&tbs_der, sig_alg_der, &sig_bits])?;
    // Sanity-check that the assembled DER decodes cleanly under RFC 5280.
    let _ = X509Certificate::from_der(&cert_der)?;
    Ok(Certificate {
        der: CertificateDer::from(cert_der),
    })
}

fn tlv(tag: Tag, parts: &[&[u8]]) -> der::Result<Vec<u8>> {
    let len: usize = parts.iter().map(|p| p.len()).sum();
    let mut out = Header::new(tag, Length::try_from(len)?).to_der()?;
    for part in parts {
        out.extend_from_slice(part);
    }
    Ok(out)
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::with_capacity(der.len().div_ceil(3) * 4);
    for chunk in der.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        b64.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        b64.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        b64.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        b64.push(if chunk.len() > 2 {
            TABLE[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(core::str::from_utf8(line).unwrap_or(""));
        out.push('\n');
    }
    let _ = writeln!(out, "-----END {label}-----");
    out
}
