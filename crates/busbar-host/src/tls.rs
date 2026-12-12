// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Outbound TLS (RC3-DESIGN §1.5, the upstream dial): the client side of an `https://` upstream. Every config is
//! built through `busbar-crypto`'s one TLS constructor, so the backend's provider is the only one (AWS-LC, its
//! post-quantum hybrid X25519MLKEM768 offered first, as rc1 dials) and the backend approves the config. A far end
//! is verified against what the operator configured, as rc1's `outbound.tls` store does: the bundled Mozilla
//! roots (`roots: bundled`, the default) and `outbound.tls.trust_anchors`, or the anchors of the
//! `outbound.tls.destinations` entry matching the dial host in their place (unless it sets `include_roots`), a
//! provider entry's own `tls.trust` on top, and every key pin (`pin_spki_sha256`, `tls.pin_spki`) checked on top
//! of the chain and the name. There is no way to switch verification off.

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use busbar_crypto::tls as crypto_tls;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use tokio::net::TcpStream;

/// The pinned-key verifier's refusal of a far end whose key is not one the destination is pinned to (rc1's words).
const PIN_REFUSED: &str = "the peer's key is not one this destination is pinned to";
/// The pinned-key verifier's refusal of a certificate carrying no key it can read (rc1's words).
const PIN_UNREADABLE: &str = "peer certificate carries no readable key";

/// What one dial is verified against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trust {
    /// Whether the bundled Mozilla roots are trusted.
    pub roots: bool,
    /// PEM bundles of further trust anchors.
    pub anchors: Vec<String>,
    /// SHA-256 digests of the SubjectPublicKeyInfo the far end must present (any one passes; none: any key the
    /// chain and the name verify).
    pub pins: Vec<[u8; 32]>,
    /// `verify: pin`: the far end is trusted by its pinned key alone (no chain or name is verified; the handshake
    /// signature still proves it holds the key).
    pub pin_only: bool,
}

impl Default for Trust {
    fn default() -> Self {
        Self {
            roots: true,
            anchors: Vec::new(),
            pins: Vec::new(),
            pin_only: false,
        }
    }
}

/// `outbound.tls`: the store every outbound TLS dial starts from.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Outbound {
    /// The base set and `trust_anchors` (`roots: none` clears `roots`).
    pub base: Trust,
    /// `destinations`, in config order: the first whose `match` names the dial host is that dial's.
    pub destinations: Vec<Destination>,
    /// `outbound.block_private_addresses: false`: allows provider-egress plugin fetches to reach private/loopback IPs.
    pub allow_private: bool,
}

/// One `outbound.tls.destinations` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Destination {
    /// An exact host, a `*.domain` wildcard (names under it, never the apex), an IP or a CIDR.
    pub matches: String,
    /// Its anchors (they replace the base set unless `include_roots`) and its key pins.
    pub trust: Trust,
    pub include_roots: bool,
}

impl Outbound {
    /// The trust a dial of `host` is verified against.
    pub fn trust(&self, host: &str) -> Trust {
        let Some(entry) = self.destinations.iter().find(|d| matches(&d.matches, host)) else {
            return self.base.clone();
        };
        let mut trust = entry.trust.clone();
        // Its anchors replace the base set; an entry naming none (pins only) keeps it.
        let keeps = entry.include_roots || trust.anchors.is_empty();
        trust.roots = keeps && self.base.roots;
        if keeps {
            trust.anchors.extend(self.base.anchors.iter().cloned());
        }
        trust
    }
}

/// Whether a destination `pattern` names the dial `host`: a name entry matches only a name, an IP or CIDR entry
/// only an IP literal.
fn matches(pattern: &str, host: &str) -> bool {
    let (pattern, host) = (pattern.trim(), host.trim_end_matches('.'));
    if let Some(domain) = pattern.strip_prefix("*.") {
        let host = host.to_ascii_lowercase();
        let suffix = format!(".{}", domain.to_ascii_lowercase());
        return host.len() > suffix.len() && host.ends_with(&suffix);
    }
    if let (Some((net, bits)), Ok(ip)) = (pattern.split_once('/'), host.parse::<IpAddr>()) {
        let (Ok(net), Ok(bits)) = (net.parse::<IpAddr>(), bits.parse::<u32>()) else {
            return false;
        };
        let within = |a: u128, b: u128, width: u32| {
            bits <= width && (bits == 0 || (a ^ b) >> (width - bits) == 0)
        };
        return match (net, ip) {
            (IpAddr::V4(n), IpAddr::V4(i)) => {
                within(u128::from(u32::from(n)), u128::from(u32::from(i)), 32)
            }
            (IpAddr::V6(n), IpAddr::V6(i)) => within(u128::from(n), u128::from(i), 128),
            _ => false,
        };
    }
    match (pattern.parse::<IpAddr>(), host.parse::<IpAddr>()) {
        (Ok(a), Ok(b)) => a == b,
        (Err(_), Err(_)) => pattern.eq_ignore_ascii_case(host),
        _ => false,
    }
}

/// A key pin as an operator writes it: `sha256:<64 hex>` or `<64 hex>`, or `sha256/<base64>` and its plain base64
/// alias (rc1's spellings).
pub fn pin(text: &str) -> Option<[u8; 32]> {
    let text = text.trim();
    let hex = text.strip_prefix("sha256:").unwrap_or(text);
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = [0u8; 32];
        for (byte, pair) in out.iter_mut().zip(hex.as_bytes().chunks(2)) {
            let pair = std::str::from_utf8(pair).ok()?;
            *byte = u8::from_str_radix(pair, 16).ok()?;
        }
        return Some(out);
    }
    base64(text.strip_prefix("sha256/").unwrap_or(text))?
        .try_into()
        .ok()
}

/// Standard base64 (padding optional).
fn base64(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in text.trim_end_matches('=').bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        acc = ((acc << 6) | u32::from(v)) & 0x3fff;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

/// A PEM held as text that wipes itself as it drops.
pub type Wiped = zeroize::Zeroizing<String>;

/// One listener's TLS material: each part is `(where it came from, its PEM)`, the first only named in refusals.
pub struct Material<'a> {
    pub cert: (&'a str, &'a str),
    pub key: (&'a str, &'a str),
    /// The client CA bundle; with it a client certificate is checked, and required unless `optional`.
    pub client_ca: Option<(&'a str, &'a str)>,
    pub optional: bool,
}

/// The server config of a listener, as rc1 builds it (through the backend, which approves it): the chain and key
/// must parse and pair, a client CA must hold certificates, ALPN offers `http/1.1`. The refusals are rc1's words
/// and name the source of the material, never the material.
pub fn server(m: &Material<'_>) -> Result<Arc<rustls::ServerConfig>, String> {
    use rustls::pki_types::pem::{Error as PemError, SectionKind};
    use rustls::pki_types::{
        PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
    };
    let ((cert_src, cert), (key_src, key)) = (m.cert, m.key);
    let certs = CertificateDer::pem_slice_iter(cert.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("cannot parse TLS cert ({cert_src}): {e}"))?;
    if certs.is_empty() {
        return Err(format!(
            "TLS cert ({cert_src}) contains no certificates (expected a PEM chain, leaf first)"
        ));
    }
    // The key's DER is held in a wiping buffer (every section read on the way is wiped as it drops); rustls takes
    // one copy, which its provider wipes.
    let held = || -> Result<(SectionKind, zeroize::Zeroizing<Vec<u8>>), PemError> {
        type Section = (SectionKind, Vec<u8>);
        for section in
            <Section as rustls::pki_types::pem::PemObject>::pem_slice_iter(key.as_bytes())
        {
            let (kind, der) = section?;
            let der = zeroize::Zeroizing::new(der);
            if matches!(
                kind,
                SectionKind::PrivateKey | SectionKind::RsaPrivateKey | SectionKind::EcPrivateKey
            ) {
                return Ok((kind, der));
            }
        }
        Err(PemError::NoItemsFound)
    };
    let (kind, der) = held().map_err(|e| match e {
        PemError::NoItemsFound => format!(
            "TLS key ({key_src}) contains no private key (expected PKCS#8 / PKCS#1 / SEC1 PEM)"
        ),
        other => format!("cannot parse TLS key ({key_src}): {other}"),
    })?;
    let copy = || -> PrivateKeyDer<'static> {
        let der = der.to_vec();
        match kind {
            SectionKind::RsaPrivateKey => PrivatePkcs1KeyDer::from(der).into(),
            SectionKind::EcPrivateKey => PrivateSec1KeyDer::from(der).into(),
            _ => PrivatePkcs8KeyDer::from(der).into(),
        }
    };
    let verifier = match m.client_ca {
        None => None,
        Some((src, pem)) => {
            let cas = CertificateDer::pem_slice_iter(pem.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("cannot parse TLS client_ca ({src}): {e}"))?;
            if cas.is_empty() {
                return Err(format!("TLS client_ca ({src}) contains no CA certificates"));
            }
            let mut roots = RootCertStore::empty();
            for ca in cas {
                roots
                    .add(ca)
                    .map_err(|e| format!("invalid CA certificate in TLS client_ca ({src}): {e}"))?;
            }
            let verifier = crypto_tls::client_verifier(Arc::new(roots), |b| {
                if m.optional {
                    b.allow_unauthenticated()
                } else {
                    b
                }
            })
            .map_err(|e| {
                format!("cannot build client-cert verifier from TLS client_ca ({src}): {e}")
            })?;
            Some(verifier)
        }
    };
    crypto_tls::server_config(|builder| {
        let builder = match verifier {
            Some(verifier) => builder.with_client_cert_verifier(verifier),
            None => builder.with_no_client_auth(),
        };
        let mut config = builder.with_single_cert(certs, copy())?;
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        config.cert_compressors.clear();
        config.cert_compression_cache = Arc::new(rustls::compress::CompressionCache::Disabled);
        let plan = crypto_tls::write_progress::output_plan()?;
        crypto_tls::write_progress::configure_server(&mut config, plan)?;
        Ok(config)
    })
    .map_err(|e| match e {
        crypto_tls::TlsError::Rustls(e) => {
            format!("TLS cert/key are not a valid pair (cert {cert_src}, key {key_src}): {e}")
        }
        other => format!("cannot build the TLS server configuration: {other}"),
    })
}

static NEXT_CLIENT_ID: AtomicU64 = AtomicU64::new(1);

/// One destination's client config, built once at boot.
#[derive(Clone)]
pub struct Client {
    config: Arc<ClientConfig>,
    id: u64,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Client(..)")
    }
}

impl PartialEq for Client {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.config, &other.config)
    }
}

impl Eq for Client {}

impl Client {
    /// Returns a clone of this client config offering `alpn` (e.g. `"h2"`).
    pub(crate) fn with_alpn(&self, alpn: &str) -> Self {
        let mut cfg = (*self.config).clone();
        cfg.alpn_protocols = vec![alpn.as_bytes().to_vec()];
        Self {
            config: Arc::new(cfg),
            id: NEXT_CLIENT_ID.fetch_add(1, Ordering::Relaxed),
        }
    }
}

/// Extended client TLS options for OPEN / STARTTLS NEEDs (ALPN + optional mTLS client identity).
#[derive(Clone, Debug)]
pub struct ClientOpts<'a> {
    pub trust: &'a Trust,
    /// Optional single ALPN protocol name (empty: none).
    pub alpn: &'a str,
    /// Optional PEM client certificate chain and private key (`TlsMode::Mutual` / `TlsMode::Inband`).
    pub client_cert: Option<&'a [u8]>,
}

/// RFC 5929 §4.1 `tls-server-end-point` channel binding (32, 48, or 64 bytes inline; empty in the clear).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EndPointBinding {
    digest: [u8; 64],
    len: usize,
}

impl Default for EndPointBinding {
    fn default() -> Self {
        Self {
            digest: [0; 64],
            len: 0,
        }
    }
}

impl EndPointBinding {
    fn of(bytes: &[u8]) -> Self {
        let mut out = Self::default();
        let len = bytes.len().min(64);
        if let (Some(dst), Some(src)) = (out.digest.get_mut(..len), bytes.get(..len)) {
            dst.copy_from_slice(src);
            out.len = len;
        }
        out
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.digest.get(..self.len).unwrap_or_default()
    }
}

/// Result of a verified client TLS handshake (OPEN or STARTTLS).
pub(crate) struct Upgraded {
    pub(crate) stream: tokio_rustls::client::TlsStream<TcpStream>,
    pub(crate) alpn: Box<str>,
    pub(crate) resumed: bool,
    pub(crate) channel_binding: EndPointBinding,
}

/// Parses a PEM client certificate chain and private key (wiping each DER buffer as it drops).
fn parse_client_identity(
    pem: &[u8],
) -> Result<
    (
        Vec<CertificateDer<'static>>,
        rustls::pki_types::PrivateKeyDer<'static>,
    ),
    String,
> {
    use rustls::pki_types::pem::SectionKind;
    use rustls::pki_types::{
        PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
    };
    let certs = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("cannot parse client TLS cert: {e}"))?;
    if certs.is_empty() {
        return Err("client TLS cert contains no certificates".into());
    }
    type Section = (SectionKind, Vec<u8>);
    for section in <Section as rustls::pki_types::pem::PemObject>::pem_slice_iter(pem) {
        let (kind, der) = section.map_err(|e| format!("cannot parse client TLS key: {e}"))?;
        let der = zeroize::Zeroizing::new(der);
        if matches!(
            kind,
            SectionKind::PrivateKey | SectionKind::RsaPrivateKey | SectionKind::EcPrivateKey
        ) {
            let copy = der.to_vec();
            let key: PrivateKeyDer<'static> = match kind {
                SectionKind::RsaPrivateKey => PrivatePkcs1KeyDer::from(copy).into(),
                SectionKind::EcPrivateKey => PrivateSec1KeyDer::from(copy).into(),
                _ => PrivatePkcs8KeyDer::from(copy).into(),
            };
            return Ok((certs, key));
        }
    }
    Err("client TLS cert contains no private key".into())
}

impl Client {
    /// Stable process-unique identifier for idle-connection keying.
    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn client_config(&self) -> Arc<ClientConfig> {
        Arc::clone(&self.config)
    }

    /// The config `trust` states: its anchors parsed, its verifier built and the backend's approval had.
    pub fn new(trust: &Trust) -> Result<Self, String> {
        Self::with_opts(&ClientOpts {
            trust,
            alpn: "",
            client_cert: None,
        })
    }

    /// Builds a verified client config with optional ALPN and optional PEM client identity.
    pub fn with_opts(opts: &ClientOpts<'_>) -> Result<Self, String> {
        let trust = opts.trust;
        let mut store = RootCertStore::empty();
        if trust.roots {
            store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        for pem in &trust.anchors {
            let mut any = false;
            for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
                let cert = cert.map_err(|e| format!("a trust anchor does not parse: {e}"))?;
                store
                    .add(cert)
                    .map_err(|e| format!("a trust anchor is not usable: {e}"))?;
                any = true;
            }
            if !any {
                return Err("a trust anchor holds no certificate".into());
            }
        }
        if trust.pin_only && trust.pins.is_empty() {
            return Err("`verify: pin` lists no `pin_spki_sha256` pin".into());
        }
        let verifier = if trust.pin_only {
            None
        } else if store.is_empty() {
            return Err("no trust anchor is configured for it".into());
        } else {
            Some(crypto_tls::server_verifier(Arc::new(store)).map_err(|e| e.to_string())?)
        };
        let identity = opts.client_cert.map(parse_client_identity).transpose()?;
        let alpn = (!opts.alpn.is_empty()).then(|| vec![opts.alpn.as_bytes().to_vec()]);
        let config = match verifier {
            Some(verifier) if trust.pins.is_empty() => crypto_tls::client_config(|b| {
                let wants_auth = b.with_webpki_verifier(verifier);
                let mut cfg = match identity {
                    Some((certs, key)) => wants_auth.with_client_auth_cert(certs, key)?,
                    None => wants_auth.with_no_client_auth(),
                };
                if let Some(protos) = alpn {
                    cfg.alpn_protocols = protos;
                }
                Ok(cfg)
            }),
            inner => {
                let pinned = Arc::new(Pinned {
                    inner,
                    pins: trust.pins.clone(),
                });
                crypto_tls::client_config(|b| {
                    let wants_auth = b.dangerous().with_custom_certificate_verifier(pinned);
                    let mut cfg = match identity {
                        Some((certs, key)) => wants_auth.with_client_auth_cert(certs, key)?,
                        None => wants_auth.with_no_client_auth(),
                    };
                    if let Some(protos) = alpn {
                        cfg.alpn_protocols = protos;
                    }
                    Ok(cfg)
                })
            }
        };
        config
            .map(|config| Self {
                config,
                id: NEXT_CLIENT_ID.fetch_add(1, Ordering::Relaxed),
            })
            .map_err(|e| e.to_string())
    }
}

/// Performs a verified client TLS handshake over `tcp`, extracting negotiated ALPN, resumption, and RFC 5929 channel binding.
pub(crate) async fn upgrade(
    client: &Client,
    host: &str,
    tcp: TcpStream,
) -> Result<Upgraded, Failed> {
    let stream = connect(client, host, tcp).await?;
    let (_, conn) = stream.get_ref();
    let alpn: Box<str> = conn
        .alpn_protocol()
        .and_then(|a| std::str::from_utf8(a).ok())
        .unwrap_or("")
        .into();
    let resumed = matches!(conn.handshake_kind(), Some(rustls::HandshakeKind::Resumed));
    let Some(channel_binding) = conn
        .peer_certificates()
        .and_then(<[_]>::first)
        .map(|leaf| end_point_binding(leaf.as_ref()))
    else {
        return Err(Failed {
            untrusted: true,
            why: "the far end presented no certificate".into(),
        });
    };
    Ok(Upgraded {
        stream,
        alpn,
        resumed,
        channel_binding,
    })
}

/// Why a TLS dial failed: `untrusted` when the far end's certificate was refused (rc1's `R_NOT_TRUSTED`).
pub(crate) struct Failed {
    pub(crate) untrusted: bool,
    pub(crate) why: String,
}

/// The client handshake with `host` over `tcp`.
pub(crate) async fn connect(
    client: &Client,
    host: &str,
    tcp: TcpStream,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, Failed> {
    let name = ServerName::try_from(host.to_owned()).map_err(|_| Failed {
        untrusted: false,
        why: format!("`{host}` is no TLS server name"),
    })?;
    tokio_rustls::TlsConnector::from(Arc::clone(&client.config))
        .connect(name, tcp)
        .await
        .map_err(|e| {
            let refused = e
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<rustls::Error>());
            Failed {
                untrusted: matches!(
                    refused,
                    Some(rustls::Error::InvalidCertificate(_) | rustls::Error::General(_))
                ),
                why: format!("TLS with {host} failed: {e}"),
            }
        })
}

/// The webpki chain-and-name verifier, then the far end's SubjectPublicKeyInfo held to one of the pins (rc1's
/// `PinnedKeyVerifier`): a pinned key on a chain that does not verify is still refused. With no inner verifier
/// (`verify: pin`) the pin alone decides, and the handshake signature still proves the far end holds the key.
#[derive(Debug)]
struct Pinned {
    inner: Option<Arc<WebPkiServerVerifier>>,
    pins: Vec<[u8; 32]>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verified = match &self.inner {
            Some(inner) => inner.verify_server_cert(
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                now,
            )?,
            None => ServerCertVerified::assertion(),
        };
        let key = spki(end_entity.as_ref())
            .ok_or_else(|| rustls::Error::General(PIN_UNREADABLE.into()))?;
        let digest = busbar_crypto::sha256(key);
        if self.pins.iter().any(|p| busbar_crypto::ct_eq(p, &digest)) {
            Ok(verified)
        } else {
            Err(rustls::Error::General(PIN_REFUSED.into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        match &self.inner {
            Some(inner) => inner.verify_tls12_signature(message, cert, dss),
            None => crypto_tls::verify_tls12_signature(message, cert, dss),
        }
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        match &self.inner {
            Some(inner) => inner.verify_tls13_signature(message, cert, dss),
            None => crypto_tls::verify_tls13_signature(message, cert, dss),
        }
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        match &self.inner {
            Some(inner) => inner.supported_verify_schemes(),
            None => crypto_tls::signature_algorithms().supported_schemes(),
        }
    }
}

/// RFC 5929 §4.1 `tls-server-end-point` channel binding for DER leaf certificate `cert`.
pub fn end_point_binding(cert: &[u8]) -> EndPointBinding {
    enum HashKind {
        Sha384,
        Sha512,
    }
    fn alg_oid(id: &[u8]) -> Option<(&[u8], &[u8])> {
        let body = contents(sequence(id)?)?;
        let (tag, oid) = element(body)?;
        (tag == 0x06).then(|| {
            (
                contents(oid).unwrap_or_default(),
                body.get(oid.len()..).unwrap_or_default(),
            )
        })
    }
    fn pick(oid: &[u8]) -> Option<HashKind> {
        const SHA384_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C];
        const SHA512_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D];
        const ECDSA_SHA384: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03];
        const ECDSA_SHA512: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x04];
        const SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
        const SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
        match oid {
            SHA384_RSA | ECDSA_SHA384 | SHA384 => Some(HashKind::Sha384),
            SHA512_RSA | ECDSA_SHA512 | SHA512 => Some(HashKind::Sha512),
            _ => None,
        }
    }
    let sig_hash = (|| {
        const RSA_PSS: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A];
        let body = contents(sequence(cert)?)?;
        let (_, tbs) = element(body)?;
        let (oid, params) = alg_oid(body.get(tbs.len()..)?)?;
        if oid != RSA_PSS {
            return pick(oid);
        }
        let (tag, first) = element(contents(sequence(params)?)?)?;
        (tag == 0xA0)
            .then(|| contents(first).and_then(alg_oid).and_then(|(o, _)| pick(o)))
            .flatten()
    })();
    match sig_hash {
        Some(HashKind::Sha384) => EndPointBinding::of(&busbar_crypto::sha384(cert)),
        Some(HashKind::Sha512) => EndPointBinding::of(&busbar_crypto::sha512(cert)),
        None => EndPointBinding::of(&busbar_crypto::sha256(cert)),
    }
}

/// The SubjectPublicKeyInfo of a DER certificate, whole (rc1's walk): Certificate → TBSCertificate → past the
/// optional version and the five members before the key.
fn spki(cert: &[u8]) -> Option<&[u8]> {
    const TAG_VERSION: u8 = 0xA0;
    const MEMBERS_BEFORE_KEY: usize = 5;
    let certificate = sequence(cert)?;
    let tbs = sequence(contents(certificate)?)?;
    let mut rest = contents(tbs)?;
    if rest.first() == Some(&TAG_VERSION) {
        let (_, version) = element(rest)?;
        rest = rest.get(version.len()..)?;
    }
    for _ in 0..MEMBERS_BEFORE_KEY {
        let (_, member) = element(rest)?;
        rest = rest.get(member.len()..)?;
    }
    sequence(rest)
}

/// (tag, whole) of one DER element off the front of `buf`, DER-strict on length.
fn element(buf: &[u8]) -> Option<(u8, &[u8])> {
    let (&tag, rest) = buf.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, header) = if first < 0x80 {
        (usize::from(first), 2usize)
    } else if first == 0x80 {
        return None;
    } else {
        let count = usize::from(first & 0x7f);
        if count > 4 {
            return None;
        }
        let bytes = rest.get(..count)?;
        if bytes.first() == Some(&0) {
            return None;
        }
        let len = bytes
            .iter()
            .fold(0usize, |len, b| (len << 8) | usize::from(*b));
        if len < 0x80 {
            return None;
        }
        (len, 2 + count)
    };
    let whole = buf.get(..header.checked_add(len)?)?;
    Some((tag, whole))
}

/// The SEQUENCE off the front of `buf`, whole.
fn sequence(buf: &[u8]) -> Option<&[u8]> {
    let (tag, whole) = element(buf)?;
    (tag == 0x30).then_some(whole)
}

/// The contents of one whole DER element.
fn contents(whole: &[u8]) -> Option<&[u8]> {
    let first = *whole.get(1)?;
    let header = if first < 0x80 {
        2
    } else {
        2 + usize::from(first & 0x7f)
    };
    whole.get(header..)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_destination_matches_its_host_wildcard_ip_or_cidr() {
        assert!(matches("api.example.com", "API.example.com"));
        assert!(matches("*.example.com", "a.example.com"));
        assert!(!matches("*.example.com", "example.com"));
        assert!(matches("127.0.0.1", "127.0.0.1"));
        assert!(!matches("127.0.0.1", "localhost"));
        assert!(matches("10.0.0.0/8", "10.2.3.4"));
        assert!(!matches("10.0.0.0/8", "11.0.0.1"));
        assert!(matches("::1/128", "::1"));
        assert!(!matches("10.0.0.0/8", "ten.example"));
    }

    #[test]
    fn a_matching_destination_replaces_the_base_set_unless_it_includes_the_roots() {
        let entry = |include_roots| Destination {
            matches: "127.0.0.1".into(),
            trust: Trust {
                roots: true,
                anchors: vec!["CA".into()],
                pins: Vec::new(),
                pin_only: false,
            },
            include_roots,
        };
        let mut outbound = Outbound {
            base: Trust {
                roots: true,
                anchors: vec!["BASE".into()],
                pins: Vec::new(),
                pin_only: false,
            },
            destinations: vec![entry(false)],
            allow_private: false,
        };
        let trust = outbound.trust("127.0.0.1");
        assert!(!trust.roots);
        assert_eq!(trust.anchors, ["CA"]);
        assert_eq!(outbound.trust("example.com"), outbound.base);
        outbound.destinations = vec![entry(true)];
        let trust = outbound.trust("127.0.0.1");
        assert!(trust.roots);
        assert_eq!(trust.anchors, ["CA", "BASE"]);
    }

    #[test]
    fn a_pin_reads_in_hex_and_base64() {
        let hex = "00".repeat(31) + "ff";
        let mut want = [0u8; 32];
        want[31] = 0xff;
        assert_eq!(pin(&format!("sha256:{hex}")), Some(want));
        assert_eq!(pin(&hex), Some(want));
        assert_eq!(
            pin("sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAP8="),
            Some(want)
        );
        assert_eq!(
            pin("sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAP8=="),
            None
        );
        assert_eq!(pin("sha256:zz"), None);
    }

    #[test]
    fn no_anchor_at_all_is_refused() {
        let trust = Trust {
            roots: false,
            anchors: Vec::new(),
            pins: Vec::new(),
            pin_only: false,
        };
        assert!(Client::new(&trust).is_err());
        let trust = Trust {
            roots: false,
            anchors: vec!["not a PEM".into()],
            pins: Vec::new(),
            pin_only: false,
        };
        assert!(Client::new(&trust).is_err());
    }
}
