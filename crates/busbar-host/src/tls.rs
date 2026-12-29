// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Outbound and listener TLS configuration, SPKI pinning, system roots, and RFC 5929 channel bindings.
//! All configs go through `busbar-crypto`'s TLS constructor; certificate verification cannot be disabled.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::{net::IpAddr, time::Instant};

use busbar_crypto::tls as crypto_tls;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use tokio::net::TcpStream;

const PIN_REFUSED: &str = "the peer's key is not one this destination is pinned to";
const PIN_UNREADABLE: &str = "peer certificate carries no readable key";

/// Base root certificate store for outbound TLS verification.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Roots {
    #[default]
    Bundled,
    System,
    None,
}

/// Trust anchors, SPKI pins, and optional client identity for an outbound TLS dial.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Trust {
    pub roots: Roots,
    pub anchors: Vec<String>,
    pub pins: Vec<[u8; 32]>,
    /// When true (`verify: pin`), trust solely by pinned SPKI without CA chain/hostname verification.
    pub pin_only: bool,
    pub client_identity: Option<Wiped>,
}

/// Outbound TLS trust store (`outbound.tls`) with per-destination overrides.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Outbound {
    pub base: Trust,
    pub destinations: Vec<Destination>,
    /// When true (`outbound.block_private_addresses: false`), allows provider-egress fetches to private IPs.
    pub allow_private: bool,
    /// `outbound.proxy_resolution: proxy`: the egress proxy resolves the names dialled through it.
    pub proxy_resolves: bool,
}

/// Per-destination override under `outbound.tls.destinations`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Destination {
    /// Exact hostname, `*.domain` wildcard (at least two labels), IP, or CIDR.
    pub matches: String,
    pub trust: Trust,
    pub include_roots: bool,
}

impl Outbound {
    /// Resolves effective [`Trust`] for `host` by merging all matching destination rules.
    pub fn trust(&self, host: &str) -> Trust {
        let all = self.destinations.iter();
        let matched: Vec<&Destination> = all.filter(|d| matches(&d.matches, host)).collect();
        if matched.is_empty() {
            return self.base.clone();
        }
        let mut anchors = Vec::new();
        let mut pins = Vec::new();
        let mut pin_only = true;
        let mut include_roots = false;
        let mut client_identity = self.base.client_identity.clone();
        for entry in &matched {
            anchors.extend(entry.trust.anchors.iter().cloned());
            for pin in &entry.trust.pins {
                if !pins.contains(pin) {
                    pins.push(*pin);
                }
            }
            pin_only &= entry.trust.pin_only;
            include_roots |= entry.include_roots;
            if let Some(id) = &entry.trust.client_identity {
                client_identity = Some(id.clone());
            }
        }
        // Matching destinations replace base anchors unless any sets `include_roots` or none states anchors.
        let keeps = include_roots || anchors.is_empty();
        if keeps {
            anchors.extend(self.base.anchors.iter().cloned());
        }
        Trust {
            roots: if keeps { self.base.roots } else { Roots::None },
            anchors,
            pins,
            pin_only,
            client_identity,
        }
    }
}

/// Whether a destination `pattern` names the dial `host`: a name entry matches only a name (single-label wildcards
/// like `*.internal` are never admitted), an IP or CIDR entry only an IP literal.
pub(crate) fn matches(pattern: &str, host: &str) -> bool {
    let pattern = pattern.trim().trim_end_matches('.');
    let host = host.trim_end_matches('.');
    if let Some(domain) = pattern.strip_prefix("*.") {
        if !domain.contains('.') || domain.starts_with('.') || domain.contains('*') {
            return false;
        }
        let lower = host.to_ascii_lowercase();
        let suffix = format!(".{}", domain.to_ascii_lowercase());
        return host.parse::<IpAddr>().is_err()
            && lower.len() > suffix.len()
            && lower.ends_with(&suffix);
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

/// Parses a SHA-256 SPKI pin (`sha256:<hex>`, `<hex>`, `sha256/<base64>`, or `<base64>`).
pub fn pin(text: &str) -> Option<[u8; 32]> {
    let text = text.trim();
    let hex = text.strip_prefix("sha256:").unwrap_or(text);
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return busbar_plugin_sdk::codec::hex_decode(hex.as_bytes())?
            .as_slice()
            .try_into()
            .ok();
    }
    let raw = text.strip_prefix("sha256/").unwrap_or(text);
    let body = raw.strip_suffix('=').unwrap_or(raw);
    if body.len() != 43 {
        return None;
    }
    let mut padded = [b'='; 44];
    padded[..43].copy_from_slice(body.as_bytes());
    busbar_plugin_sdk::codec::base64_decode(&padded)?
        .as_slice()
        .try_into()
        .ok()
}

/// Zeroizing PEM string.
pub type Wiped = zeroize::Zeroizing<String>;

/// Listener TLS PEM material: `(source_label, pem_text)` pairs so errors cite sources, never key material.
pub struct Material<'a> {
    pub cert: (&'a str, &'a str),
    pub key: (&'a str, &'a str),
    pub client_ca: Option<(&'a str, &'a str)>,
    pub optional: bool,
}

fn parse_pem_certs(
    pem: &[u8],
    parse_err: &str,
    empty_err: &str,
) -> Result<Vec<CertificateDer<'static>>, String> {
    let certs = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{parse_err}: {e}"))?;
    if certs.is_empty() {
        return Err(empty_err.to_owned());
    }
    Ok(certs)
}

/// Reads the first private key section from PEM (wiping each DER buffer as it drops).
fn parse_pem_key(
    pem: &[u8],
) -> Result<rustls::pki_types::PrivateKeyDer<'static>, rustls::pki_types::pem::Error> {
    use rustls::pki_types::pem::{Error as PemError, SectionKind};
    use rustls::pki_types::{PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer};
    type Section = (SectionKind, Vec<u8>);
    for section in <Section as rustls::pki_types::pem::PemObject>::pem_slice_iter(pem) {
        let (kind, der) = section?;
        let der = zeroize::Zeroizing::new(der);
        if matches!(
            kind,
            SectionKind::PrivateKey | SectionKind::RsaPrivateKey | SectionKind::EcPrivateKey
        ) {
            let copy = der.to_vec();
            return Ok(match kind {
                SectionKind::RsaPrivateKey => PrivatePkcs1KeyDer::from(copy).into(),
                SectionKind::EcPrivateKey => PrivateSec1KeyDer::from(copy).into(),
                _ => PrivatePkcs8KeyDer::from(copy).into(),
            });
        }
    }
    Err(PemError::NoItemsFound)
}

fn now_ns() -> u64 {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    let epoch = *EPOCH.get_or_init(Instant::now);
    u64::try_from(Instant::now().saturating_duration_since(epoch).as_nanos())
        .unwrap_or(u64::MAX)
        .saturating_add(1)
}

/// Builds a verified listener `rustls::ServerConfig` through `busbar-crypto`.
pub fn server(m: &Material<'_>) -> Result<Arc<rustls::ServerConfig>, String> {
    use rustls::pki_types::pem::Error as PemError;
    let ((cert_src, cert), (key_src, key)) = (m.cert, m.key);
    let certs = parse_pem_certs(
        cert.as_bytes(),
        &format!("cannot parse TLS cert ({cert_src})"),
        &format!(
            "TLS cert ({cert_src}) contains no certificates (expected a PEM chain, leaf first)"
        ),
    )?;
    let key = parse_pem_key(key.as_bytes()).map_err(|e| match e {
        PemError::NoItemsFound => format!(
            "TLS key ({key_src}) contains no private key (expected PKCS#8 / PKCS#1 / SEC1 PEM)"
        ),
        other => format!("cannot parse TLS key ({key_src}): {other}"),
    })?;
    let verifier = match m.client_ca {
        None => None,
        Some((src, pem)) => {
            let cas = parse_pem_certs(
                pem.as_bytes(),
                &format!("cannot parse TLS client_ca ({src})"),
                &format!("TLS client_ca ({src}) contains no CA certificates"),
            )?;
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
    let tickets = crypto_tls::ListenerTickets::new("listener", now_ns)
        .map_err(|e| format!("cannot build the TLS session tickets: {e}"))?;
    crypto_tls::server_config(|builder| {
        let builder = match verifier {
            Some(verifier) => builder.with_client_cert_verifier(verifier),
            None => builder.with_no_client_auth(),
        };
        let mut config = builder.with_single_cert(certs, key)?;
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        config.cert_compressors.clear();
        config.cert_compression_cache = Arc::new(rustls::compress::CompressionCache::Disabled);
        tickets.install(&mut config);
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
    impl_one! { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("Client(..)") } }
}

impl PartialEq for Client {
    impl_one! { fn eq(&self, other: &Self) -> bool { Arc::ptr_eq(&self.config, &other.config) } }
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

    impl_one! { pub fn as_bytes(&self) -> &[u8] { self.digest.get(..self.len).unwrap_or_default() } }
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
    let certs = parse_pem_certs(
        pem,
        "cannot parse client TLS cert",
        "client TLS cert contains no certificates",
    )?;
    let key = parse_pem_key(pem).map_err(|e| match e {
        rustls::pki_types::pem::Error::NoItemsFound => {
            "client TLS cert contains no private key".into()
        }
        other => format!("cannot parse client TLS key: {other}"),
    })?;
    Ok((certs, key))
}

impl Client {
    impl_one! {
        /// Stable process-unique identifier for idle-connection keying.
        pub fn id(&self) -> u64 { self.id }
        pub fn client_config(&self) -> Arc<ClientConfig> { Arc::clone(&self.config) }
    }

    /// The config `trust` states: its anchors parsed, its verifier built and the backend's approval had.
    pub fn new(trust: &Trust) -> Result<Self, String> {
        Self::with_opts(&ClientOpts {
            trust,
            alpn: "",
            client_cert: None,
        })
    }

    /// Returns a 1-minute cached [`Client`] for `trust` (keyed by `digest`) to share session resumption and avoid re-parsing roots.
    pub(crate) fn cached(trust: &Trust, digest: [u8; 32]) -> Result<Self, String> {
        type Clients = std::collections::BTreeMap<[u8; 32], (Instant, Client)>;
        static CLIENTS: std::sync::LazyLock<std::sync::Mutex<Clients>> =
            std::sync::LazyLock::new(Default::default);
        let fresh =
            |(at, _): &&(Instant, Client)| at.elapsed() < std::time::Duration::from_secs(60);
        let held = crate::lock_of(&CLIENTS)
            .get(&digest)
            .filter(fresh)
            .map(|(_, c)| c.clone());
        if let Some(client) = held {
            return Ok(client);
        }
        let client = Self::new(trust)?;
        let mut clients = crate::lock_of(&CLIENTS);
        if clients.len() >= 64 {
            clients.clear();
        }
        clients.insert(digest, (Instant::now(), client.clone()));
        Ok(client)
    }

    /// Builds a verified client config with optional ALPN and optional PEM client identity.
    pub fn with_opts(opts: &ClientOpts<'_>) -> Result<Self, String> {
        let trust = opts.trust;
        let mut store = RootCertStore::empty();
        match trust.roots {
            Roots::Bundled => store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
            Roots::System => load_system_roots(&mut store)?,
            Roots::None => {}
        }
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        for pem in &trust.anchors {
            let mut any = false;
            let mut saw_expired = false;
            for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
                let cert = cert.map_err(|e| format!("a trust anchor does not parse: {e}"))?;
                if !validate_anchor_der(cert.as_ref(), now_secs)? {
                    saw_expired = true;
                    continue;
                }
                store
                    .add(cert)
                    .map_err(|e| format!("a trust anchor is not usable: {e}"))?;
                any = true;
            }
            if !any {
                return Err(if saw_expired {
                    "a trust anchor certificate is expired"
                } else {
                    "a trust anchor holds no certificate"
                }
                .into());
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
        let cert_pem = opts
            .client_cert
            .or_else(|| trust.client_identity.as_ref().map(|s| s.as_bytes()));
        let identity = cert_pem.map(parse_client_identity).transpose()?;
        let alpn = (!opts.alpn.is_empty()).then(|| vec![opts.alpn.as_bytes().to_vec()]);
        let config = crypto_tls::client_config(|b| {
            let wants_auth = match verifier {
                Some(verifier) if trust.pins.is_empty() => b.with_webpki_verifier(verifier),
                inner => b
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(Pinned {
                        inner,
                        pins: trust.pins.clone(),
                    })),
            };
            let mut cfg = match identity {
                Some((certs, key)) => wants_auth.with_client_auth_cert(certs, key)?,
                None => wants_auth.with_no_client_auth(),
            };
            if let Some(protos) = alpn {
                cfg.alpn_protocols = protos;
            }
            Ok(cfg)
        });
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

pub(crate) struct Failed {
    pub(crate) untrusted: bool,
    pub(crate) why: String,
}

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
                untrusted: refused.is_some_and(not_trusted),
                why: format!("TLS with {host} failed: {e}"),
            }
        })
}

// Enforces webpki chain/name verification (unless `pin_only`) plus SHA-256 SPKI pin matching.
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
            Some(i) => {
                i.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)?
            }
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
        msg: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.as_deref().map_or_else(
            || crypto_tls::verify_tls12_signature(msg, cert, dss),
            |i| i.verify_tls12_signature(msg, cert, dss),
        )
    }

    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.as_deref().map_or_else(
            || crypto_tls::verify_tls13_signature(msg, cert, dss),
            |i| i.verify_tls13_signature(msg, cert, dss),
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.as_deref().map_or_else(
            || crypto_tls::signature_algorithms().supported_schemes(),
            ServerCertVerifier::supported_verify_schemes,
        )
    }
}

/// RFC 5929 §4.1 `tls-server-end-point` channel binding for DER leaf certificate `cert`.
pub fn end_point_binding(cert: &[u8]) -> EndPointBinding {
    fn alg_oid(id: &[u8]) -> Option<(&[u8], &[u8])> {
        let body = contents(sequence(id)?)?;
        let (tag, oid) = element(body)?;
        (tag == 0x06).then(|| {
            let head = contents(oid).unwrap_or_default();
            (head, body.get(oid.len()..).unwrap_or_default())
        })
    }
    fn hash_cert(oid: &[u8], cert: &[u8]) -> Option<EndPointBinding> {
        match oid {
            [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C]
            | [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03]
            | [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02] => {
                Some(EndPointBinding::of(&busbar_crypto::sha384(cert)))
            }
            [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D]
            | [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x04]
            | [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03] => {
                Some(EndPointBinding::of(&busbar_crypto::sha512(cert)))
            }
            _ => None,
        }
    }
    (|| {
        let body = contents(sequence(cert)?)?;
        let (_, tbs) = element(body)?;
        let (oid, params) = alg_oid(body.get(tbs.len()..)?)?;
        if oid != [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A] {
            return hash_cert(oid, cert);
        }
        let (tag, first) = element(contents(sequence(params)?)?)?;
        (tag == 0xA0)
            .then(|| {
                contents(first)
                    .and_then(alg_oid)
                    .and_then(|(o, _)| hash_cert(o, cert))
            })
            .flatten()
    })()
    .unwrap_or_else(|| EndPointBinding::of(&busbar_crypto::sha256(cert)))
}

impl_one! {
    /// Whether a refused handshake means a far end that is not the one configured: another name, an issuer the destination
    /// does not trust, or a key other than its pin ([`Pinned`]'s own two texts). An expired or not-yet-valid certificate,
    /// a CA served as the leaf and a fault of rustls itself are ordinary connection failures.
    fn not_trusted(e: &rustls::Error) -> bool { use rustls::CertificateError as C; match e { rustls::Error::InvalidCertificate(why) => matches!(why, C::NotValidForName | C::NotValidForNameContext { .. } | C::UnknownIssuer), rustls::Error::General(why) => [PIN_REFUSED, PIN_UNREADABLE].contains(&why.as_str()), _ => false } }
    /// Sorted files of every directory in the `SSL_CERT_DIR` path list; a missing directory is skipped.
    fn cert_dir_files(dirs: &std::ffi::OsStr) -> Result<Vec<std::path::PathBuf>, String> { let mut files = Vec::new(); for dir in std::env::split_paths(dirs).filter(|d| !d.as_os_str().is_empty()) { match std::fs::read_dir(&dir) { Ok(listed) => files.extend(listed.flatten().map(|e| e.path()).filter(|p| p.is_file())), Err(e) if e.kind() == std::io::ErrorKind::NotFound => {} Err(e) => return Err(format!("SSL_CERT_DIR: {}: {e}", dir.display())) } } files.sort(); Ok(files) }
}

/// Loads OS / system root certificates for `outbound.tls.roots: system`, honoring `SSL_CERT_FILE` / `SSL_CERT_DIR`.
type RootStamp = Vec<(std::path::PathBuf, [u8; 32])>;
type SystemRootCache = Option<(RootStamp, Vec<CertificateDer<'static>>)>;

static SYSTEM_ROOTS_CACHE: std::sync::LazyLock<std::sync::Mutex<SystemRootCache>> =
    std::sync::LazyLock::new(Default::default);

fn load_system_roots(store: &mut RootCertStore) -> Result<(), String> {
    const BUNDLES: &[&str] = &[
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
        "/etc/pki/tls/cacert.pem",
        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
        "/etc/ssl/cert.pem",
    ];
    let env = |k| std::env::var_os(k).filter(|v| !v.is_empty());
    let (file_env, dir_env) = (env("SSL_CERT_FILE"), env("SSL_CERT_DIR"));
    let mut raw_files: Vec<(std::path::PathBuf, Vec<u8>)> = Vec::new();
    if let Some(ref f) = file_env {
        let p: std::path::PathBuf = f.into();
        let bytes = std::fs::read(&p).map_err(|e| format!("SSL_CERT_FILE: {e}"))?;
        raw_files.push((p.clone(), bytes));
    }
    if let Some(ref d) = dir_env {
        let entries = cert_dir_files(d)?.into_iter();
        raw_files.extend(entries.filter_map(|p| std::fs::read(&p).ok().map(|b| (p, b))));
    } else if file_env.is_none() {
        raw_files.extend(BUNDLES.iter().filter_map(|p| {
            std::fs::read(p)
                .ok()
                .filter(|b| !b.is_empty())
                .map(|b| (p.into(), b))
        }));
    }
    let stamp: RootStamp = raw_files
        .iter()
        .map(|(p, b)| (p.clone(), busbar_crypto::sha256(b)))
        .collect();
    if !stamp.is_empty() {
        if let Some((k, certs)) = crate::lock_of(&SYSTEM_ROOTS_CACHE).as_ref() {
            if *k == stamp {
                certs.iter().for_each(|c| {
                    let _ = store.add(c.clone());
                });
                return Ok(());
            }
        }
    }
    let mut valid = Vec::new();
    for (_, b) in &raw_files {
        for c in CertificateDer::pem_slice_iter(b).flatten() {
            if store.add(c.clone()).is_ok() {
                valid.push(c);
            }
        }
        if file_env.is_none() && dir_env.is_none() && !valid.is_empty() {
            break;
        }
    }
    if valid.is_empty() {
        return Err("outbound.tls.roots: system found no root certificates".into());
    }
    *crate::lock_of(&SYSTEM_ROOTS_CACHE) = Some((stamp, valid));
    Ok(())
}

/// Validates that a DER trust anchor is a CA (`BasicConstraints cA=TRUE`), returning `Ok(false)` if expired at `now_secs`.
fn validate_anchor_der(cert: &[u8], now_secs: u64) -> Result<bool, String> {
    impl_one! { fn bad() -> String { "a trust anchor has malformed DER".to_owned() } }
    fn step<'a>(r: &mut &'a [u8]) -> Result<(u8, &'a [u8]), String> {
        let (t, e) = element(r).ok_or_else(bad)?;
        *r = r.get(e.len()..).ok_or_else(bad)?;
        Ok((t, e))
    }
    let tbs =
        sequence(contents(sequence(cert).ok_or_else(bad)?).ok_or_else(bad)?).ok_or_else(bad)?;
    let mut r = contents(tbs).ok_or_else(bad)?;
    if r.first() == Some(&0xA0) {
        let _ = step(&mut r)?;
    }
    for _ in 0..3 {
        let _ = step(&mut r)?;
    }
    let mut vr = contents(step(&mut r)?.1).ok_or_else(bad)?;
    let _ = step(&mut vr)?;
    let (nt, na) = step(&mut vr)?;
    let expired = parse_x509_time(nt, contents(na).ok_or_else(bad)?)
        .is_some_and(|e| now_secs > 0 && e < now_secs);
    for _ in 0..2 {
        let _ = step(&mut r)?;
    }
    let mut is_ca = false;
    while !r.is_empty() {
        let (tag, elem) = step(&mut r)?;
        if tag != 0xA3 {
            continue;
        }
        let mut er =
            contents(sequence(contents(elem).ok_or_else(bad)?).ok_or_else(bad)?).ok_or_else(bad)?;
        while !er.is_empty() {
            let mut f = contents(step(&mut er)?.1).ok_or_else(bad)?;
            let (ot, oid) = step(&mut f)?;
            if ot != 0x06 || contents(oid) != Some(&[0x55, 0x1D, 0x13][..]) {
                continue;
            }
            if f.first() == Some(&0x01) {
                let _ = step(&mut f)?;
            }
            if let Ok((0x04, oct)) = step(&mut f) {
                is_ca = contents(oct)
                    .and_then(sequence)
                    .and_then(contents)
                    .and_then(element)
                    .is_some_and(|(t, b)| {
                        t == 0x01 && contents(b).is_some_and(|v| v.first().is_some_and(|&x| x != 0))
                    });
            }
        }
    }
    is_ca.then_some(!expired).ok_or_else(|| {
        "a trust anchor certificate is not a CA (BasicConstraints cA=TRUE required)".into()
    })
}

fn parse_x509_time(tag: u8, bytes: &[u8]) -> Option<u64> {
    let s = std::str::from_utf8(bytes).ok()?.strip_suffix('Z')?;
    let d = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (yr, o) = match (tag, s.len()) {
        (0x17, 12) => {
            let yy = d(0..2)?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, 2)
        }
        (0x18, 14) => (d(0..4)?, 4),
        _ => return None,
    };
    let (mo, day, h, m, sec) = (
        d(o..o + 2)?,
        d(o + 2..o + 4)?,
        d(o + 4..o + 6)?,
        d(o + 6..o + 8)?,
        d(o + 8..o + 10)?,
    );
    let y = yr - i64::from(mo <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (mo + if mo > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let days = era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468;
    u64::try_from(days * 86_400 + h * 3600 + m * 60 + sec).ok()
}

// Extracts the DER SubjectPublicKeyInfo element from an X.509 Certificate.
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

impl_one! { fn sequence(buf: &[u8]) -> Option<&[u8]> { let (tag, whole) = element(buf)?; (tag == 0x30).then_some(whole) } }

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
                roots: Roots::Bundled,
                anchors: vec!["CA".into()],
                pins: Vec::new(),
                pin_only: false,
                client_identity: None,
            },
            include_roots,
        };
        let mut outbound = Outbound {
            base: Trust {
                roots: Roots::Bundled,
                anchors: vec!["BASE".into()],
                pins: Vec::new(),
                pin_only: false,
                client_identity: None,
            },
            destinations: vec![entry(false)],
            allow_private: false,
            proxy_resolves: false,
        };
        let trust = outbound.trust("127.0.0.1");
        assert_eq!(trust.roots, Roots::None);
        assert_eq!(trust.anchors, ["CA"]);
        assert_eq!(outbound.trust("example.com"), outbound.base);
        outbound.destinations = vec![entry(true)];
        let trust = outbound.trust("127.0.0.1");
        assert_eq!(trust.roots, Roots::Bundled);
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
            roots: Roots::None,
            anchors: Vec::new(),
            pins: Vec::new(),
            pin_only: false,
            client_identity: None,
        };
        assert!(Client::new(&trust).is_err());
        let trust = Trust {
            roots: Roots::None,
            anchors: vec!["not a PEM".into()],
            pins: Vec::new(),
            pin_only: false,
            client_identity: None,
        };
        assert!(Client::new(&trust).is_err());
    }

    #[test]
    fn wildcard_destination_does_not_match_ip_literals() {
        assert!(!matches("*.0.0.1", "127.0.0.1"));
        assert!(!matches("*.1", "127.0.0.1"));
        assert!(!matches("*.internal", "api.internal"));
        assert!(matches("*.example.com", "api.example.com"));
    }

    #[test]
    fn matching_destinations_union_anchors_pins_and_client_identity() {
        let outbound = Outbound {
            base: Trust {
                roots: Roots::Bundled,
                anchors: vec!["BASE".into()],
                pins: Vec::new(),
                pin_only: false,
                client_identity: None,
            },
            destinations: vec![
                Destination {
                    matches: "*.example.com".into(),
                    trust: Trust {
                        roots: Roots::None,
                        anchors: vec!["CA1".into()],
                        pins: vec![[1; 32]],
                        pin_only: false,
                        client_identity: Some(Wiped::new("ID1".into())),
                    },
                    include_roots: false,
                },
                Destination {
                    matches: "api.example.com".into(),
                    trust: Trust {
                        roots: Roots::None,
                        anchors: vec!["CA2".into()],
                        pins: vec![[2; 32]],
                        pin_only: false,
                        client_identity: None,
                    },
                    include_roots: true,
                },
            ],
            allow_private: false,
            proxy_resolves: false,
        };
        let t = outbound.trust("api.example.com");
        assert_eq!(t.roots, Roots::Bundled);
        assert_eq!(t.anchors, ["CA1", "CA2", "BASE"]);
        assert_eq!(t.pins, [[1; 32], [2; 32]]);
        assert_eq!(
            t.client_identity.as_deref().map(String::as_str),
            Some("ID1")
        );
        assert!(
            !t.pin_only,
            "pin_only must be ANDed across matching destinations so a broad rule cannot weaken CA checks"
        );
    }

    #[test]
    fn fix1_a_trailing_dot_destination_still_applies_its_pins() {
        assert!(matches("api.example.com.", "api.example.com"));
        assert!(matches("api.example.com.", "api.example.com."));
        let outbound = Outbound {
            destinations: vec![Destination {
                matches: "api.example.com.".into(),
                trust: Trust {
                    pins: vec![[1; 32]],
                    ..Trust::default()
                },
                include_roots: true,
            }],
            ..Outbound::default()
        };
        assert_eq!(outbound.trust("api.example.com").pins, [[1; 32]]);
    }

    #[test]
    fn ssl_cert_dir_reads_every_listed_directory_and_skips_a_missing_one() {
        let base = std::env::temp_dir().join(format!("busbar-cert-dirs-{}", std::process::id()));
        let (one, two, gone) = (base.join("one"), base.join("two"), base.join("gone"));
        for (dir, file) in [(&one, "a.pem"), (&two, "b.pem")] {
            std::fs::create_dir_all(dir).expect("cert dir");
            std::fs::write(dir.join(file), b"x").expect("cert file");
        }
        let listed = std::env::join_paths([&one, &gone, &two]).expect("path list");
        let files = cert_dir_files(&listed);
        let _ = std::fs::remove_dir_all(&base);
        assert_eq!(files, Ok(vec![one.join("a.pem"), two.join("b.pem")]));
    }
}
