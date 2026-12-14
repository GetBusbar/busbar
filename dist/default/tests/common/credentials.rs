// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

// shared by several test binaries; each uses a subset
#![allow(dead_code)]

use busbar_contract::json::{self, JsonValueTrait};
use std::path::Path;

const ISSUER: &str = "https://issuer.e2e.invalid";
const KEY_ID: &str = "distribution-oidc";

type Idp = (busbar_contract::crypto::ecdsa_p256::KeyPair, String, String);

fn idp() -> &'static Idp {
    use base64::Engine as _;
    static IDP: std::sync::OnceLock<Idp> = std::sync::OnceLock::new();
    IDP.get_or_init(|| {
        let ca_key = busbar_contract::crypto::testing::cert::KeyPair::generate()
            .expect("the local IdP CA key");
        let mut ca_params =
            busbar_contract::crypto::testing::cert::CertificateParams::new(Vec::new())
                .expect("the local IdP CA params");
        ca_params.is_ca = busbar_contract::crypto::testing::cert::IsCa::Ca(
            busbar_contract::crypto::testing::cert::BasicConstraints::Unconstrained,
        );
        let ca = ca_params
            .self_signed(&ca_key)
            .expect("the local IdP CA certificate");
        let issuer = busbar_contract::crypto::testing::cert::Issuer::new(ca_params, ca_key);
        let leaf_key = busbar_contract::crypto::testing::cert::KeyPair::generate()
            .expect("the local IdP leaf key");
        let leaf_params = busbar_contract::crypto::testing::cert::CertificateParams::new(vec![
            "127.0.0.1".into(),
        ])
        .expect("the local IdP leaf params");
        let leaf = leaf_params
            .signed_by(&leaf_key, &issuer)
            .expect("the local IdP leaf certificate");
        let signing_key =
            busbar_contract::crypto::ecdsa_p256::from_pkcs8(&leaf_key.serialize_der())
                .expect("the IdP's P-256 signing key");
        let point = &signing_key.public_key();
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let jwks = json::json!({"keys": [{
            "kty": "EC", "crv": "P-256", "kid": KEY_ID, "alg": "ES256", "use": "sig",
            "x": b64.encode(&point[1..33]), "y": b64.encode(&point[33..65]),
        }]})
        .to_string();
        let cert_pem = ca.pem();
        let private = rustls_pki_types::PrivateKeyDer::Pkcs8(
            rustls_pki_types::PrivatePkcs8KeyDer::from(leaf_key.serialize_der()),
        );
        let tls = busbar_contract::crypto::tls::server_config(|b| {
            b.with_no_client_auth().with_single_cert(
                vec![leaf.der().clone()],
                private,
            )
        })
        .expect("the IdP TLS certificate");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("the local IdP port");
        let jwks_url = format!("https://{}/jwks", listener.local_addr().expect("the IdP address"));
        std::thread::spawn(move || {
            use std::io::{Read as _, Write as _};
            for socket in listener.incoming() {
                let Ok(socket) = socket else { continue };
                socket.set_read_timeout(Some(std::time::Duration::from_secs(5))).ok();
                socket.set_write_timeout(Some(std::time::Duration::from_secs(5))).ok();
                let session = rustls::ServerConnection::new(tls.clone()).expect("TLS session");
                let mut stream = rustls::StreamOwned::new(session, socket);
                let mut request = Vec::new();
                loop {
                    let mut byte = [0];
                    match stream.read(&mut byte) {
                        Ok(1) => request.push(byte[0]),
                        _ => break,
                    }
                    if request.ends_with(b"\r\n\r\n") || request.len() > 8192 {
                        break;
                    }
                }
                let (status, body) = if request.starts_with(b"GET /jwks HTTP/1.1\r\n") {
                    ("200 OK", jwks.as_str())
                } else {
                    ("404 Not Found", "{}")
                };
                let _ = write!(stream,
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len());
                let _ = stream.flush();
                stream.conn.send_close_notify();
                let _ = stream.flush();
            }
        });
        (signing_key, jwks_url, cert_pem)
    })
}

/// Start the local IdP before launching a distribution process.
pub fn issuer() {
    let _ = idp();
}

fn cert_pem() -> &'static str {
    &idp().2
}

pub fn settings(audience: &str) -> serde_json::Map<String, serde_json::Value> {
    serde_json::json!({
        "issuer": ISSUER,
        "audience": audience,
        "jwks_url": idp().1,
        "ca_cert_pem": cert_pem(),
        "role_claim": "roles",
        "authorization_endpoint": format!("{ISSUER}/authorize"),
        "token_endpoint": format!("{ISSUER}/token"),
    })
    .as_object()
    .expect("OIDC settings")
    .clone()
}

/// Exact issuer-qualified identity emitted by the pinned OIDC verifier for this IdP.
pub fn principal_id(sub: &str) -> String {
    use base64::Engine as _;
    format!(
        "oidc-v2:{}:{sub}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(ISSUER)
    )
}

pub fn token_for(sub: &str, roles: &[&str], aud: &str) -> String {
    token_with_claims(sub, roles, aud, serde_json::json!({}))
}

/// Sign additional test claims with the same actual IdP key used by the product verifier.
pub fn token_with_claims(sub: &str, roles: &[&str], aud: &str, extra: serde_json::Value) -> String {
    use base64::Engine as _;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the clock")
        .as_secs();
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let header = b64.encode(
        json::to_vec(&json::json!({
            "alg": "ES256", "typ": "JWT", "kid": KEY_ID,
        }))
        .expect("JWT header"),
    );
    let mut claims = serde_json::json!({
        "iss": ISSUER, "aud": aud, "sub": sub, "roles": roles,
        "exp": now + 3600, "nbf": now.saturating_sub(10),
    });
    claims.as_object_mut().unwrap().extend(
        extra
            .as_object()
            .expect("additional test claims are an object")
            .clone(),
    );
    let claims = b64.encode(serde_json::to_vec(&claims).expect("JWT claims"));
    let signed = format!("{header}.{claims}");
    let signature = idp()
        .0
        .sign_fixed(signed.as_bytes())
        .expect("sign the IdP token");
    format!("{signed}.{}", b64.encode(signature))
}

pub fn issuer_settings_yaml(audience: &str, indent: usize) -> String {
    settings(audience)
        .into_iter()
        .map(|(k, v)| format!("{}{k}: {v}\n", " ".repeat(indent)))
        .collect()
}

pub const HARNESS_FIRST_PARTY_KEY_ENV: &str = "BUSBAR_TEST_HARNESS_FIRST_PARTY_KEY";

pub fn harness_release_key() -> busbar_plugin_loader::sign::SigningKey {
    super::plugins::key(0x5a)
}

pub fn harness_release_key_hex() -> String {
    hex::encode(harness_release_key().verifying_key().as_bytes())
}

/// Stage the token-verifying image as a native MIN-3 archive, its manifest completed from the
/// image's stamp and header as `busbar pack` completes it (alias and former_names are the image's,
/// never a test word).
pub fn install_auth_plugin(plugins_dir: &Path, module: &str, first_party: bool) {
    let path = super::plugins::token_verifier_cdylib_path().unwrap_or_else(|| {
        super::plugins::missing(
            "pinned token-verifying `kind: auth` plugin's",
            super::plugins::BUILD_PINNED,
        )
    });
    let lib = std::fs::read(&path).unwrap_or_else(|_| {
        super::plugins::missing(
            "pinned token-verifying `kind: auth` plugin's",
            super::plugins::BUILD_PINNED,
        )
    });
    let publisher = if first_party {
        super::plugins::FIXTURE_PUBLISHER
    } else {
        "third-party"
    };
    let m = super::plugins::native_manifest("auth", &path, publisher);
    let bytes = if first_party {
        super::plugins::signed(&harness_release_key(), m, &lib)
    } else {
        super::plugins::signed(&super::plugins::key(0x33), m, &lib)
    };
    std::fs::create_dir_all(plugins_dir).expect("the plugins dir");
    std::fs::write(plugins_dir.join(format!("{module}.tar.gz")), bytes).expect("write the tarball");
}

pub fn generate_signing_key() -> ([u8; 32], String) {
    let out = std::process::Command::new(super::boot::exe())
        .arg("--generate-signing-key")
        .output()
        .expect("run busbar --generate-signing-key");
    assert!(out.status.success(), "--generate-signing-key failed");
    let hex_key = String::from_utf8(out.stdout)
        .expect("the key is text")
        .trim()
        .to_string();
    let bytes: [u8; 32] = hex::decode(&hex_key)
        .expect("the signing key is hex")
        .try_into()
        .expect("the signing key is 32 bytes");
    (bytes, hex_key)
}

pub fn bind_key(secret: &[u8; 32], plain: &str, audience: &str) -> String {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let body = plain
        .strip_prefix("bbk_")
        .unwrap_or_else(|| panic!("not a busbar key: {plain}"));
    let payload = body.split('.').next().expect("a payload");
    let claims: json::Value =
        json::parse_value(&b64.decode(payload).expect("base64 claims")).expect("JSON claims");
    let mut bound = json::json!({
        "sub": claims["sub"],
        "exp": claims["exp"],
        "kid": claims["kid"],
        "a": audience,
    });
    if let Some(g) = claims.get("g") {
        bound["g"] = g.clone();
    }
    let raw = json::to_vec(&bound).expect("claims serialize");
    let sig = busbar_contract::crypto::ed25519::SigningKey::from_seed(secret)
        .expect("the signing key is a valid Ed25519 seed")
        .sign(&raw);
    format!("bbk_{}.{}", b64.encode(&raw), b64.encode(sig))
}
