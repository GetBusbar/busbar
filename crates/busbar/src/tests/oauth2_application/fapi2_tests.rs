// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::JsonContainerTrait as _;
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use busbar_contract::crypto::{ecdsa_p256, rsa as crypto_rsa};
use busbar_contract::json::{self, json, JsonType, JsonValueTrait as _, Value};

use busbar_core_oauth2::config::{OauthAsCfg, StaticClientCfg, StaticClientJwk, StaticClientJwks};

use super::browser::{
    answer_consent_as, encode_component, location, path_of, percent_decode, query_param, send,
    send_as, Jar,
};

const REDIRECT_URI: &str = "http://127.0.0.1:9999/cb";

const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const SCOPE: &str = "read";
const RESOURCE_REQUEST: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"fapi2","version":"1"}}}"#;
const CLIENT_ID: &str = "fapi-client";
const OTHER_CLIENT_ID: &str = "fapi-client-2";

const RSA_CLIENT_ID: &str = "fapi-client-ps256";

const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

static JTI: AtomicU64 = AtomicU64::new(0);

fn jti() -> String {
    format!("jti-{}-{}", now(), JTI.fetch_add(1, Ordering::Relaxed))
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after the epoch")
        .as_secs()
}

struct Key {
    pair: ecdsa_p256::KeyPair,
    kid: &'static str,
}

impl Key {
    fn new(kid: &'static str) -> Self {
        let pkcs8 = ecdsa_p256::generate_pkcs8().expect("generate a P-256 key");
        let pair = ecdsa_p256::from_pkcs8(&pkcs8).expect("load the key just generated");
        Self { pair, kid }
    }

    fn coordinates(&self) -> (String, String) {
        let point = &self.pair.public_key();
        (B64.encode(&point[1..33]), B64.encode(&point[33..65]))
    }

    fn static_jwk(&self) -> StaticClientJwk {
        let (x, y) = self.coordinates();
        StaticClientJwk {
            kty: "EC".to_string(),
            crv: Some("P-256".to_string()),
            x: Some(x),
            y: Some(y),
            n: None,
            e: None,
            kid: Some(self.kid.to_string()),
            alg: Some("ES256".to_string()),
            d: None,
        }
    }

    fn public_json(&self) -> Value {
        let (x, y) = self.coordinates();
        json!({ "kty": "EC", "crv": "P-256", "x": x, "y": y })
    }

    fn thumbprint(&self) -> String {
        let (x, y) = self.coordinates();
        let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
        B64.encode(busbar_contract::crypto::sha256(canonical.as_bytes()))
    }

    fn sign(&self, header: &Value, claims: &Value) -> String {
        let input = format!(
            "{}.{}",
            B64.encode(header.to_string()),
            B64.encode(claims.to_string())
        );
        let sig = self.pair.sign_fixed(input.as_bytes()).expect("sign");
        format!("{input}.{}", B64.encode(sig))
    }

    fn assertion(&self, client_id: &str, aud: Value) -> String {
        self.sign(
            &json!({ "alg": "ES256", "kid": self.kid }),
            &json!({
                "iss": client_id,
                "sub": client_id,
                "aud": aud,
                "jti": jti(),
                "iat": now(),
                "exp": now() + 60,
            }),
        )
    }

    fn proof(&self, htm: &str, htu: &str) -> String {
        self.sign(
            &json!({ "typ": "dpop+jwt", "alg": "ES256", "jwk": self.public_json() }),
            &json!({ "jti": jti(), "htm": htm, "htu": htu, "iat": now() }),
        )
    }

    fn resource_proof(&self, htm: &str, htu: &str, ath: Option<&str>, iat: u64) -> String {
        let mut claims = json!({ "jti": jti(), "htm": htm, "htu": htu, "iat": iat });
        if let Some(ath) = ath {
            claims["ath"] = json!(ath);
        }
        self.sign(
            &json!({ "typ": "dpop+jwt", "alg": "ES256", "jwk": self.public_json() }),
            &claims,
        )
    }
}

const RSA_TEST_KEY_PKCS8: &str = concat!(
    "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7yYGm5BUFWye7k6VKJySWzoRSnDf+Juv4e/YF7jesW86L",
    "pqpQ7KLhBF4oWMYtKPK9aifQN03G/zv9OdQ2cuMLthbVp3pE5M2hQvknd6+IJFohCBsaXEKo8cPoq/0IMlQI6/pL6pQB6U6V",
    "GCsQPE5EbNRR68i+4H13UTd3Snvis1nqdtIkcEvE/vVBBhUeFq6UmkzB/vcxbxy5/9rjB/wGjK+yh1puoY1OXbzPspacY+iT",
    "HZ0lLtfdkIRuK3BcF2dowFm6kUVeHe8RkwtJRaVGt17RDt2BjAShzjTxPgEHI2PCZNF8A63W4M34K7cJPgFU/WVsEKmD24OG",
    "ZQOv8AZtAgMBAAECggEAVSuDnkn8Lr21O6IvaX5vXea0pTMtQhwtEjpGz1HH9mh9OWGSBboN9biha/M3juvvjHFFNW6f3A2P",
    "C77avQdGat1fZe/byLtteCKEFp52Am1aY3jlsgL+SNm+XR0EWl9ZNeKxVxVBo8xJU93uSiLP7MDfW3hxSAFRZnhzi6tAnQSr",
    "LzpazSFwhUhM93HU5yp2tuGLDD+yimmqjZ8lkZHrxX2qsBdHMgje0a+BwtPZTLBlxL282KucDzgl3Xyz15ldLaBHyC5eJMdZ",
    "KI5aq+jDR9gV8D/EXdWztjoLkZC7tv7uAlvfZLybb85q9CLqC5bENVvEAXtqbE8cnQwCSczQkQKBgQD1dF+pLBYSvVtCBwzM",
    "SsPF2YY/pSiuXNuo8LdEeX/fwkH8lJNs8aP5f21f20/FE97l33xovu/ClwUBNWSfYNMTBNQICNPdzBsQY7fP0G4ZNwTaDZyd",
    "tQcoBH7tN/IsUhL5FylxgX8e5ZTaReo0iDkyfb1CPmQ4UARobBMHLV81ewKBgQDD2uDzyIiLTuAkFndEIbQlYtlU0puF0toI",
    "V4xtV2F66B/608yF0Oks6vYe/jDC2lMJVz0CddBjWZgcrwW2Ce6t+EDh5jBp/T34RskMmaS9bF/A8flSzTmBda0+vFNC2N6g",
    "m15cfm2LSYrVmWaygZAgawIL2Ea+7Li/Sp07Q0nLNwKBgDv5JEqEkBwiEkMuz8y20+DqxmeUpjz8SVuc/VqIyVrV7yOU9fSf",
    "ki4rGYFbZ8FCmqrWEWLSjGiiV8G01xIuKUSzYE9aQNInxdEaXFY1mkEk9VWGD+dkzQvVFWJG0jBMGYCtTR4Dwxi8hcNTY+dU",
    "BY21tWGTNw+fVYRiK8AMMQAzAoGBAIJp4baSxlE00U1WZE5KvwDSBHNV1ddTYnmBinFYaQGFRZ4ooBxO0qVlQ0O58NAevoIO",
    "xAI6Xut4wi//XycrD/JpxxJky8IXrcb/o2oveKHlYxFATsuS+gK5UAXhMvPlIsEBE+E1Ek5YRwkaH2cnnMfpWTB38Au75v0B",
    "exb2JFIbAoGAOZReW1zypnML0VMgDpHmuVVPyw/OnzhLzzcbjW4FzUxNLopEaRsS0ivKig8s82jxDh0fAArSQunHD3voaTtO",
    "HRBoliBzaqJOZhTG+2OSQ8VvI4b+/Z0lGlb4QSeZv1a7FC4nvmth3G4lO1WcnAmlUao4SZ9idGlNj5imrqqIOys=",
);

/// The big-endian modulus and exponent (no leading zeros) of a PKCS#1 `RSAPublicKey` DER.
fn rsa_components(der: &[u8]) -> (Vec<u8>, Vec<u8>) {
    fn header(b: &[u8], tag: u8) -> (usize, usize) {
        assert_eq!(b[0], tag, "unexpected DER tag");
        if b[1] < 0x80 {
            (usize::from(b[1]), 2)
        } else {
            let n = usize::from(b[1] & 0x7f);
            (
                b[2..2 + n]
                    .iter()
                    .fold(0, |a, &x| (a << 8) | usize::from(x)),
                2 + n,
            )
        }
    }
    fn integer(b: &[u8]) -> (Vec<u8>, &[u8]) {
        let (len, offset) = header(b, 0x02);
        let value = &b[offset..offset + len];
        let start = value
            .iter()
            .position(|x| *x != 0)
            .unwrap_or(value.len() - 1);
        (value[start..].to_vec(), &b[offset + len..])
    }
    let (_, offset) = header(der, 0x30);
    let (n, rest) = integer(&der[offset..]);
    let (e, _) = integer(rest);
    (n, e)
}

struct RsaKey {
    pair: crypto_rsa::SigningKey,
    kid: &'static str,
}

impl RsaKey {
    fn new(kid: &'static str) -> Self {
        let der = base64::engine::general_purpose::STANDARD
            .decode(RSA_TEST_KEY_PKCS8)
            .expect("the fixture is base64");
        let pair = crypto_rsa::SigningKey::from_pkcs8(&der).expect("the fixture is PKCS#8");
        Self { pair, kid }
    }

    fn components(&self) -> (String, String) {
        let (n, e) = rsa_components(&self.pair.public_key());
        (B64.encode(&n), B64.encode(&e))
    }

    fn static_jwk(&self) -> StaticClientJwk {
        let (n, e) = self.components();
        StaticClientJwk {
            kty: "RSA".to_string(),
            crv: None,
            x: None,
            y: None,
            n: Some(n),
            e: Some(e),
            kid: Some(self.kid.to_string()),
            alg: Some("PS256".to_string()),
            d: None,
        }
    }

    fn public_json(&self) -> Value {
        let (n, e) = self.components();
        json!({ "kty": "RSA", "n": n, "e": e })
    }

    fn thumbprint(&self) -> String {
        let (n, e) = self.components();
        let canonical = format!(r#"{{"e":"{e}","kty":"RSA","n":"{n}"}}"#);
        B64.encode(busbar_contract::crypto::sha256(canonical.as_bytes()))
    }

    fn sign(&self, alg: &str, header: &Value, claims: &Value) -> String {
        let mut header = header.clone();
        header["alg"] = json!(alg);
        let input = format!(
            "{}.{}",
            B64.encode(header.to_string()),
            B64.encode(claims.to_string())
        );
        let sig = match alg {
            "PS256" => self.pair.sign_pss_sha256(input.as_bytes()),
            _ => self.pair.sign_pkcs1_sha256(input.as_bytes()),
        }
        .expect("sign");
        format!("{input}.{}", B64.encode(&sig))
    }

    fn assertion(&self, alg: &str, client_id: &str, aud: Value) -> String {
        self.sign(
            alg,
            &json!({ "kid": self.kid }),
            &json!({
                "iss": client_id, "sub": client_id, "aud": aud,
                "jti": jti(), "iat": now(), "exp": now() + 60,
            }),
        )
    }

    fn proof(&self, htm: &str, htu: &str, ath: Option<&str>) -> String {
        let mut claims = json!({ "jti": jti(), "htm": htm, "htu": htu, "iat": now() });
        if let Some(ath) = ath {
            claims["ath"] = json!(ath);
        }
        self.sign(
            "PS256",
            &json!({ "typ": "dpop+jwt", "jwk": self.public_json() }),
            &claims,
        )
    }
}

/// The whole deployment under test, served as the binary serves it: booted in the production
/// order; the test reaches it only through its native listeners (`listen` for the issuer and the
/// resource, `admin_listen` for the operator's approval pages), never a router handed a request.
struct Subject {
    /// `public_url`: the issuer's identity; every `htu`, `aud` and `iss` names it. It is served
    /// over TLS from the deployment's built App, for the resource's verifier alone (it discovers
    /// the issuer and reads its key set there, as it would through a TLS-terminating proxy).
    origin: String,
    /// Where every request of the test goes: the deployment's native data listener (`listen`).
    base: String,
    client: super::Client,

    key: Key,

    other: Key,

    rsa: RsaKey,

    _served: crate::distribution::rig::native_admin::ServedAdmin,
}

impl Subject {
    /// The `Location` of `headers`, reached as the test reaches the deployment: a URL under the
    /// issuer's public origin goes to the data listener behind it.
    fn reached(&self, headers: &reqwest::header::HeaderMap) -> String {
        let at = location(headers, &self.base);
        match at.strip_prefix(self.origin.as_str()) {
            Some(rest) => format!("{}{rest}", self.base),
            None => at,
        }
    }
}

/// The test's child process: every case boots one deployment, and a deployment boots once per
/// process, so each case runs alone in a child of its own.
const CHILD: &str = "BUSBAR_FAPI2_SERVED_CASE";
const WITNESS: &str = "FAPI2 served case completed";

/// The operator's credential: the approval pages are admin pages, so the operator's browser
/// presents it to the admin listener.
const OPERATOR: &str = "fapi2-operator";

async fn serve(fapi2: bool) -> Subject {
    // The boot's own account of itself (the issuer says why it serves nothing), in the child's
    // output a failing case shows.
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (store_module, directory, store_settings) =
        crate::distribution::rig::actual_store("fapi2-served");
    // The root's registrations, its issuer of core credentials among them, as main makes them.
    crate::dist_root_install::install();

    // The resource's token verifier: the pinned OIDC product image, dropped in beside the Store.
    let verifier = crate::root::test_plugins::token_verifier_cdylib_path()
        .expect("build the pinned auth-oidc product cdylib before running OAuth application tests");
    let manifest = crate::root::test_plugins::native_manifest(
        "auth",
        &verifier,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let verifier_module = manifest.name.clone();
    let archive = crate::root::test_plugins::signed(
        &crate::dist_root_install::release_key(),
        manifest,
        &std::fs::read(&verifier).expect("the actual auth library reads"),
    );
    std::fs::write(directory.join("auth-product.tar.gz"), archive)
        .expect("stage the actual auth archive");
    let trusted = || crate::root::test_plugins::trusted_config(&directory);
    let operator = crate::distribution::rig::native_admin::bind_operator(&trusted());
    let operator_token = directory.join("operator-token");
    std::fs::write(&operator_token, OPERATOR).expect("write the operator input");
    // The deployment's signing input: core's at-rest key derives from it, and the issuer seals the
    // signing key it generates under that key (it never keeps a private key in the clear).
    let signing_key = directory.join("signing-key");
    std::fs::write(&signing_key, hex::encode([0x46u8; 32])).expect("write the signing input");

    // The issuer's public origin, over TLS (`public_url`): the resource's verifier reads the
    // issuer's discovery document and key set there when it opens, so it serves the built App
    // before the boot opens its auth instances. The test's own requests never go there.
    let front = std::net::TcpListener::bind("127.0.0.1:0").expect("the issuer's TLS front");
    front.set_nonblocking(true).expect("nonblocking TLS front");
    let origin = format!(
        "https://{}",
        front.local_addr().expect("the front's address")
    );
    let jwks_url = format!("{origin}/jwks");
    let (listen, admin_listen) = super::loopback_addresses();
    let (key, other) = (Key::new("fapi-client-key"), Key::new("fapi-client-2-key"));
    let rsa = RsaKey::new("fapi-client-ps256-key");
    let declared = |client_id: &str, jwk: StaticClientJwk| StaticClientCfg {
        device_authorization: false,
        client_id: client_id.to_string(),
        redirect_uris: vec![REDIRECT_URI.to_string()],
        jwks: StaticClientJwks { keys: vec![jwk] },
    };
    let cfg = OauthAsCfg {
        issuer: None,
        signing_key: None,
        key_id: None,
        default_grant: vec![SCOPE.to_string()],
        access_token_ttl_secs: None,
        refresh_token_ttl_secs: None,
        fapi2,
        clients: vec![
            declared(CLIENT_ID, key.static_jwk()),
            declared(OTHER_CLIENT_ID, other.static_jwk()),
            declared(RSA_CLIENT_ID, rsa.static_jwk()),
        ],
    };

    let mut document = json!({
        "listen": listen,
        "admin_listen": admin_listen,
        "public_url": origin,
        "issuer": json::to_value(&cfg.authoring(&busbar_kernel::seal::acquire()))
            .expect("the OAuth config serializes"),
        // The protected resource the issuer issues for (its audience): the MCP plane instance
        // (its section is `tools:`) at the issuer's origin. With no protected resource the
        // issuer issues nothing.
        // CC-53: core protects only the settled `routes.<id>.audience` (the plane's own
        // `canonical_uri` is the plane's word, read by no one else), on the MCP routes 2, 3, 4.
        "tools": {
            // Session initialization is answered by the plane without an upstream call. Keep
            // an unapproved registration (no tools allowed) so its principal route is mounted:
            // the current (format 2) grammar, whose registrations core reads at the plane's
            // D_UPSTREAM_PATH `/servers/*`. A server written at the section's top level is the
            // pre-1.6 shape core finds no registration in, and `/mcp` is then not served.
            "format": 2,
            "servers": {
                "fapi-resource": {
                    "url": origin,
                    "core_upstream": true,
                    "allow_private": true,
                    "pin": { "mechanism": "unpinned" },
                },
            },
            "canonical_uri": origin,
            "routes": {
                "2": { "audience": origin },
                "3": { "audience": origin },
                "4": { "audience": origin },
            },
        },
        "providers": {},
        "store": { "module": store_module, "settings": store_settings },
        "plugins": crate::root::test_plugins::config_document(&trusted()),
        "advanced": {},
        // The verifier's issuer is a loopback origin: the one allowance busbar has for a private
        // identity provider (docs/configuration.md `outbound.block_private_addresses`).
        "outbound": { "block_private_addresses": false },
        "auth": {
            "chain": ["keys", "oauth-resource"],
            "admin_auth": [operator],
            "signing_key": { "file": signing_key },
            "role_bindings": { "issuer": { "read": { "allowed_tools": ["*"] } }, "oauth-resource": { "read": {} } },
        },
        "identity-providers": {
            "oauth-resource": {
                "module": verifier_module,
                "settings": {
                    "issuer": origin,
                    "audience": origin,
                    "jwks_url": jwks_url,
                    "ca_cert_pem": super::tls_identity().1,
                    "role_claim": "scope",
                },
            },
        },
    });
    document["identity-providers"][operator] = json!({
        "module": operator,
        "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });

    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(document, trusted())
            .at_configured_binds(),
    )
    .await;
    let front = super::serve_boot_front(front);
    let served = prepared.serve(app).await;
    // The issuer exists once the boot has published it: the origin answers from that App.
    let _ = front.set(busbar_kernel::build_router(served.current()));
    assert_eq!(
        served.data_addr.to_string(),
        listen,
        "the deployment is reached at the address it binds"
    );
    Subject {
        origin,
        base: format!("http://{listen}"),
        client: super::client(),
        key,
        other,
        rsa,
        _served: served,
    }
}

async fn post(
    s: &Subject,
    path: &str,
    form: &[(&str, String)],
    dpop: Option<String>,
) -> (u16, Value) {
    let mut req = s.client.post(format!("{}{path}", s.base)).form(form);
    if let Some(proof) = dpop {
        req = req.header("DPoP", proof);
    }
    let resp = req.send().await.expect("request");
    let status = resp.status().as_u16();
    let body = resp.text().await.expect("body");
    (
        status,
        json::parse_value(body.as_bytes()).unwrap_or_default(),
    )
}

fn push_form(s: &Subject, client_id: &str, key: &Key) -> Vec<(&'static str, String)> {
    vec![
        ("response_type", "code".to_string()),
        ("client_id", client_id.to_string()),
        ("redirect_uri", REDIRECT_URI.to_string()),
        ("scope", SCOPE.to_string()),
        ("state", "s1".to_string()),
        ("code_challenge", CHALLENGE.to_string()),
        ("code_challenge_method", "S256".to_string()),
        ("client_assertion_type", ASSERTION_TYPE.to_string()),
        (
            "client_assertion",
            key.assertion(client_id, json!(s.origin)),
        ),
    ]
}

async fn push(s: &Subject, form: &[(&str, String)], dpop: &Key) -> String {
    let proof = dpop.proof("POST", &format!("{}/par", s.origin));
    let (status, body) = post(s, "/par", form, Some(proof)).await;
    assert_eq!(
        status, 201,
        "RFC 9126 s2.2: an accepted push is 201: {body}"
    );
    let expires_in = body["expires_in"].as_u64().expect("expires_in");
    assert!(
        expires_in > 0 && expires_in <= 600,
        "FAPI2 s5.3.2.2-12: a request_uri lives under 600 seconds, got {expires_in}"
    );
    body["request_uri"]
        .as_str()
        .expect("request_uri")
        .to_string()
}

fn authorize_url(s: &Subject, client_id: &str, request_uri: &str) -> String {
    format!(
        "{}/authorize?client_id={client_id}&request_uri={}",
        s.base,
        encode_component(request_uri)
    )
}

async fn consent(s: &Subject, jar: &mut Jar, authorize: &str, answer: &str) -> String {
    let (status, headers, body) = send(&s.client, jar, reqwest::Method::GET, authorize, None).await;
    assert_eq!(
        status, 302,
        "an undecided pushed request goes to consent: {body}"
    );
    let screen = s.reached(&headers);
    assert_eq!(path_of(&screen), "/oauth/consent", "{screen}");
    let (status, _, page) = send_as(
        &s.client,
        jar,
        reqwest::Method::GET,
        &screen,
        None,
        Some(OPERATOR),
    )
    .await;
    assert_eq!(status, 200, "the consent screen renders: {page}");
    let (status, headers, body) =
        answer_consent_as(&s.client, jar, &screen, &page, answer, Some(OPERATOR)).await;
    assert_eq!(status, 302, "the answer redirects back: {body}");
    let back = s.reached(&headers);
    assert_eq!(path_of(&back), "/authorize");
    let (status, headers, body) = send(&s.client, jar, reqwest::Method::GET, &back, None).await;
    assert_eq!(
        status, 302,
        "a decided request redirects to the client: {body}"
    );
    s.reached(&headers)
}

async fn code_for(s: &Subject, dpop: &Key) -> String {
    let request_uri = push(s, &push_form(s, CLIENT_ID, &s.key), dpop).await;
    let mut jar = Jar::new(true);
    let redirect = consent(
        s,
        &mut jar,
        &authorize_url(s, CLIENT_ID, &request_uri),
        "approve",
    )
    .await;
    assert!(redirect.starts_with(REDIRECT_URI), "{redirect}");
    query_param(&redirect, "code").expect("a code")
}

fn token_form(s: &Subject, code: &str) -> Vec<(&'static str, String)> {
    vec![
        ("grant_type", "authorization_code".to_string()),
        ("code", code.to_string()),
        ("redirect_uri", REDIRECT_URI.to_string()),
        ("code_verifier", VERIFIER.to_string()),
        ("client_id", CLIENT_ID.to_string()),
        ("client_assertion_type", ASSERTION_TYPE.to_string()),
        (
            "client_assertion",
            s.key.assertion(CLIENT_ID, json!(s.origin)),
        ),
    ]
}

fn with(form: &[(&'static str, String)], name: &str, value: Value) -> Vec<(&'static str, String)> {
    form.iter()
        .filter_map(|(k, v)| {
            if *k != name {
                return Some((*k, v.clone()));
            }
            match value.get_type() {
                JsonType::Null => None,
                JsonType::String => value.as_str().map(|s| (*k, s.to_string())),
                _ => Some((*k, value.to_string())),
            }
        })
        .collect()
}

fn payload(jwt: &str) -> Value {
    let part = jwt.split('.').nth(1).expect("a compact JWS");
    json::parse_value(&B64.decode(part).expect("base64url")).expect("JSON claims")
}

async fn metadata(s: &Subject) -> Value {
    let resp = s
        .client
        .get(format!("{}/.well-known/oauth-authorization-server", s.base))
        .send()
        .await
        .expect("metadata");
    assert_eq!(resp.status(), 200);
    json::parse_value(&resp.bytes().await.expect("metadata body")).expect("JSON metadata")
}

#[tokio::test]
async fn the_metadata_advertises_the_profile() {
    isolated!(CHILD, WITNESS);
    let s = serve(true).await;
    let meta = metadata(&s).await;
    assert_eq!(
        meta["pushed_authorization_request_endpoint"],
        json!(format!("{}/par", s.origin))
    );
    assert_eq!(meta["require_pushed_authorization_requests"], json!(true));
    assert_eq!(
        meta["dpop_signing_alg_values_supported"],
        json!(["ES256", "PS256"]),
        "FAPI2 s5.4.1: ES256 and PS256, the algorithms this server verifies"
    );
    let methods = meta["token_endpoint_auth_methods_supported"]
        .as_array()
        .expect("methods");
    assert!(methods.contains(&json!("private_key_jwt")), "{meta}");
    let algs = meta["token_endpoint_auth_signing_alg_values_supported"]
        .as_array()
        .expect("assertion algorithms");
    assert!(algs.contains(&json!("ES256")), "{meta}");
    assert!(algs.contains(&json!("PS256")), "{meta}");
    assert!(
        !algs.contains(&json!("RS256")),
        "FAPI2 s5.4.1 forbids RS256: {meta}"
    );
    assert_eq!(meta["code_challenge_methods_supported"], json!(["S256"]));
    assert_eq!(
        meta["authorization_response_iss_parameter_supported"],
        json!(true)
    );
    println!("{WITNESS}");
}

#[tokio::test]
async fn the_plain_posture_advertises_none_of_the_profile() {
    isolated!(CHILD, WITNESS);
    let s = serve(false).await;
    let meta = metadata(&s).await;
    for member in [
        "pushed_authorization_request_endpoint",
        "require_pushed_authorization_requests",
        "dpop_signing_alg_values_supported",
    ] {
        assert!(meta.get(member).is_none(), "`{member}` in {meta}");
    }
    // The posture serves the provisioned `issuer.clients:` (this deployment declares three), whose
    // one method is `private_key_jwt`: RFC 8414 s2 lists what the token endpoint accepts, so the
    // method and the algorithms its assertions are verified under are advertised; no other
    // assertion method is.
    assert_eq!(
        meta["token_endpoint_auth_methods_supported"],
        json!([
            "client_secret_basic",
            "client_secret_post",
            "none",
            "private_key_jwt"
        ])
    );
    assert_eq!(
        meta["token_endpoint_auth_signing_alg_values_supported"],
        json!(["ES256", "PS256"]),
        "the asymmetric algorithms a provisioned client's assertion is verified under"
    );
    let (status, _) = post(&s, "/par", &push_form(&s, CLIENT_ID, &s.key), None).await;
    assert_ne!(
        status, 201,
        "the plain posture serves no pushed authorization endpoint"
    );
    println!("{WITNESS}");
}

/// `issuer.clients:` without the profile: an operator-provisioned `private_key_jwt` client runs the
/// plain OAuth 2.1 code flow (no PAR, no DPoP), authenticating at the token endpoint with an RFC
/// 7523 assertion under its declared key, and its Bearer token reaches the protected resource. An
/// assertion under another key is `invalid_client`, and the refresh grant takes the same assertion.
#[tokio::test]
async fn a_provisioned_private_key_jwt_client_runs_the_plain_flow() {
    isolated!(CHILD, WITNESS);
    let s = serve(false).await;
    let authorize = format!(
        "{}/authorize?response_type=code&client_id={CLIENT_ID}&redirect_uri={}&state=s1\
         &scope={SCOPE}&code_challenge={CHALLENGE}&code_challenge_method=S256",
        s.base,
        encode_component(REDIRECT_URI)
    );
    let mut jar = Jar::new(true);
    let redirect = consent(&s, &mut jar, &authorize, "approve").await;
    assert!(redirect.starts_with(REDIRECT_URI), "{redirect}");
    let code = query_param(&redirect, "code").expect("a code");

    let (status, token) = post(&s, "/token", &token_form(&s, &code), None).await;
    assert_eq!(
        status, 200,
        "the assertion authenticates the client: {token}"
    );
    assert_eq!(
        token["token_type"]
            .as_str()
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some("bearer")
    );
    let access = token["access_token"].as_str().expect("access_token");
    assert_eq!(payload(access)["client_id"], json!(CLIENT_ID));
    assert_eq!(
        resource(&s, &format!("Bearer {access}"), &[]).await,
        200,
        "the provisioned client's token reaches the /mcp resource it names"
    );

    let refresh = token["refresh_token"].as_str().expect("a refresh token");
    let refresh_form = |key: &Key| {
        vec![
            ("grant_type", "refresh_token".to_string()),
            ("refresh_token", refresh.to_string()),
            ("client_id", CLIENT_ID.to_string()),
            ("client_assertion_type", ASSERTION_TYPE.to_string()),
            (
                "client_assertion",
                key.assertion(CLIENT_ID, json!(s.origin)),
            ),
        ]
    };
    let (status, body) = post(&s, "/token", &refresh_form(&s.other), None).await;
    assert!(
        status == 400 || status == 401,
        "an assertion under a key the client does not hold is refused: {status} {body}"
    );
    assert_eq!(body["error"], json!("invalid_client"), "{body}");
    let (status, body) = post(&s, "/token", &refresh_form(&s.key), None).await;
    assert_eq!(
        status, 200,
        "the refresh grant takes the client's own assertion: {body}"
    );
    println!("{WITNESS}");
}

#[tokio::test]
async fn the_profile_flow_mints_a_sender_constrained_token() {
    isolated!(CHILD, WITNESS);
    let s = serve(true).await;
    let dpop = Key::new("dpop");
    let request_uri = push(&s, &push_form(&s, CLIENT_ID, &s.key), &dpop).await;
    let mut jar = Jar::new(true);
    let redirect = consent(
        &s,
        &mut jar,
        &authorize_url(&s, CLIENT_ID, &request_uri),
        "approve",
    )
    .await;
    assert!(redirect.starts_with(REDIRECT_URI), "{redirect}");
    assert_eq!(query_param(&redirect, "state").as_deref(), Some("s1"));
    assert_eq!(
        query_param(&redirect, "iss").map(|v| percent_decode(&v)),
        Some(s.origin.clone()),
        "RFC 9207 s2: the authorization response names its issuer"
    );
    let code = query_param(&redirect, "code").expect("a code");

    let proof = dpop.proof("POST", &format!("{}/token", s.origin));
    let (status, token) = post(&s, "/token", &token_form(&s, &code), Some(proof)).await;
    assert_eq!(status, 200, "{token}");
    assert_eq!(token["token_type"], json!("DPoP"), "RFC 9449 s5: {token}");
    let access = token["access_token"].as_str().expect("access_token");
    assert_eq!(
        payload(access)["cnf"]["jkt"],
        json!(dpop.thumbprint()),
        "RFC 9449 s6.1: the token is bound to the proof key"
    );

    let refresh = token["refresh_token"]
        .as_str()
        .expect("a refresh token")
        .to_string();
    for round in 1..=2 {
        let form = vec![
            ("grant_type", "refresh_token".to_string()),
            ("refresh_token", refresh.clone()),
            ("client_id", CLIENT_ID.to_string()),
            ("client_assertion_type", ASSERTION_TYPE.to_string()),
            (
                "client_assertion",
                s.key.assertion(CLIENT_ID, json!(s.origin)),
            ),
        ];
        let proof = dpop.proof("POST", &format!("{}/token", s.origin));
        let (status, body) = post(&s, "/token", &form, Some(proof)).await;
        assert_eq!(
            status, 200,
            "FAPI2 s5.3.2.1-9: the refresh token is not rotated, so redemption {round} succeeds: {body}"
        );
        assert_eq!(body["token_type"], json!("DPoP"));
    }
    println!("{WITNESS}");
}

#[tokio::test]
async fn showing_the_consent_screen_does_not_spend_the_pushed_request() {
    isolated!(CHILD, WITNESS);
    let s = serve(true).await;
    let dpop = Key::new("dpop");
    let request_uri = push(&s, &push_form(&s, CLIENT_ID, &s.key), &dpop).await;
    let authorize = authorize_url(&s, CLIENT_ID, &request_uri);
    let mut jar = Jar::new(true);
    for visit in 1..=2 {
        let (status, headers, body) =
            send(&s.client, &mut jar, reqwest::Method::GET, &authorize, None).await;
        assert_eq!(status, 302, "visit {visit}: {body}");
        let screen = s.reached(&headers);
        let (status, _, page) = send_as(
            &s.client,
            &mut jar,
            reqwest::Method::GET,
            &screen,
            None,
            Some(OPERATOR),
        )
        .await;
        assert_eq!(status, 200, "visit {visit}: {page}");
        assert!(
            page.contains(&format!("<code>{SCOPE}</code>")),
            "the screen names the PUSHED scope, which is not in the URL: {page}"
        );
        assert_eq!(
            page.contains("id=\"revisit\""),
            visit == 2,
            "visit {visit}: only a repeat showing is marked: {page}"
        );
    }
    let redirect = consent(&s, &mut jar, &authorize, "approve").await;
    assert!(
        query_param(&redirect, "code").is_some(),
        "the twice-shown request still mints a code: {redirect}"
    );
    println!("{WITNESS}");
}

#[tokio::test]
async fn a_pushed_request_naming_no_scope_is_shown_the_default_it_is_granted() {
    isolated!(CHILD, WITNESS);
    let s = serve(true).await;
    let dpop = Key::new("dpop");
    let form = with(&push_form(&s, CLIENT_ID, &s.key), "scope", Value::new());
    let request_uri = push(&s, &form, &dpop).await;
    let authorize = authorize_url(&s, CLIENT_ID, &request_uri);
    let mut jar = Jar::new(true);
    let (status, headers, body) =
        send(&s.client, &mut jar, reqwest::Method::GET, &authorize, None).await;
    assert_eq!(
        status, 302,
        "an undecided pushed request goes to consent: {body}"
    );
    let screen = s.reached(&headers);
    let (status, _, page) = send_as(
        &s.client,
        &mut jar,
        reqwest::Method::GET,
        &screen,
        None,
        Some(OPERATOR),
    )
    .await;
    assert_eq!(status, 200, "the consent screen renders: {page}");
    assert!(
        page.contains(&format!("<p>Requesting: <code>{SCOPE}</code></p>")),
        "the screen names the default the pushed request is granted, not `no scopes`: {page}"
    );

    let redirect = consent(&s, &mut jar, &authorize, "approve").await;
    let code = query_param(&redirect, "code").expect("a code");
    let proof = dpop.proof("POST", &format!("{}/token", s.origin));
    let (status, token) = post(&s, "/token", &token_form(&s, &code), Some(proof)).await;
    assert_eq!(status, 200, "{token}");
    assert_eq!(
        token["scope"],
        json!(SCOPE),
        "the token carries the scope the screen named: {token}"
    );
    println!("{WITNESS}");
}

#[tokio::test]
async fn the_operator_can_deny_a_pushed_request() {
    isolated!(CHILD, WITNESS);
    let s = serve(true).await;
    let dpop = Key::new("dpop");
    let request_uri = push(&s, &push_form(&s, CLIENT_ID, &s.key), &dpop).await;
    let mut jar = Jar::new(true);
    let redirect = consent(
        &s,
        &mut jar,
        &authorize_url(&s, CLIENT_ID, &request_uri),
        "deny",
    )
    .await;
    assert!(redirect.starts_with(REDIRECT_URI), "{redirect}");
    assert_eq!(
        query_param(&redirect, "error").as_deref(),
        Some("access_denied")
    );
    assert_eq!(query_param(&redirect, "state").as_deref(), Some("s1"));
    assert!(query_param(&redirect, "iss").is_some(), "{redirect}");
    assert!(query_param(&redirect, "code").is_none(), "{redirect}");
    println!("{WITNESS}");
}

async fn assert_refused_with_a_page(s: &Subject, url: &str, code: &str) {
    let resp = s.client.get(url).send().await.expect("authorize");
    let status = resp.status().as_u16();
    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let page = resp.text().await.expect("body");
    assert_eq!(status, 400, "{page}");
    assert!(
        content_type.starts_with("text/html"),
        "{content_type}: {page}"
    );
    assert!(page.contains("Authorization error"), "{page}");
    assert!(page.contains(code), "the page names `{code}`: {page}");
}

/// RFC 6749 s4.1.2.1 (RFC 9126 s4 defers to it): once the client and its redirect URI are validated,
/// a refusal goes BACK TO THE CLIENT as an error redirect carrying `state` and `iss`, never a code.
async fn assert_refused_to_the_client(s: &Subject, url: &str, code: &str) {
    let resp = s.client.get(url).send().await.expect("authorize");
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let body = resp.text().await.expect("body");
    assert_eq!(
        status, 302,
        "a refusal to a validated client is a redirect: {body}"
    );
    let redirect = s.reached(&headers);
    assert!(redirect.starts_with(REDIRECT_URI), "{redirect}");
    assert_eq!(
        query_param(&redirect, "error").as_deref(),
        Some(code),
        "{redirect}"
    );
    assert_eq!(
        query_param(&redirect, "state").as_deref(),
        Some("s1"),
        "{redirect}"
    );
    assert!(query_param(&redirect, "iss").is_some(), "{redirect}");
    assert!(query_param(&redirect, "code").is_none(), "{redirect}");
}

#[tokio::test]
async fn an_authorization_request_not_pushed_is_refused() {
    isolated!(CHILD, WITNESS);
    let s = serve(true).await;
    let url = format!(
        "{}/authorize?response_type=code&client_id={CLIENT_ID}&redirect_uri={}&scope={SCOPE}\
         &state=s1&code_challenge={CHALLENGE}&code_challenge_method=S256",
        s.base,
        encode_component(REDIRECT_URI)
    );
    assert_refused_to_the_client(&s, &url, "invalid_request").await;
    // Never an open redirect: a redirect URI the client did not register is refused with a page.
    let stray = format!(
        "{}/authorize?response_type=code&client_id={CLIENT_ID}&redirect_uri={}&scope={SCOPE}\
         &state=s1&code_challenge={CHALLENGE}&code_challenge_method=S256",
        s.base,
        encode_component("https://attacker.example/cb")
    );
    assert_refused_with_a_page(&s, &stray, "invalid_request").await;
    println!("{WITNESS}");
}

#[tokio::test]
async fn a_request_uri_is_single_use_and_bound_to_its_client() {
    isolated!(CHILD, WITNESS);
    let s = serve(true).await;
    let dpop = Key::new("dpop");

    // Another client's handle: the only redirect URI on offer is not this client's, so a page.
    let theirs = push(&s, &push_form(&s, CLIENT_ID, &s.key), &dpop).await;
    assert_refused_with_a_page(
        &s,
        &authorize_url(&s, OTHER_CLIENT_ID, &theirs),
        "invalid_request",
    )
    .await;

    let request_uri = push(&s, &push_form(&s, CLIENT_ID, &s.key), &dpop).await;
    let authorize = authorize_url(&s, CLIENT_ID, &request_uri);
    let mut jar = Jar::new(true);
    let redirect = consent(&s, &mut jar, &authorize, "approve").await;
    assert!(query_param(&redirect, "code").is_some(), "{redirect}");
    // The replay is refused to the client that pushed it, without a second consent screen: the
    // spent handle is not a pending request (oauth-as PushedAuthorizationRequest::is_spent).
    assert_refused_to_the_client(&s, &authorize, "invalid_request_uri").await;
    assert_refused_to_the_client(&s, &authorize, "invalid_request_uri").await;
    println!("{WITNESS}");
}

async fn assert_push_refused(
    s: &Subject,
    form: &[(&str, String)],
    statuses: &[u16],
    errors: &[&str],
    why: &str,
) {
    let proof = Key::new("dpop").proof("POST", &format!("{}/par", s.origin));
    let (got, body) = post(s, "/par", form, Some(proof)).await;
    assert!(
        statuses.contains(&got),
        "{why}: {got} not in {statuses:?}: {body}"
    );
    let error = body["error"].as_str().unwrap_or_default();
    assert!(
        errors.contains(&error),
        "{why}: `{error}` not in {errors:?}: {body}"
    );
}

#[tokio::test]
async fn the_pushed_authorization_endpoint_refuses_what_the_profile_forbids() {
    isolated!(CHILD, WITNESS);
    let s = serve(true).await;

    let good = || push_form(&s, CLIENT_ID, &s.key);
    let token_endpoint = format!("{}/token", s.origin);

    assert_push_refused(
        &s,
        &with(
            &with(&good(), "client_assertion", Value::new()),
            "client_assertion_type",
            Value::new(),
        ),
        &[400, 401],
        &["invalid_client"],
        "a confidential client that does not authenticate",
    )
    .await;
    assert_push_refused(
        &s,
        &with(
            &good(),
            "client_assertion",
            json!(s.key.assertion(CLIENT_ID, json!(token_endpoint))),
        ),
        &[400, 401],
        &["invalid_client"],
        "FAPI2 s5.3.2.1-8: the token endpoint URL is not the issuer",
    )
    .await;
    assert_push_refused(
        &s,
        &with(
            &good(),
            "client_assertion",
            json!(s
                .key
                .assertion(CLIENT_ID, json!([s.origin, "https://other.example"]))),
        ),
        &[400, 401],
        &["invalid_client"],
        "FAPI2 s5.3.3.1-5: the issuer as a string, never in an array",
    )
    .await;
    assert_push_refused(
        &s,
        &with(
            &good(),
            "client_assertion",
            json!(s.other.assertion(CLIENT_ID, json!(s.origin))),
        ),
        &[400, 401],
        &["invalid_client"],
        "RFC 7523 s3: an assertion signed by a key the client did not register",
    )
    .await;
    let replayed = s.key.assertion(CLIENT_ID, json!(s.origin));
    let once = with(&good(), "client_assertion", json!(replayed));
    let proof = Key::new("dpop").proof("POST", &format!("{}/par", s.origin));
    let (status, body) = post(&s, "/par", &once, Some(proof)).await;
    assert_eq!(status, 201, "{body}");
    assert_push_refused(
        &s,
        &once,
        &[400, 401],
        &["invalid_client"],
        "RFC 7523 s3 (7): an assertion's jti is single use",
    )
    .await;
    assert_push_refused(
        &s,
        &with(
            &with(&good(), "code_challenge", Value::new()),
            "code_challenge_method",
            Value::new(),
        ),
        &[400],
        &["invalid_request"],
        "FAPI2 s5.3.2.2-5 / RFC 7636: PKCE is required",
    )
    .await;
    assert_push_refused(
        &s,
        &with(
            &with(&good(), "code_challenge", json!(VERIFIER)),
            "code_challenge_method",
            json!("plain"),
        ),
        &[400],
        &["invalid_request"],
        "FAPI2 s5.3.2.2-5: S256 only, `plain` refused",
    )
    .await;
    assert_push_refused(
        &s,
        &with(&good(), "scope", json!(format!("{SCOPE} admin"))),
        &[400],
        &["invalid_scope"],
        "a provisioned client asks for no more than `default_grant`",
    )
    .await;
    assert_push_refused(
        &s,
        &with(&good(), "redirect_uri", Value::new()),
        &[400],
        &["invalid_request"],
        "FAPI2 s5.3.2.2-6: redirect_uri is required in a pushed request",
    )
    .await;
    println!("{WITNESS}");
}

async fn assert_token_refused(
    s: &Subject,
    form: &[(&str, String)],
    proof: Option<String>,
    errors: &[&str],
    why: &str,
) {
    let (status, body) = post(s, "/token", form, proof).await;
    assert!((400..500).contains(&status), "{why}: {status} {body}");
    let error = body["error"].as_str().unwrap_or_default();
    assert!(
        errors.contains(&error),
        "{why}: `{error}` not in {errors:?}: {body}"
    );
}

#[tokio::test]
async fn the_token_endpoint_refuses_what_the_profile_forbids() {
    isolated!(CHILD, WITNESS);
    let s = serve(true).await;
    let dpop = Key::new("dpop");
    let token_endpoint = format!("{}/token", s.origin);
    let dpop_errors = &["invalid_dpop_proof"];

    let code = code_for(&s, &dpop).await;
    assert_token_refused(
        &s,
        &token_form(&s, &code),
        None,
        dpop_errors,
        "FAPI2 s5.3.4-2: every token request carries a DPoP proof",
    )
    .await;

    let code = code_for(&s, &dpop).await;
    assert_token_refused(
        &s,
        &token_form(&s, &code),
        Some(Key::new("stranger").proof("POST", &token_endpoint)),
        dpop_errors,
        "RFC 9449 s10: the code is bound to the key the push proved",
    )
    .await;

    let code = code_for(&s, &dpop).await;
    assert_token_refused(
        &s,
        &token_form(&s, &code),
        Some(dpop.proof("POST", &format!("{}/elsewhere", s.origin))),
        dpop_errors,
        "RFC 9449 s4.3 (7): the proof's htu is this endpoint",
    )
    .await;

    let code = code_for(&s, &dpop).await;
    assert_token_refused(
        &s,
        &with(
            &token_form(&s, &code),
            "code_verifier",
            json!("a-verifier-that-does-not-hash-to-the-challenge-at-all-00"),
        ),
        Some(dpop.proof("POST", &token_endpoint)),
        &["invalid_grant"],
        "RFC 7636 s4.6: the verifier must hash to the pushed challenge",
    )
    .await;

    let code = code_for(&s, &dpop).await;
    let (status, body) = post(
        &s,
        "/token",
        &token_form(&s, &code),
        Some(dpop.proof("POST", &token_endpoint)),
    )
    .await;
    assert_eq!(status, 200, "a correct redemption succeeds: {body}");
    assert_token_refused(
        &s,
        &token_form(&s, &code),
        Some(dpop.proof("POST", &token_endpoint)),
        &["invalid_grant"],
        "RFC 6749 s4.1.2: a code is single use",
    )
    .await;
    println!("{WITNESS}");
}

fn ath(token: &str) -> String {
    B64.encode(busbar_contract::crypto::sha256(token.as_bytes()))
}

async fn bound_token(s: &Subject, dpop: &Key) -> String {
    let code = code_for(s, dpop).await;
    let proof = dpop.proof("POST", &format!("{}/token", s.origin));
    let (status, token) = post(s, "/token", &token_form(s, &code), Some(proof)).await;
    assert_eq!(status, 200, "{token}");
    token["access_token"]
        .as_str()
        .expect("access_token")
        .to_string()
}

async fn resource(s: &Subject, authorization: &str, proofs: &[String]) -> u16 {
    let mut req = s
        .client
        .post(format!("{}/mcp", s.base))
        .json(RESOURCE_REQUEST)
        .header("authorization", authorization);
    for proof in proofs {
        req = req.header("DPoP", proof);
    }
    let response = req.send().await.expect("resource");
    let status = response.status().as_u16();
    if status == 200 {
        let body = super::read_json(response).await;
        assert!(
            body["result"]["protocolVersion"].as_str().is_some(),
            "the protected MCP resource opened a session: {body}"
        );
    }
    status
}

#[tokio::test]
async fn a_dpop_bound_token_reaches_the_resource_with_its_proof() {
    isolated!(CHILD, WITNESS);
    let s = serve(true).await;
    let dpop = Key::new("dpop");
    let token = bound_token(&s, &dpop).await;
    let htu = format!("{}/mcp", s.origin);
    for scheme in ["DPoP", "dpop", "DPOP"] {
        let proof = dpop.resource_proof("POST", &htu, Some(&ath(&token)), now());
        assert_eq!(
            resource(&s, &format!("{scheme} {token}"), &[proof]).await,
            200,
            "`{scheme}` with a valid proof is admitted"
        );
    }
    println!("{WITNESS}");
}

#[tokio::test]
async fn with_an_authorization_server_a_bound_token_is_admitted_only_with_its_proof() {
    isolated!(CHILD, WITNESS);
    let s = serve(true).await;
    let dpop = Key::new("dpop");
    let token = bound_token(&s, &dpop).await;
    assert_eq!(
        resource(&s, &format!("Bearer {token}"), &[]).await,
        401,
        "a bound token presented as a bearer is refused (bound_bearer)"
    );
    let failing = s
        .client
        .post(format!("{}/mcp", s.base))
        .json(RESOURCE_REQUEST)
        .header("authorization", "DPoP x")
        .header("DPoP", "not-a-proof")
        .header("x-api-key", &token)
        .send()
        .await
        .expect("resource")
        .status()
        .as_u16();
    assert_eq!(
        failing, 401,
        "a failing proof never falls through to a bound x-api-key (proof_failed)"
    );
    let htu = format!("{}/mcp", s.origin);
    let proof = dpop.resource_proof("POST", &htu, Some(&ath(&token)), now());
    assert_eq!(
        resource(&s, &format!("DPoP {token}"), &[proof]).await,
        200,
        "a proven presentation still admits"
    );
    println!("{WITNESS}");
}

/// The resource as the native data listener admits it: the listener's head preflight runs the
/// configured verifier on the original candidate and must neither spend nor certify the DPoP
/// proof; the one final judgement verifies it and spends its `jti` exactly once.
#[tokio::test]
async fn an_inbound_receipt_preserves_real_dpop_proof_checks_and_single_use() {
    isolated!(CHILD, WITNESS);
    let s = serve(true).await;
    let dpop = Key::new("inbound-dpop");
    let token = bound_token(&s, &dpop).await;
    let htu = format!("{}/mcp", s.origin);
    let good = || dpop.resource_proof("POST", &htu, Some(&ath(&token)), now());
    assert_eq!(
        resource(&s, &format!("DPoP {token}"), &[]).await,
        401,
        "missing proof"
    );
    assert_eq!(
        resource(&s, &format!("Bearer {token}"), &[good()]).await,
        401,
        "a bound bearer remains refused"
    );
    for proof in [
        "not.a.proof".to_string(),
        Key::new("foreign-proof-key").resource_proof("POST", &htu, Some(&ath(&token)), now()),
        dpop.resource_proof("GET", &htu, Some(&ath(&token)), now()),
        dpop.resource_proof(
            "POST",
            &format!("{}/elsewhere", s.origin),
            Some(&ath(&token)),
            now(),
        ),
        dpop.resource_proof("POST", &htu, Some(&ath("different-token")), now()),
    ] {
        assert_eq!(resource(&s, &format!("DPoP {token}"), &[proof]).await, 401);
    }
    let once = good();
    assert_eq!(
        resource(&s, &format!("DPoP {token}"), std::slice::from_ref(&once)).await,
        200,
        "the listener's preflight did not consume the proof; the final judgement verifies it"
    );
    assert_eq!(
        resource(&s, &format!("DPoP {token}"), &[once]).await,
        401,
        "the final judgement consumed this jti exactly once"
    );
    println!("{WITNESS}");
}

#[tokio::test]
async fn the_resource_refuses_what_rfc_9449_forbids() {
    isolated!(CHILD, WITNESS);
    let s = serve(true).await;
    let dpop = Key::new("dpop");
    let token = bound_token(&s, &dpop).await;
    let htu = format!("{}/mcp", s.origin);
    let good = || dpop.resource_proof("POST", &htu, Some(&ath(&token)), now());
    let as_dpop = format!("DPoP {token}");

    assert_eq!(
        resource(&s, &format!("Bearer {token}"), &[]).await,
        401,
        "s7.1: a DPoP-bound token is not a bearer token"
    );
    assert_eq!(
        resource(&s, &format!("Bearer {token}"), &[good()]).await,
        401,
        "s7.1: not even with a proof alongside"
    );
    assert_eq!(resource(&s, &as_dpop, &[]).await, 401, "s7.1: no proof");
    assert_eq!(
        resource(&s, &as_dpop, &[good(), good()]).await,
        401,
        "s4.3 (1): exactly one DPoP header"
    );
    assert_eq!(
        resource(
            &s,
            &as_dpop,
            &[Key::new("stranger").resource_proof("POST", &htu, Some(&ath(&token)), now())]
        )
        .await,
        401,
        "s7.1: the proof key is the key cnf.jkt names"
    );
    assert_eq!(
        resource(
            &s,
            &as_dpop,
            &[dpop.resource_proof("GET", &htu, Some(&ath(&token)), now())]
        )
        .await,
        401,
        "s4.3 (8): htm is this request's method"
    );
    assert_eq!(
        resource(
            &s,
            &as_dpop,
            &[dpop.resource_proof(
                "POST",
                &format!("{}/elsewhere", s.origin),
                Some(&ath(&token)),
                now()
            )]
        )
        .await,
        401,
        "s4.3 (9): htu is this request's URI"
    );
    assert_eq!(
        resource(
            &s,
            &as_dpop,
            &[dpop.resource_proof("POST", &htu, None, now())]
        )
        .await,
        401,
        "s4.3 (11): a proof with an access token carries ath"
    );
    assert_eq!(
        resource(
            &s,
            &as_dpop,
            &[dpop.resource_proof("POST", &htu, Some(&ath("another-token")), now())]
        )
        .await,
        401,
        "s4.3 (11): ath is the hash of THIS token"
    );
    assert_eq!(
        resource(
            &s,
            &as_dpop,
            &[dpop.resource_proof("POST", &htu, Some(&ath(&token)), now() - 3600)]
        )
        .await,
        401,
        "s4.3 (10): iat is within the window"
    );
    let once = good();
    assert_eq!(
        resource(&s, &as_dpop, std::slice::from_ref(&once)).await,
        200
    );
    assert_eq!(
        resource(&s, &as_dpop, &[once]).await,
        401,
        "s11.1: a proof's jti is single use"
    );
    println!("{WITNESS}");
}

#[tokio::test]
async fn a_token_revoked_by_code_reuse_no_longer_reaches_the_resource() {
    isolated!(CHILD, WITNESS);
    let s = serve(true).await;
    let dpop = Key::new("dpop");
    let code = code_for(&s, &dpop).await;

    let token_url = format!("{}/token", s.origin);
    let (status, first) = post(
        &s,
        "/token",
        &token_form(&s, &code),
        Some(dpop.proof("POST", &token_url)),
    )
    .await;
    assert_eq!(status, 200, "{first}");
    let token = first["access_token"]
        .as_str()
        .expect("access_token")
        .to_string();
    let htu = format!("{}/mcp", s.origin);
    let proof = || dpop.resource_proof("POST", &htu, Some(&ath(&token)), now());
    assert_eq!(
        resource(&s, &format!("DPoP {token}"), &[proof()]).await,
        200,
        "the first redemption's token is admitted"
    );
    let (status, second) = post(
        &s,
        "/token",
        &token_form(&s, &code),
        Some(dpop.proof("POST", &token_url)),
    )
    .await;
    assert_eq!(status, 400, "a reused code is refused: {second}");
    assert_eq!(
        resource(&s, &format!("DPoP {token}"), &[proof()]).await,
        401,
        "the token the reused code minted is revoked at busbar's resource too"
    );
    println!("{WITNESS}");
}

#[tokio::test]
async fn a_ps256_client_runs_the_profile_and_rs256_is_refused() {
    isolated!(CHILD, WITNESS);
    let s = serve(true).await;
    let rsa = &s.rsa;
    let par = format!("{}/par", s.origin);
    let token_endpoint = format!("{}/token", s.origin);
    let push = |alg: &str| {
        with(
            &with(
                &push_form(&s, RSA_CLIENT_ID, &s.key),
                "client_id",
                json!(RSA_CLIENT_ID),
            ),
            "client_assertion",
            json!(rsa.assertion(alg, RSA_CLIENT_ID, json!(s.origin))),
        )
    };

    let (status, body) = post(
        &s,
        "/par",
        &push("RS256"),
        Some(rsa.proof("POST", &par, None)),
    )
    .await;
    assert!(
        [400, 401].contains(&status) && body["error"] == json!("invalid_client"),
        "FAPI2 s5.4.1: an RS256 client assertion is refused: {status} {body}"
    );

    let (status, body) = post(
        &s,
        "/par",
        &push("PS256"),
        Some(rsa.proof("POST", &par, None)),
    )
    .await;
    assert_eq!(
        status, 201,
        "a PS256 assertion and a PS256 DPoP proof push: {body}"
    );
    let request_uri = body["request_uri"]
        .as_str()
        .expect("request_uri")
        .to_string();
    let mut jar = Jar::new(true);
    let redirect = consent(
        &s,
        &mut jar,
        &authorize_url(&s, RSA_CLIENT_ID, &request_uri),
        "approve",
    )
    .await;
    let code = query_param(&redirect, "code").expect("a code");

    let form = with(
        &with(&token_form(&s, &code), "client_id", json!(RSA_CLIENT_ID)),
        "client_assertion",
        json!(rsa.assertion("PS256", RSA_CLIENT_ID, json!(s.origin))),
    );
    let (status, token) = post(
        &s,
        "/token",
        &form,
        Some(rsa.proof("POST", &token_endpoint, None)),
    )
    .await;
    assert_eq!(status, 200, "{token}");
    let access = token["access_token"]
        .as_str()
        .expect("access_token")
        .to_string();
    assert_eq!(payload(&access)["cnf"]["jkt"], json!(rsa.thumbprint()));

    let htu = format!("{}/mcp", s.origin);
    assert_eq!(
        resource(
            &s,
            &format!("DPoP {access}"),
            &[rsa.proof("POST", &htu, Some(&ath(&access)))]
        )
        .await,
        200,
        "busbar's resource verifies a PS256 proof"
    );
    println!("{WITNESS}");
}
