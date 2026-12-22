// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//! The far ends the mock answers, read from `far-ends.yaml` (beside the crate's `Cargo.toml`).
//!
//! The file names each far end's request counter, the scenario variables it states and its routes;
//! this module knows only the reply mechanisms (`fixed`, `count`, `rpc`, `signed`), never a
//! protocol. Every body is prepared at start, once per listener; only the JSON-RPC id and a
//! route's running count are spliced per request.

use bytes::Bytes;
use http::{HeaderValue, Method};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

/// The far-end table, compiled in so the binary carries its own far ends.
const TABLE: &str = include_str!("../../far-ends.yaml");

/// The listeners a prepared body is built for: the plaintext one, then the TLS one.
pub const LISTENERS: usize = 2;

/// The mock's signing key: a fixed ed25519 seed, so a `signed` body is the same bytes on every run.
pub const SIGNING_SEED: [u8; 32] = [0x42; 32];

/// The scenario variable that carries [`signer_key`].
pub const SIGNER_KEY_VAR: &str = "SIGNER_KEY";

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Table {
    far_ends: Vec<FarEndSpec>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct FarEndSpec {
    name: String,
    #[serde(default)]
    vars: BTreeMap<String, String>,
    /// Its hits are shaped answers ([`super::shaped`]).
    #[serde(default)]
    shaped: Option<super::shaped::Spec>,
    #[serde(default)]
    routes: Vec<RouteSpec>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteSpec {
    method: String,
    #[serde(default)]
    path: Vec<String>,
    #[serde(default)]
    prefix: Vec<String>,
    /// The route answers only a request whose body holds one of these; empty = any body.
    #[serde(default)]
    body_contains: Vec<String>,
    #[serde(default = "status_ok")]
    status: u16,
    #[serde(default = "json_type")]
    content_type: String,
    #[serde(default)]
    reply: Kind,
    #[serde(default)]
    body: String,
    #[serde(default)]
    results: BTreeMap<String, String>,
    #[serde(default)]
    notify: bool,
}

fn status_ok() -> u16 {
    200
}

fn json_type() -> String {
    "application/json".into()
}

/// A route's reply mechanism (`far-ends.yaml` states each).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    #[default]
    Fixed,
    Count,
    Rpc,
    Signed,
}

/// A route's prepared reply.
enum Prepared {
    /// One body per listener.
    Fixed([Bytes; LISTENERS]),
    /// The body around the running count: `head`, the count, `tail`.
    Count {
        head: String,
        tail: String,
        n: AtomicU64,
    },
    /// A JSON-RPC 2.0 response around the request's id.
    Rpc {
        results: BTreeMap<String, String>,
        other: String,
        notify: bool,
    },
}

/// One prepared route.
pub struct Route {
    method: Method,
    path: Vec<String>,
    prefix: Vec<String>,
    body_contains: Vec<Vec<u8>>,
    status: u16,
    content_type: HeaderValue,
    reply: Prepared,
    /// Its far end's counter slot.
    pub counter: usize,
}

/// Every far end, prepared.
pub struct FarEnds {
    /// The counter names, in slot order.
    pub names: Vec<String>,
    /// The scenario variables the far ends state, [`SIGNER_KEY_VAR`] included.
    pub vars: Vec<(String, String)>,
    /// The counter slot of the far end whose hits are the shaped answers, and its spec, if one is
    /// `shaped`.
    pub shaped: Option<(usize, super::shaped::Spec)>,
    routes: Vec<Route>,
}

/// What a route answers one request with.
pub struct Answer {
    pub status: u16,
    pub content_type: HeaderValue,
    pub body: Bytes,
}

impl FarEnds {
    /// Read the compiled-in table and prepare every body for the listeners at `bases`
    /// (`http://<addr>`, `https://<addr>`).
    pub fn load(bases: [&str; LISTENERS]) -> Result<FarEnds, String> {
        Self::from_text(TABLE, bases)
    }

    fn from_text(text: &str, bases: [&str; LISTENERS]) -> Result<FarEnds, String> {
        let table: Table =
            crate::scenario::yaml(text).map_err(|e| format!("far-ends.yaml: {e}"))?;
        let mut out = FarEnds {
            names: Vec::with_capacity(table.far_ends.len()),
            vars: vec![(SIGNER_KEY_VAR.to_string(), signer_key())],
            shaped: None,
            routes: Vec::new(),
        };
        for (slot, fe) in table.far_ends.into_iter().enumerate() {
            if out.names.contains(&fe.name) {
                return Err(format!("far-ends.yaml: far end {} twice", fe.name));
            }
            if let Some(spec) = fe.shaped {
                if out.shaped.is_some() {
                    return Err(format!(
                        "far-ends.yaml: {} is a second shaped far end",
                        fe.name
                    ));
                }
                spec.check()
                    .map_err(|e| format!("far-ends.yaml: {}: {e}", fe.name))?;
                out.shaped = Some((slot, spec));
            }
            out.vars.extend(fe.vars);
            for spec in fe.routes {
                out.routes.push(
                    Route::prepare(spec, slot, bases)
                        .map_err(|e| format!("far-ends.yaml: {}: {e}", fe.name))?,
                );
            }
            out.names.push(fe.name);
        }
        Ok(out)
    }

    /// Serve this run's public keys from the selected issuer's fixed route.
    pub fn set_jwks(&mut self, replies: &BTreeMap<String, String>) -> Result<(), String> {
        for (path, jwks) in replies {
            let route = self
                .routes
                .iter_mut()
                .find(|route| {
                    route.body_contains.is_empty() && route.matches(&Method::GET, path, &[])
                })
                .ok_or_else(|| format!("no mock JWKS route for {path}"))?;
            let Prepared::Fixed(bodies) = &mut route.reply else {
                return Err(format!("{path} is not a fixed mock reply"));
            };
            let body = Bytes::copy_from_slice(jwks.as_bytes());
            bodies.fill(body);
        }
        Ok(())
    }

    /// The route that answers `method` at `path` with `body`: the first of those that name a body
    /// (`body_contains`, the narrower match) that matches, else the first of the rest.
    pub fn find(&self, method: &Method, path: &str, body: &[u8]) -> Option<&Route> {
        let hit = |r: &&Route| r.matches(method, path, body);
        let named = self.routes.iter().filter(|r| !r.body_contains.is_empty());
        let plain = self.routes.iter().filter(|r| r.body_contains.is_empty());
        named.chain(plain).find(hit)
    }
}

/// The shaped far end's spec, read from the compiled-in table (no listener needed: a scenario's
/// generated cases are built from it).
pub fn shaped_spec() -> Result<super::shaped::Spec, String> {
    let table: Table = crate::scenario::yaml(TABLE).map_err(|e| format!("far-ends.yaml: {e}"))?;
    let spec = table
        .far_ends
        .into_iter()
        .find_map(|fe| fe.shaped)
        .ok_or("far-ends.yaml: no shaped far end")?;
    spec.check().map_err(|e| format!("far-ends.yaml: {e}"))?;
    Ok(spec)
}

impl Route {
    fn prepare(spec: RouteSpec, counter: usize, bases: [&str; LISTENERS]) -> Result<Route, String> {
        let method = Method::from_bytes(spec.method.as_bytes())
            .map_err(|e| format!("method {}: {e}", spec.method))?;
        if spec.path.is_empty() && spec.prefix.is_empty() {
            return Err(format!(
                "a {} route with no path and no prefix",
                spec.method
            ));
        }
        let content_type = HeaderValue::from_str(&spec.content_type)
            .map_err(|e| format!("content_type {}: {e}", spec.content_type))?;
        let reply = match spec.reply {
            Kind::Fixed => {
                Prepared::Fixed(bases.map(|base| Bytes::from(spec.body.replace("{BASE}", base))))
            }
            Kind::Signed => {
                let mut bodies = Vec::with_capacity(LISTENERS);
                for base in bases {
                    bodies.push(signed(&spec.body.replace("{BASE}", base))?);
                }
                let [plain, tls]: [Bytes; LISTENERS] =
                    bodies.try_into().map_err(|_| "one body per listener")?;
                Prepared::Fixed([plain, tls])
            }
            Kind::Count => {
                let (head, tail) = spec
                    .body
                    .split_once("{N}")
                    .ok_or("a count body with no {N}")?;
                Prepared::Count {
                    head: head.to_string(),
                    tail: tail.to_string(),
                    n: AtomicU64::new(0),
                }
            }
            Kind::Rpc => Prepared::Rpc {
                results: spec.results,
                other: spec.body,
                notify: spec.notify,
            },
        };
        Ok(Route {
            method,
            path: spec.path,
            prefix: spec.prefix,
            body_contains: spec
                .body_contains
                .into_iter()
                .map(String::into_bytes)
                .collect(),
            status: spec.status,
            content_type,
            reply,
            counter,
        })
    }

    fn matches(&self, method: &Method, path: &str, body: &[u8]) -> bool {
        self.method == method
            && (self.path.iter().any(|p| p == path)
                || self.prefix.iter().any(|p| path.starts_with(p.as_str())))
            && (self.body_contains.is_empty()
                || self.body_contains.iter().any(|s| contains(body, s)))
    }

    /// The `n`th body of a `count` route.
    pub fn nth(&self, n: u64) -> Option<Bytes> {
        match &self.reply {
            Prepared::Count { head, tail, .. } => Some(Bytes::from(format!("{head}{n}{tail}"))),
            _ => None,
        }
    }

    /// The answer to one request whose body is `body`, on the TLS listener when `tls`.
    pub fn answer(&self, body: &[u8], tls: bool) -> Answer {
        let (status, body) = match &self.reply {
            Prepared::Fixed(bodies) => (self.status, bodies[usize::from(tls)].clone()),
            Prepared::Count { n, .. } => {
                let n = n.fetch_add(1, Ordering::Relaxed) + 1;
                (self.status, self.nth(n).unwrap_or_default())
            }
            Prepared::Rpc {
                results,
                other,
                notify,
            } => {
                let (method, id) = rpc_id(body);
                match results.get(method.as_str()) {
                    Some(result) => (self.status, rpc_body(&id, result)),
                    None if *notify && id.is_null() => (202, Bytes::new()),
                    None => (self.status, rpc_body(&id, other)),
                }
            }
        };
        Answer {
            status,
            content_type: self.content_type.clone(),
            body,
        }
    }
}

/// Whether `hay` holds `needle`.
fn contains(hay: &[u8], needle: &[u8]) -> bool {
    needle.is_empty() || hay.windows(needle.len()).any(|w| w == needle)
}

/// A JSON-RPC 2.0 response: the request's `id` (already valid JSON) spliced around a fixed result.
pub fn rpc_body(id: &Value, result: &str) -> Bytes {
    Bytes::from(format!(
        r#"{{"jsonrpc":"2.0","id":{id},"result":{result}}}"#
    ))
}

/// The JSON-RPC `method` and `id` of a request body (empty and null when it has none).
fn rpc_id(body: &[u8]) -> (String, Value) {
    let v: Value = serde_json::from_slice(body).unwrap_or_default();
    let m = v
        .get("method")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    (m, v.get("id").cloned().unwrap_or_default())
}

/// The signing key as busbar's `jws_issuer_key` pin takes it: base64 SubjectPublicKeyInfo DER.
pub fn signer_key() -> String {
    use aws_lc_rs::signature::KeyPair as _;
    use base64::Engine as _;
    let kp = aws_lc_rs::signature::Ed25519KeyPair::from_seed_unchecked(&SIGNING_SEED)
        .expect("a 32-byte seed");
    let mut der = vec![
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    der.extend_from_slice(kp.public_key().as_ref());
    base64::engine::general_purpose::STANDARD.encode(der)
}

/// RFC 8785 canonical JSON.
fn jcs(v: &Value) -> String {
    match v {
        Value::Object(m) => {
            let mut pairs: Vec<(&str, &Value)> = m.iter().map(|(k, x)| (k.as_str(), x)).collect();
            pairs.sort_by(|a, b| a.0.cmp(b.0));
            let parts: Vec<String> = pairs
                .iter()
                .map(|(k, x)| format!("{}:{}", Value::from(*k), jcs(x)))
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        Value::Array(a) => format!("[{}]", a.iter().map(jcs).collect::<Vec<_>>().join(",")),
        _ => v.to_string(),
    }
}

/// `doc` (a JSON object) canonicalized and signed with a detached EdDSA JWS under
/// [`SIGNING_SEED`], the signature carried as `signatures`.
fn signed(doc: &str) -> Result<Bytes, String> {
    use base64::Engine as _;
    let e = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let mut v: Value = serde_json::from_str(doc).map_err(|err| format!("signed body: {err}"))?;
    if !v.is_object() {
        return Err("a signed body that is not a JSON object".into());
    }
    let protected = e.encode(r#"{"alg":"EdDSA","kid":"hammer"}"#);
    let input = format!("{protected}.{}", e.encode(jcs(&v)));
    let kp = aws_lc_rs::signature::Ed25519KeyPair::from_seed_unchecked(&SIGNING_SEED)
        .expect("a 32-byte seed");
    let sig = e.encode(kp.sign(input.as_bytes()).as_ref());
    v["signatures"] = serde_json::json!([{"protected": protected, "signature": sig}]);
    Ok(Bytes::from(jcs(&v)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASES: [&str; LISTENERS] = ["http://127.0.0.1:9", "https://127.0.0.1:10"];

    #[test]
    fn the_table_loads_and_every_name_is_once() {
        let fe = FarEnds::load(BASES).unwrap();
        assert!(fe.shaped.is_some());
        assert!(fe.vars.iter().any(|(k, _)| k == SIGNER_KEY_VAR));
        let err = FarEnds::from_text("far_ends:\n  - name: x\n  - name: x\n", BASES)
            .err()
            .unwrap();
        assert!(err.contains("twice"), "{err}");
    }

    #[test]
    fn a_route_with_no_path_is_refused() {
        let err = FarEnds::from_text(
            "far_ends:\n  - name: x\n    routes:\n      - method: GET\n        body: ''\n",
            BASES,
        )
        .err()
        .unwrap();
        assert!(err.contains("no path"), "{err}");
    }

    #[test]
    fn a_route_that_names_a_body_wins_the_path_it_shares() {
        let fe = FarEnds::load(BASES).unwrap();
        // aws-sm and a2a both answer POST / ; the GetSecretValue body tells them apart.
        let aws = fe
            .find(&Method::POST, "/", br#"{"SecretId":"prod/api-key"}"#)
            .unwrap();
        let a2a = fe
            .find(&Method::POST, "/", br#"{"jsonrpc":"2.0"}"#)
            .unwrap();
        assert_ne!(aws.counter, a2a.counter);
        let v: Value = serde_json::from_slice(&aws.answer(b"", false).body).unwrap();
        assert_eq!(v["Name"], "prod/api-key");
    }

    #[test]
    fn the_cloud_secret_far_ends_answer_what_their_plugins_ask() {
        let fe = FarEnds::load(BASES).unwrap();
        let get = |m: &Method, p: &str| fe.find(m, p, b"").unwrap().answer(b"", false).body;
        let akv: Value = serde_json::from_slice(&get(&Method::GET, "/secrets/akv-key")).unwrap();
        assert_eq!(
            akv["id"],
            "http://127.0.0.1:9/secrets/akv-key/00112233445566778899aabbccddeeff"
        );
        let token = get(
            &Method::POST,
            "/11111111-2222-3333-4444-555555555555/oauth2/v2.0/token",
        );
        assert!(!token.is_empty());
        let login = get(
            &Method::POST,
            "/authn/hammer/host%2Fbusbar%2Fengine/authenticate",
        );
        assert!(!login.is_empty());
        let var = get(&Method::GET, "/secrets/hammer/variable/prod%2Fai%2Fkey");
        assert_eq!(&var[..], b"hammer-conjur-key");
        let ccp: Value =
            serde_json::from_slice(&get(&Method::GET, "/AIMWebService/api/Accounts")).unwrap();
        assert_eq!(ccp["Content"], "hammer-ccp-key");
        let gsm: Value = serde_json::from_slice(&get(
            &Method::GET,
            "/v1/projects/hammer-proj/secrets/gsm-key/versions/latest:access",
        ))
        .unwrap();
        assert_eq!(gsm["payload"]["data"], "aGFtbWVyLWdzbS1rZXk=");
        assert!(!get(
            &Method::GET,
            "/computeMetadata/v1/instance/service-accounts/default/token"
        )
        .is_empty());
    }

    #[test]
    fn a_signed_body_is_canonical_and_carries_its_signature() {
        let fe = FarEnds::from_text(
            "far_ends:\n  - name: x\n    routes:\n      - method: GET\n        path: [/d]\n        reply: signed\n        body: '{\"u\":\"{BASE}/\",\"a\":1}'\n",
            BASES,
        )
        .unwrap();
        let r = fe.find(&Method::GET, "/d", b"").unwrap();
        let plain = r.answer(b"", false).body;
        let tls = r.answer(b"", true).body;
        let v: Value = serde_json::from_slice(&plain).unwrap();
        assert_eq!(v["u"], "http://127.0.0.1:9/");
        assert!(v["signatures"][0]["signature"].is_string());
        let t: Value = serde_json::from_slice(&tls).unwrap();
        assert_eq!(t["u"], "https://127.0.0.1:10/");
        assert!(String::from_utf8_lossy(&plain).starts_with("{\"a\":1,"));
    }

    /// Entra and Azure Key Vault share one tenant token path: the scope asked for tells them apart.
    #[test]
    fn fix1_a_tenant_token_request_is_answered_by_its_scope() {
        let fe = FarEnds::load(BASES).unwrap();
        let path = "/11111111-2222-3333-4444-555555555555/oauth2/v2.0/token";
        for (host, token) in [
            ("graph.microsoft.com", "hammer-graph-app-token"),
            ("vault.azure.net", "hammer-akv-token"),
        ] {
            let body = format!("scope=https%3A%2F%2F{host}%2F.default");
            let route = fe.find(&Method::POST, path, body.as_bytes()).unwrap();
            let v: Value = serde_json::from_slice(&route.answer(b"", false).body).unwrap();
            assert_eq!(v["access_token"], token, "{host}");
        }
    }
}
