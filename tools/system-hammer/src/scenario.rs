// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//! Scenario data files (`scenarios/*.yaml`): one busbar config (with placeholders), the setup
//! steps that run against the booted gateway, and the cases (traffic shapes) measured against it.
//! Suites (`scenarios/suites.yaml`) are named lists of scenarios.
//!
//! Placeholders are `{NAME}` tokens: `{LISTEN}`, `{ADMIN}` (host:port), `{MOCK}` (the mock's
//! base URL), `{MOCK_ADDR}`, `{WORK}`, `{ADMIN_BEARER}` and `{ADMIN_BEARER_SHA256}` (the operator
//! token and its SHA-256, the digest 1.6 states it as), every variable
//! `far-ends.yaml` states (`{SIGNER_KEY}`, ...), every variable a setup step saves (`{KEY}`,
//! `{AT}`, ...), every docker service's `{<VAR>}` host port, and `{PAD}` (a request body's `pad`
//! bytes of filler).

use crate::driver::{Proto, Req, Shape};
use crate::mock::MockConfig;
use bytes::Bytes;
use http::{HeaderName, HeaderValue, Method};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    pub name: String,
    pub group: String,
    #[serde(default)]
    pub description: String,
    /// Oldest busbar the 1.6 `config` applies to; older binaries use `config_1_5` or skip.
    #[serde(default)]
    pub min_version: Option<String>,
    /// Dynamic plugins this scenario loads, by name: each is the one `<name>.tar.gz` or
    /// `<name>-<version>*.tar.gz` in `--plugins-dir`.
    #[serde(default)]
    pub plugins: Vec<String>,
    /// External services (stores) started with docker for the scenario.
    #[serde(default)]
    pub docker: Vec<DockerService>,
    #[serde(default)]
    pub mock: MockConfig,
    #[serde(default)]
    pub jwt: Vec<crate::idp_tokens::JwtSpec>,
    pub config: String,
    #[serde(default)]
    pub config_1_5: Option<String>,
    #[serde(default)]
    pub providers: Option<String>,
    #[serde(default)]
    pub providers_1_5: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Setup steps (see [`Step`]), each a single-key map (`- mint_key: {...}`): serde-saphyr reads an
    /// externally tagged enum that way, no `!tags`.
    #[serde(default)]
    pub setup: Vec<Step>,
    #[serde(default)]
    pub cases: Vec<CaseSpec>,
    /// Generated shaped cases (ingress shape x egress shape x stream x pad x function_call), one
    /// list per block.
    #[serde(default)]
    pub matrix: Vec<Matrix>,
    /// Files written under the work dir before boot (relative path -> content, placeholders filled).
    #[serde(default)]
    pub files: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DockerService {
    /// Template variable bound to the published host port (`{PG_PORT}`).
    pub var: String,
    pub image: String,
    /// The container port to publish.
    pub port: u16,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub args: Vec<String>,
    /// A substring of the container log that means ready (else: the port accepts).
    #[serde(default)]
    pub ready_log: Option<String>,
    /// How many times `ready_log` must appear (an image that restarts after its init pass logs it twice).
    #[serde(default = "one")]
    pub ready_count: usize,
    /// Publish the container on the SAME loopback port the hammer reserves (`{<VAR>}` holds it; `port`
    /// is then ignored and the container must listen on `{<VAR>}`, e.g. `--port {<VAR>}`): a replica
    /// set names its own members by address, so the published port must equal the one it listens on.
    #[serde(default)]
    pub same_port: bool,
    /// `docker run` options placed before the image (`--platform`, `--memory`, `-v`), placeholders filled.
    #[serde(default)]
    pub opts: Vec<String>,
    /// Shell commands (`sh -c`, in the work dir, placeholders filled) run BEFORE the container starts:
    /// a generated CA and certificate, a config file for a mount.
    #[serde(default)]
    pub pre: Vec<String>,
    /// Shell commands run once the service is ready: a `docker exec` into `{<VAR>_CONTAINER}` that
    /// creates the database, user or replica set.
    #[serde(default)]
    pub init: Vec<String>,
    /// Shell commands run when the scenario ends, before the container is removed, also when the
    /// service never became ready: e.g. `docker exec` a `chmod -R a+rwX` over a bind mount the
    /// container filled with files of another user, so the work dir can be deleted. Placeholders
    /// are filled as soon as the container runs: `{<VAR>_CONTAINER}` is known, a port docker chose
    /// is not.
    #[serde(default)]
    pub cleanup: Vec<String>,
    /// After `init`: variable name -> shell command whose stdout (trimmed) is saved JSON-escaped, quotes
    /// included, so a multi-line PEM drops into a YAML flow scalar (`tls_ca: {CA_JSON}`).
    #[serde(default)]
    pub capture_json: BTreeMap<String, String>,
    /// Seconds allowed for the pull and start, for readiness, and for each `pre`/`init`/capture command.
    #[serde(default = "ninety")]
    pub timeout_secs: u64,
}

fn ninety() -> u64 {
    90
}

fn one() -> usize {
    1
}

/// A setup step. `rsa_service_account` steps run first, before boot (the config and env may
/// need what they save); every other step runs in order after boot.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Step {
    /// POST /api/v1/admin/keys `{name, group, allowed_<kind>: ["*"]...}`; saves the plaintext key as
    /// `{<as>}`. `allow` names the plane root terms the key is granted every item of (the
    /// scenario files name them): a 1.6 key reaches only what an `allowed_*` grant
    /// names, so a key minted with none is refused (403) on every data route. A term is written as
    /// `allowed_<term>` exactly (never pluralised).
    MintKey {
        #[serde(rename = "as")]
        save_as: String,
        group: String,
        #[serde(default)]
        allow: Vec<String>,
        /// The audience the key is bound to at mint (`audience`, placeholders filled): a plane
        /// that binds one admits only a key minted for it.
        #[serde(default)]
        audience: Option<String>,
        /// Credential kinds the mint issues beside the token (`issue: [<kind>]`).
        #[serde(default)]
        issue: Vec<String>,
        /// Variables bound to fields of the first issued credential (`public_id`, `secret`): the
        /// AWS access key id and secret access key of an issued AWS credential.
        #[serde(default)]
        save_issued: BTreeMap<String, String>,
    },
    /// Hosted browser sign-in, `repeat` times: `GET /auth/token?method=<method>` (the redirect
    /// and its login cookie), then the provider's return `GET /auth/token?code=<code>&state=<the
    /// state of the redirect>` with that cookie. Every return must answer `expect`.
    HostedLogin {
        method: String,
        code: String,
        #[serde(default = "one")]
        repeat: usize,
        #[serde(default = "ok200")]
        expect: u16,
    },
    /// The audience-bound bearer a plane's own ingress takes: the minted key's
    /// claims plus `a: <aud>`, re-signed with the node signing key.
    AudienceToken {
        #[serde(rename = "as")]
        save_as: String,
        from: String,
        aud: String,
    },
    /// One HTTP exchange; `save` binds `{VAR}` to a top-level JSON field of the answer.
    Http {
        #[serde(default)]
        listener: Listener,
        #[serde(default = "post")]
        method: String,
        path: String,
        #[serde(default)]
        headers: BTreeMap<String, String>,
        #[serde(default)]
        body: String,
        #[serde(default = "ok200")]
        expect: u16,
        #[serde(default)]
        save: BTreeMap<String, String>,
    },
    SleepMs(u64),
    /// A Google-style service-account JSON with a fresh RSA key (`openssl genpkey`), saved as
    /// `{<as>}` (JSON-escaped for an env value).
    RsaServiceAccount {
        #[serde(rename = "as")]
        save_as: String,
        token_uri: String,
    },
}

fn post() -> String {
    "POST".into()
}
fn ok200() -> u16 {
    200
}
fn w1() -> u32 {
    1
}

#[derive(Debug, Clone, Copy, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Listener {
    #[default]
    Data,
    Admin,
    Mock,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ShapeSpec {
    /// Closed loop: requests in flight.
    #[serde(default)]
    pub closed: Option<usize>,
    /// Open loop: arrivals per second.
    #[serde(default)]
    pub open: Option<f64>,
    /// Open loop: the in-flight cap.
    #[serde(default)]
    pub connections: Option<usize>,
}

impl ShapeSpec {
    pub fn shape(&self) -> Shape {
        match (self.open, self.closed) {
            (Some(rate), _) => Shape::Open {
                rate,
                connections: self.connections.unwrap_or(256),
            },
            (None, Some(c)) => Shape::Closed { concurrency: c },
            (None, None) => Shape::Closed { concurrency: 32 },
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReqSpec {
    #[serde(default)]
    pub listener: Listener,
    #[serde(default = "post")]
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: String,
    /// `{PAD}` in the body becomes this many filler bytes.
    #[serde(default)]
    pub pad: usize,
    #[serde(default = "ok200")]
    pub expect: u16,
    /// Each answer with the `expect` status is checked for this. A miss of a request started in
    /// the measured window counts as a `body_miss` and fails the case; a miss during warmup, or
    /// of a request started after the measured window, is only logged as an error.
    #[serde(default)]
    pub contains: Option<String>,
    /// A hosted credential form to begin first (a path, placeholders filled): the request is one
    /// login, its `{STATE}` the form's state (see `driver::Req::form_begin`).
    #[serde(default)]
    pub login_form: Option<String>,
    #[serde(default = "w1")]
    pub weight: u32,
    /// Sign each send (an AWS V4 signature, a signed delivery): a credential that is a signature over the
    /// request, fresh per request. See `sign.rs`.
    #[serde(default)]
    pub sign: Option<crate::sign::SignSpec>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Background {
    pub shape: ShapeSpec,
    pub requests: Vec<ReqSpec>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseSpec {
    pub name: String,
    #[serde(default)]
    pub proto: Proto,
    #[serde(default)]
    pub shape: ShapeSpec,
    pub requests: Vec<ReqSpec>,
    /// The upstream request the gateway makes, sent straight to the mock for the added-latency
    /// baseline.
    #[serde(default)]
    pub direct: Option<ReqSpec>,
    /// A concurrent secondary load (admin ops under load), measured separately.
    #[serde(default)]
    pub background: Option<Background>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Matrix {
    pub ingress: Vec<String>,
    pub egress: Vec<String>,
    #[serde(default = "no")]
    pub stream: Vec<bool>,
    #[serde(default = "zero")]
    pub pad: Vec<usize>,
    /// Whether the request declares the function (the answer is a function call).
    #[serde(default = "no")]
    pub function_call: Vec<bool>,
    /// The client credential (`{KEY}` after a `mint_key`, or any literal when auth is open).
    #[serde(default = "bench_key")]
    pub key: String,
    /// The target a client of egress shape `e` names is `<target_prefix><e>`.
    #[serde(default = "target_prefix")]
    pub target_prefix: String,
    #[serde(default)]
    pub shape: ShapeSpec,
    #[serde(default)]
    pub proto: Proto,
}

fn no() -> Vec<bool> {
    vec![false]
}
fn zero() -> Vec<usize> {
    vec![0]
}
fn bench_key() -> String {
    "bench-token".into()
}
fn target_prefix() -> String {
    "m-".into()
}

/// Names of the suites and the scenarios each runs.
pub type Suites = BTreeMap<String, Vec<String>>;

/// Read scenario YAML with core's pins (busbar_contract::yaml::options), so a scenario means what
/// busbar 1.5.5 read: `yes`/`no`/`on`/`off` and leading-zero numbers stay strings, `<<` is a
/// literal key, duplicate keys are refused.
pub(crate) fn yaml<T: serde::de::DeserializeOwned>(text: &str) -> Result<T, serde_saphyr::Error> {
    use serde_saphyr::{DuplicateKeyPolicy, MergeKeyPolicy, NonFiniteFloatPolicy};
    let options = serde_saphyr::options! {
        duplicate_keys: DuplicateKeyPolicy::Error,
        merge_keys: MergeKeyPolicy::AsOrdinary,
        strict_booleans: true,
        legacy_octal_numbers: false,
        leading_zero_numbers_as_strings: true,
        underscored_numbers_as_strings: true,
        ignore_binary_tag_for_string: true,
        non_finite_float_policy: NonFiniteFloatPolicy::PassThrough,
        with_snippet: false,
    };
    serde_saphyr::from_str_with_options(text, options)
}

impl Scenario {
    /// Mint the credentials and matching mock responses used when compiling this scenario's requests.
    pub fn auth_fixture_vars(
        &self,
        mock: &mut MockConfig,
    ) -> Result<BTreeMap<String, String>, String> {
        let mut vars = crate::idp_tokens::vars(&self.jwt, &mut mock.jwks)
            .map_err(|error| format!("test JWTs: {error}"))?;
        {
            use aws_lc_rs::rand::{SecureRandom, SystemRandom};
            use base64::Engine as _;
            let mut bytes = [0u8; 32];
            SystemRandom::new()
                .fill(&mut bytes)
                .map_err(|_| "generating the mock signing key failed")?;
            let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
            vars.insert("RANDOM_KEY_B64".into(), encoded);
        }
        let (key_id, secret) = random_aws_credentials()?;
        vars.insert("RANDOM_AWS_ACCESS_KEY_ID".into(), key_id);
        vars.insert("RANDOM_AWS_SECRET_KEY".into(), secret);
        Ok(vars)
    }
}

/// An AWS access key id and secret access key in AWS's formats, drawn for this run only: the far
/// ends and the gateway's AWS signers need well-formed values, and no AWS credential (real or the
/// documentation's example) is written in the tree.
fn random_aws_credentials() -> Result<(String, String), String> {
    use aws_lc_rs::rand::{SecureRandom, SystemRandom};
    use base64::Engine as _;
    const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut id = [0u8; 16];
    let mut secret = [0u8; 30];
    let rng = SystemRandom::new();
    rng.fill(&mut id)
        .and_then(|()| rng.fill(&mut secret))
        .map_err(|_| "generating the mock AWS credentials failed")?;
    let mut key_id = String::with_capacity(20);
    key_id.push_str("AKIA");
    key_id.extend(id.iter().map(|b| char::from(BASE32[usize::from(b & 31)])));
    let secret = base64::engine::general_purpose::STANDARD.encode(secret);
    Ok((key_id, secret))
}

pub fn scenarios_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios")
}

pub fn load_suites(dir: &Path) -> Result<Suites, String> {
    let p = dir.join("suites.yaml");
    let text = std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?;
    yaml(&text).map_err(|e| format!("{}: {e}", p.display()))
}

/// All paths written by the scenario stay below the work directory the harness creates.
pub fn validate_work_paths(s: &Scenario) -> Result<(), String> {
    let mut name = Path::new(&s.name).components();
    if !matches!(name.next(), Some(std::path::Component::Normal(_))) || name.next().is_some() {
        return Err("scenario name must be one ordinary directory name".into());
    }
    for rel in s.files.keys() {
        if rel.is_empty()
            || !Path::new(rel)
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_)))
        {
            return Err(format!(
                "scenario file must be relative and stay inside its work directory: {rel:?}"
            ));
        }
    }
    Ok(())
}

pub fn load(dir: &Path, name: &str) -> Result<Scenario, String> {
    let p = if name.ends_with(".yaml") {
        PathBuf::from(name)
    } else {
        dir.join(format!("{name}.yaml"))
    };
    let text = std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?;
    let s: Scenario = yaml(&text).map_err(|e| format!("{}: {e}", p.display()))?;
    validate_work_paths(&s).map_err(|e| format!("{}: {e}", p.display()))?;
    // Every request path is checked here, before anything boots (placeholders survive the check;
    // `to_req` checks the filled path again).
    for c in &s.cases {
        let bg = c.background.iter().flat_map(|b| &b.requests);
        for r in c.requests.iter().chain(&c.direct).chain(bg) {
            crate::driver::check_path(&r.path)
                .map_err(|e| format!("{}: case {}: {e}", p.display(), c.name))?;
        }
    }
    for m in &s.matrix {
        expand_matrix(m).map_err(|e| format!("{}: {e}", p.display()))?;
    }
    Ok(s)
}

pub fn all_names(dir: &Path) -> Result<Vec<String>, String> {
    let entries = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| format!("{}: non-Unicode scenario file name", dir.display()))?;
        if name.ends_with(".yaml") && name != "suites.yaml" {
            names.push(name.trim_end_matches(".yaml").into());
        }
    }
    names.sort();
    Ok(names)
}

/// Replace every `{K}` for the keys of `vars`.
pub fn fill(text: &str, vars: &BTreeMap<String, String>) -> String {
    let mut out = text.to_string();
    for (k, v) in vars {
        let token = format!("{{{k}}}");
        if out.contains(&token) {
            out = out.replace(&token, v);
        }
    }
    out
}

pub fn filler(n: usize) -> String {
    "lorem ipsum dolor sit amet "
        .chars()
        .cycle()
        .take(n)
        .collect()
}

/// A request spec with placeholders filled, ready for the driver.
pub fn to_req(r: &ReqSpec, vars: &BTreeMap<String, String>) -> Result<Req, String> {
    let mut v = vars.clone();
    v.insert("PAD".into(), filler(r.pad));
    let method = Method::from_bytes(r.method.as_bytes()).map_err(|e| e.to_string())?;
    let mut headers = Vec::new();
    for (k, val) in &r.headers {
        let name = HeaderName::from_bytes(k.as_bytes()).map_err(|e| format!("header {k}: {e}"))?;
        let value =
            HeaderValue::from_str(&fill(val, &v)).map_err(|e| format!("header {k}: {e}"))?;
        headers.push((name, value));
    }
    let path = fill(&r.path, &v);
    crate::driver::check_path(&path)?;
    let sign = match &r.sign {
        Some(spec) => Some(std::sync::Arc::new(crate::sign::Signer::from_spec(
            spec.filled(|t| fill(t, &v)),
        )?)),
        None => None,
    };
    Ok(Req {
        method,
        path,
        headers,
        body: Bytes::from(fill(&r.body, &v)),
        expect_status: r.expect,
        expect_contains: r.contains.as_ref().map(|c| fill(c, &v).into_bytes()),
        form_begin: match &r.login_form {
            Some(p) => {
                let p = fill(p, &v);
                crate::driver::check_path(&p)?;
                Some(p)
            }
            None => None,
        },
        weight: r.weight,
        sign,
    })
}

/// The matrix's cases, built from the shaped far end of `far-ends.yaml`.
pub fn expand_matrix(m: &Matrix) -> Result<Vec<CaseSpec>, String> {
    let spec = crate::mock::far_end::shaped_spec()?;
    let mut out = Vec::new();
    for ing in &m.ingress {
        let di = spec
            .shape(ing)
            .ok_or(format!("matrix: unknown shape {ing}"))?;
        for eg in &m.egress {
            let de = spec
                .shape(eg)
                .ok_or(format!("matrix: unknown shape {eg}"))?;
            for &stream in &m.stream {
                for &function_call in &m.function_call {
                    if stream && function_call {
                        // The mock streams text only: such a cell would not test function calls.
                        return Err(format!(
                            "matrix: {ing}>{eg} stream with function_call: the mock has no \
                             streamed function-call answer"
                        ));
                    }
                    for &pad in &m.pad {
                        let target = format!("{}{}", m.target_prefix, eg);
                        let mut name = format!("{ing}>{eg}");
                        if stream {
                            name.push_str(" stream");
                        }
                        if function_call {
                            name.push_str(" function_call");
                        }
                        if pad > 0 && pad.is_multiple_of(1024) {
                            name.push_str(&format!(" {}KiB", pad / 1024));
                        } else if pad > 0 {
                            name.push_str(&format!(" {pad}B"));
                        }
                        if m.proto == Proto::H2c {
                            name.push_str(" h2c");
                        }
                        name.push_str(&format!(" {}", m.shape.shape().describe()));
                        let mut headers = di.headers(&m.key);
                        headers.insert("content-type".into(), "application/json".into());
                        let text = if pad > 0 {
                            "{PAD}".to_string()
                        } else {
                            "hello".into()
                        };
                        let contains = if stream {
                            di.terminator()
                        } else {
                            spec.answer_marker(function_call)
                        };
                        let request = ReqSpec {
                            listener: Listener::Data,
                            method: "POST".into(),
                            path: di.path(&target, stream),
                            headers,
                            body: di.request_body(&target, &text, stream, function_call)?,
                            pad,
                            expect: 200,
                            contains: Some(contains.into()),
                            sign: None,
                            login_form: None,
                            weight: 1,
                        };
                        let mut direct_headers = BTreeMap::new();
                        direct_headers.insert("content-type".into(), "application/json".into());
                        let direct = ReqSpec {
                            listener: Listener::Mock,
                            method: "POST".into(),
                            path: de.path("mock", stream),
                            headers: direct_headers,
                            body: de.request_body("mock", &text, stream, function_call)?,
                            pad,
                            expect: 200,
                            contains: None,
                            login_form: None,
                            weight: 1,
                            sign: None,
                        };
                        out.push(CaseSpec {
                            name,
                            proto: m.proto,
                            shape: m.shape.clone(),
                            requests: vec![request],
                            direct: Some(direct),
                            background: None,
                        });
                    }
                }
            }
        }
    }
    Ok(out)
}

/// `1.6` / `1.5.5` as a comparable triple.
pub fn parse_version(v: &str) -> (u32, u32, u32) {
    let mut it = v.split('.').map(|p| p.parse::<u32>().unwrap_or(0));
    (
        it.next().unwrap_or(0),
        it.next().unwrap_or(0),
        it.next().unwrap_or(0),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idp_scenarios_declare_claims_for_the_per_run_keys() {
        for name in [
            "auth-entra-roles",
            "auth-entra-graph-groups",
            "auth-google-workspace-direct",
            "auth-google-workspace-nested",
            "auth-oidc-groups",
            "auth-oidc-roles",
        ] {
            let source = std::fs::read_to_string(scenarios_dir().join(format!("{name}.yaml")))
                .expect("scenario");
            assert!(
                source.lines().any(|line| line == "jwt:"),
                "{name} needs runtime token declarations"
            );
            assert!(
                !source.contains(&["Bearer ", "eyJ"].concat()),
                "{name} embeds a complete bearer token"
            );
        }
    }

    /// Every file of the hammer's tree that a secret scanner reads: the scenarios, the far-end
    /// table and the sources (tests included).
    fn hammer_text_files() -> Vec<(PathBuf, String)> {
        fn walk(dir: &Path, out: &mut Vec<(PathBuf, String)>) {
            let mut entries: Vec<_> = std::fs::read_dir(dir)
                .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
                .map(|e| e.unwrap().path())
                .collect();
            entries.sort();
            for p in entries {
                if p.is_dir() {
                    walk(&p, out);
                } else if matches!(
                    p.extension().and_then(|x| x.to_str()),
                    Some("rs" | "yaml" | "yml" | "toml" | "md")
                ) {
                    let text = std::fs::read_to_string(&p).unwrap();
                    out.push((p, text));
                }
            }
        }
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut out = Vec::new();
        walk(&root.join("scenarios"), &mut out);
        walk(&root.join("src"), &mut out);
        walk(&root.join("tests"), &mut out);
        for f in ["far-ends.yaml", "README.md", "Cargo.toml"] {
            let p = root.join(f);
            let text = std::fs::read_to_string(&p).unwrap();
            out.push((p, text));
        }
        out
    }

    /// The places in `text` where `prefix` is followed by at least `min` bytes that `body` accepts.
    fn shaped(text: &str, prefix: &str, min: usize, body: fn(u8) -> bool) -> Vec<String> {
        let mut hits = Vec::new();
        let mut from = 0;
        while let Some(at) = text[from..].find(prefix) {
            let start = from + at;
            let tail = &text.as_bytes()[start + prefix.len()..];
            let n = tail.iter().take_while(|b| body(**b)).count();
            if n >= min {
                hits.push(text[start..start + prefix.len() + n].to_string());
            }
            from = start + prefix.len();
        }
        hits
    }

    /// No credential-shaped literal is written in the hammer's tree: AWS access key ids, AWS's
    /// documentation secret, webhook and GitHub secrets, private keys and bearer JWTs are drawn per
    /// run (`{RANDOM_AWS_ACCESS_KEY_ID}`, `{RANDOM_AWS_SECRET_KEY}`, `{RANDOM_KEY_B64}`, `jwt:`).
    /// The needles are assembled here so this test does not match itself.
    #[test]
    fn no_secret_shaped_literal_is_in_the_hammer_tree() {
        let upper = |b: u8| b.is_ascii_uppercase() || b.is_ascii_digit();
        let b64 = |b: u8| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=';
        let word = |b: u8| b.is_ascii_alphanumeric();
        let aws_doc_secret = ["EXAMPLE", "KEY"].concat();
        let private_key = ["PRIVATE", " KEY-----"].concat();
        let bearer_jwt = ["Bearer ", "eyJ"].concat();
        let mut found = Vec::new();
        for (path, text) in hammer_text_files() {
            let mut hits = Vec::new();
            for prefix in ["AKIA", "ASIA", "AKID"] {
                hits.extend(shaped(&text, prefix, 7, upper));
            }
            hits.extend(shaped(&text, "whsec_", 12, b64));
            for prefix in ["gho_", "ghp_", "ghs_", "ghu_"] {
                hits.extend(shaped(&text, prefix, 8, word));
            }
            for needle in [&aws_doc_secret, &private_key, &bearer_jwt] {
                if text.contains(needle.as_str()) {
                    hits.push(needle.clone());
                }
            }
            // A compact JWT (header.payload...) anywhere, not only after `Bearer `.
            let jwt = ["e", "yJ"].concat();
            let mut from = 0;
            while let Some(at) = text[from..].find(&jwt) {
                let start = from + at;
                let n = text.as_bytes()[start..]
                    .iter()
                    .take_while(|b| b.is_ascii_alphanumeric() || **b == b'-' || **b == b'_')
                    .count();
                if n >= 12 && text[start + n..].starts_with(&format!(".{jwt}")) {
                    hits.push(text[start..start + n].to_string());
                }
                from = start + jwt.len();
            }
            let yaml = path.extension().is_some_and(|x| x == "yaml");
            for line in text.lines().filter(|_| yaml) {
                let t = line.trim_start().to_ascii_lowercase();
                for key in ["secret_key:", "secret_access_key:", "hammer_aws_secret:"] {
                    if let Some(i) = t.find(key) {
                        let v = t[i + key.len()..].trim_start();
                        if !(v.is_empty() || v.starts_with('{') || v.starts_with("\"{")) {
                            hits.push(t.to_string());
                        }
                    }
                }
            }
            for h in hits {
                found.push(format!("{}: {h}", path.display()));
            }
        }
        assert!(
            found.is_empty(),
            "credential-shaped literals in the hammer tree (draw them per run):\n{}",
            found.join("\n")
        );
    }

    /// Every AWS credential a scenario hands the gateway or a signer is drawn per run (an issued
    /// sigv4 key is the gateway's own, saved as `{AKID}`/`{SKEY}`).
    #[test]
    fn every_aws_credential_a_scenario_uses_is_drawn_per_run() {
        let dir = scenarios_dir();
        for n in all_names(&dir).unwrap() {
            let text = std::fs::read_to_string(dir.join(format!("{n}.yaml"))).unwrap();
            for line in text.lines() {
                let t = line.trim_start();
                let env_key = (t.starts_with("HAMMER_BEDROCK_KEY:")
                    || t.starts_with("HAMMER_AWS_KEY_ID:")
                    || t.starts_with("HAMMER_AWS_SECRET:"))
                    && !t.contains("{RANDOM_AWS_");
                let signer = t.contains("aws_v4:")
                    && !(t.contains("access_key: \"{RANDOM_AWS_ACCESS_KEY_ID}\"")
                        && t.contains("secret_key: \"{RANDOM_AWS_SECRET_KEY}\"")
                        || t.contains("access_key: \"{AKID}\"")
                            && t.contains("secret_key: \"{SKEY}\""));
                assert!(
                    !env_key && !signer,
                    "{n}: an AWS credential not drawn per run: {t}"
                );
            }
        }
    }

    #[test]
    fn every_scenario_file_parses_and_every_suite_names_real_scenarios() {
        let dir = scenarios_dir();
        let names = all_names(&dir).unwrap();
        assert!(!names.is_empty());
        for n in &names {
            let s = load(&dir, n).unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(&s.name, n, "file name matches scenario name");
            assert!(!s.cases.is_empty() || !s.matrix.is_empty(), "{n} has cases");
            let open = s
                .matrix
                .iter()
                .map(|m| &m.shape)
                .chain(s.cases.iter().map(|c| &c.shape))
                .any(|sh| sh.open.is_some());
            assert!(
                !open || s.description.contains("open-loop"),
                "{n}: has an open-loop shape but its description does not say so"
            );
            for m in &s.matrix {
                expand_matrix(m).unwrap();
            }
            let mut mock = s.mock.clone();
            let vars = s.auth_fixture_vars(&mut mock).unwrap();
            for c in &s.cases {
                for r in &c.requests {
                    to_req(r, &vars).unwrap();
                }
            }
            // The mix scenario's description claims coverage of every
            // model it configures, so each one must be reached by a request
            // or by a pool/stream session that names it.
            if s.group == "mix" {
                let traffic: String = s
                    .cases
                    .iter()
                    .flat_map(|c| &c.requests)
                    .map(|r| format!("{} {}\n", r.path, r.body))
                    .collect();
                // The first `models:` block: the root one (1.5) or `pools.models` (1.6).
                let indent = |l: &str| l.len() - l.trim_start().len();
                let head = s.config.lines().find(|l| l.trim() == "models:");
                let at = head.map_or(0, indent);
                assert!(head.is_some(), "{n}: the mix configures no models");
                for line in s
                    .config
                    .lines()
                    .skip_while(|l| l.trim() != "models:")
                    .skip(1)
                    .take_while(|l| indent(l) > at)
                    .filter(|l| indent(l) == at + 2)
                {
                    let m = line.trim().split(':').next().unwrap();
                    assert!(
                        traffic.contains(m) || s.config.matches(m).count() > 1,
                        "{n}: model {m} is configured but no case or pool/session reaches it"
                    );
                }
            }
        }
        for (suite, list) in load_suites(&dir).unwrap() {
            for n in list {
                assert!(
                    names.contains(&n),
                    "suite {suite} names unknown scenario {n}"
                );
            }
        }
        // The suites.yaml header must not hide prerequisites of `default`.
        let header: String = std::fs::read_to_string(dir.join("suites.yaml"))
            .unwrap()
            .lines()
            .take_while(|l| l.starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n");
        let suites = load_suites(&dir).unwrap();
        let d = suites.get("default").unwrap();
        let needs = |f: fn(&Scenario) -> bool| d.iter().any(|n| f(&load(&dir, n).unwrap()));
        if needs(|s| !s.plugins.is_empty()) {
            assert!(
                header.contains("--plugins-dir") && header.contains("SKIPPED"),
                "header must say default needs --plugins-dir"
            );
        }
        if needs(|s| !s.docker.is_empty()) {
            assert!(
                header.contains("`docker:`"),
                "header must say default needs docker"
            );
        }
    }

    /// A request path the driver cannot send as written is refused at load, not replaced by `/`.
    #[test]
    fn a_request_path_that_is_not_a_uri_path_is_refused() {
        for bad in ["/v1/chat completions", "v1/chat/completions", ""] {
            let r: ReqSpec = yaml(&format!("path: {bad:?}")).unwrap();
            assert!(to_req(&r, &BTreeMap::new()).is_err(), "{bad:?}");
        }
        let r: ReqSpec = yaml("path: \"/v1beta/models/m:generateContent?alt=sse\"").unwrap();
        assert!(to_req(&r, &BTreeMap::new()).is_ok());
    }

    /// The mock has no streamed function-call answer, so a stream+function_call cell would only
    /// measure text: the matrix refuses it.
    #[test]
    fn a_matrix_cell_that_streams_with_a_function_call_is_refused() {
        let m: Matrix =
            yaml("ingress: [openai]\negress: [anthropic]\nstream: [true]\nfunction_call: [true]\n")
                .unwrap();
        let e = expand_matrix(&m).unwrap_err();
        assert!(e.contains("stream") && e.contains("function_call"), "{e}");
    }

    /// A YAML document as a tree, read through `yaml()`: strings, sequences and mappings (keys in
    /// order); every other scalar is `Other`.
    enum Yv {
        Str(String),
        Seq(Vec<Yv>),
        Map(Vec<(Yv, Yv)>),
        Other,
    }

    impl<'de> serde::Deserialize<'de> for Yv {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            struct V;
            impl<'de> serde::de::Visitor<'de> for V {
                type Value = Yv;
                fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                    f.write_str("a YAML value")
                }
                fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<Yv, E> {
                    Ok(Yv::Str(s.to_owned()))
                }
                fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Yv, E> {
                    Ok(Yv::Other)
                }
                fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Yv, E> {
                    Ok(Yv::Other)
                }
                fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Yv, E> {
                    Ok(Yv::Other)
                }
                fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Yv, E> {
                    Ok(Yv::Other)
                }
                fn visit_unit<E: serde::de::Error>(self) -> Result<Yv, E> {
                    Ok(Yv::Other)
                }
                fn visit_none<E: serde::de::Error>(self) -> Result<Yv, E> {
                    Ok(Yv::Other)
                }
                fn visit_some<D: serde::Deserializer<'de>>(self, d: D) -> Result<Yv, D::Error> {
                    serde::Deserialize::deserialize(d)
                }
                fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut a: A) -> Result<Yv, A::Error> {
                    let mut xs = Vec::new();
                    while let Some(x) = a.next_element()? {
                        xs.push(x);
                    }
                    Ok(Yv::Seq(xs))
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(self, mut a: A) -> Result<Yv, A::Error> {
                    let mut kv = Vec::new();
                    while let Some(e) = a.next_entry()? {
                        kv.push(e);
                    }
                    Ok(Yv::Map(kv))
                }
            }
            d.deserialize_any(V)
        }
    }

    fn yaml_strings<'a>(v: &'a Yv, out: &mut Vec<&'a str>) {
        match v {
            Yv::Str(s) => out.push(s),
            Yv::Seq(xs) => {
                for x in xs {
                    yaml_strings(x, out);
                }
            }
            Yv::Map(m) => {
                for (k, x) in m {
                    yaml_strings(k, out);
                    yaml_strings(x, out);
                }
            }
            Yv::Other => {}
        }
    }

    /// A scenario that drives model traffic must exercise every model it
    /// configures: a declared provider no case reaches is never measured.
    /// Scenarios whose models no case or route touches carry them only to
    /// boot, and are skipped.
    #[test]
    fn every_configured_model_is_exercised_when_a_scenario_drives_models() {
        let dir = scenarios_dir();
        for n in &all_names(&dir).unwrap() {
            let s = load(&dir, n).unwrap_or_else(|e| panic!("{e}"));
            if !s.matrix.is_empty() {
                continue;
            }
            let cfg: Yv = yaml(&s.config).unwrap_or_else(|e| panic!("{n} config yaml: {e}"));
            let Yv::Map(mut map) = cfg else {
                continue;
            };
            let is = |k: &Yv, name: &str| matches!(k, Yv::Str(s) if s == name);
            let names_under = |m: &[(Yv, Yv)], key: &str| -> Vec<String> {
                m.iter()
                    .find(|(k, _)| is(k, key))
                    .map(|(_, v)| match v {
                        Yv::Map(m) => m
                            .iter()
                            .filter_map(|(k, _)| match k {
                                Yv::Str(s) => Some(s.clone()),
                                _ => None,
                            })
                            .collect(),
                        _ => Vec::new(),
                    })
                    .unwrap_or_default()
            };
            // 1.5 configures models at the root, 1.6 under `pools.models` (its rate card beside
            // them at `pools.rate_card`).
            let mut models = names_under(&map, "models");
            for (k, v) in map.iter_mut() {
                if let (true, Yv::Map(pools)) = (is(k, "pools"), v) {
                    models.extend(names_under(pools, "models"));
                    pools.retain(|(k, _)| !is(k, "models") && !is(k, "rate_card"));
                }
            }
            map.retain(|(k, _)| !is(k, "models") && !is(k, "rate_card"));
            let cfg = Yv::Map(map);
            let mut refs = Vec::new();
            yaml_strings(&cfg, &mut refs);
            let reqs: String = s
                .cases
                .iter()
                .flat_map(|c| &c.requests)
                .map(|r| format!("{} {}\n", r.path, r.body))
                .collect();
            let used = |k: &str| {
                refs.contains(&k)
                    || reqs.contains(&format!("\"{k}\""))
                    || reqs.contains(&format!("/models/{k}:"))
            };
            if !models.iter().any(|k| used(k)) {
                continue;
            }
            for k in &models {
                assert!(
                    used(k),
                    "{n}: model {k} is configured but no case or route exercises it"
                );
            }
        }
    }

    #[test]
    fn every_admin_noun_a_scenario_description_names_is_driven() {
        let dir = scenarios_dir();
        for n in &all_names(&dir).unwrap() {
            let s = load(&dir, n).unwrap_or_else(|e| panic!("{e}"));
            if s.group != "admin" {
                continue;
            }
            for noun in ["keys", "stats"] {
                let named = s.description.contains(noun);
                let suffix = format!("/{noun}");
                let driven = s.cases.iter().any(|c| {
                    c.requests
                        .iter()
                        .chain(c.background.iter().flat_map(|b| &b.requests))
                        .any(|r| r.path.ends_with(&suffix))
                });
                assert!(
                    !named || driven,
                    "{n}: description names {noun} but no request drives it"
                );
            }
        }
    }

    /// Each admin noun a description names must be driven at the route that really serves it:
    /// keys on the admin listener's `/api/v1/admin/keys`, stats on the data listener's root
    /// `/stats` with the minted key (the admin surface has no stats verb, so any other path
    /// answers 404/401 instead of the expected 200).
    #[test]
    fn admin_nouns_are_driven_at_their_real_route_and_listener() {
        let dir = scenarios_dir();
        let routes: [(&str, Listener, &str, &str, bool); 2] = [
            ("keys", Listener::Admin, "GET", "/api/v1/admin/keys", false),
            ("stats", Listener::Data, "GET", "/stats", true),
        ];
        for n in &all_names(&dir).unwrap() {
            let s = load(&dir, n).unwrap_or_else(|e| panic!("{e}"));
            if s.group != "admin" {
                continue;
            }
            let all: Vec<&ReqSpec> = s
                .cases
                .iter()
                .flat_map(|c| {
                    c.requests
                        .iter()
                        .chain(c.background.iter().flat_map(|b| &b.requests))
                })
                .collect();
            for (noun, listener, method, path, keyed) in routes {
                if !s.description.contains(noun) {
                    continue;
                }
                let driven = all.iter().any(|r| {
                    r.listener == listener
                        && r.method.eq_ignore_ascii_case(method)
                        && r.path == path
                        && r.expect == 200
                        && (!keyed
                            || r.headers
                                .get("authorization")
                                .is_some_and(|v| v.contains("{KEY}")))
                });
                assert!(
                    driven,
                    "{n}: description names {noun} but no request drives {method} {path} on {listener:?}"
                );
            }
            for r in &all {
                assert!(
                    r.path != "/api/v1/admin/stats",
                    "{n}: /api/v1/admin/stats is not an admin route"
                );
            }
        }
    }

    #[test]
    fn fill_replaces_only_known_tokens() {
        let mut v = BTreeMap::new();
        v.insert("KEY".to_string(), "k1".to_string());
        assert_eq!(fill("{ env: X } {KEY}", &v), "{ env: X } k1");
    }

    #[test]
    fn the_matrix_expands_every_pairing() {
        let m: Matrix = yaml(
            "ingress: [openai, gemini]\negress: [anthropic, bedrock]\nstream: [false, true]\n",
        )
        .unwrap();
        let cases = expand_matrix(&m).unwrap();
        assert_eq!(cases.len(), 8);
        assert!(cases.iter().any(|c| c.name == "gemini>bedrock stream c=32"));
    }
    #[test]
    fn work_paths_are_checked_without_touching_the_filesystem() {
        let mut scenario: Scenario = yaml("name: ordinary\ngroup: fixture\nconfig: ''\n").unwrap();
        scenario
            .files
            .insert("nested/config.json".into(), "{}".into());
        assert!(validate_work_paths(&scenario).is_ok());
        for name in ["", ".", "..", "../ordinary", "/ordinary", "nested/ordinary"] {
            scenario.name = name.into();
            assert!(validate_work_paths(&scenario).is_err(), "{name:?}");
        }
        scenario.name = "ordinary".into();
        for file in ["", "../config", "/config", "nested/../../config"] {
            scenario.files.clear();
            scenario.files.insert(file.into(), "{}".into());
            assert!(validate_work_paths(&scenario).is_err(), "{file:?}");
        }
    }

    fn fix1_scenarios() -> Vec<Scenario> {
        let dir = scenarios_dir();
        let names = all_names(&dir).unwrap();
        names.iter().map(|n| load(&dir, n).unwrap()).collect()
    }

    /// Every `config` is the 1.6 schema, every minted key is granted something, and a matrix whose
    /// clients present the key in their own header has a `keys` instance that reads it there.
    #[test]
    fn fix1_every_config_is_a_1_6_config_its_clients_can_use() {
        for s in fix1_scenarios() {
            let n = &s.name;
            assert!(s.config.starts_with("config_version: 1\n"), "{n}");
            for step in &s.setup {
                if let Step::MintKey { allow, .. } = step {
                    assert!(!allow.is_empty(), "{n}: a key that reaches nothing");
                }
            }
            let own_header = |i: &String| i == "anthropic" || i == "gemini";
            if s.matrix.iter().flat_map(|m| &m.ingress).any(own_header) {
                assert!(s.config.contains("x-api-key, x-goog-api-key"), "{n}");
            }
        }
    }

    /// The gate's sidecar abstains in the reply shape the hook reads, and a call that fails is a
    /// rejected request (a failed case), not one that passes unmeasured.
    #[test]
    fn fix1_a_failed_gate_call_is_not_hidden() {
        let s = load(&scenarios_dir(), "hooks-webrequest").unwrap();
        let gates = s.config.matches("kind: gate").count();
        assert!(gates > 0);
        assert_eq!(s.config.matches("on_error: reject").count(), gates);
        assert!(include_str!("../far-ends.yaml").contains(r#"'{"abstain":true}'"#));
    }

    /// An open port is not a ready service, and `sqlplus` goes on after a failed statement (and
    /// exits 0) unless told not to.
    #[test]
    fn fix1_docker_init_waits_for_its_service_and_stops_at_a_failure() {
        for s in fix1_scenarios() {
            for svc in &s.docker {
                let init = svc.init.concat();
                let waits = svc.ready_log.is_some() || init.contains("for i in ");
                assert!(waits, "{}: init does not wait", s.name);
                let stops = !init.contains("sqlplus") || init.contains("WHENEVER SQLERROR EXIT");
                assert!(stops, "{}: init ignores a failed statement", s.name);
            }
        }
    }
}
