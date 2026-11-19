// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE ADMIN BOOT REFUSALS (PROOF-067; SECURITY-OWED rows S-R18, S-R19 and S-R20 of `ci/owed/LEDGER.tsv`),
//! each over the real default binary.
//!
//! - A BLANK OPERATOR CREDENTIAL REFUSES TO START (S-R19). The operator credential
//!   (`identity-providers.admin-tokens`, the `auth.admin_auth` gate) blank in every way an operator can write
//!   it: the 1.6 `settings.sha256` holding the digest of an empty token or a template whose variable is empty
//!   or whitespace-only, and the 1.5 `token:` form whose reference resolves to an empty, a whitespace-only or a
//!   tab-and-newline value, or written inline as whitespace. Each start exits refused, binds no listener, and
//!   names the operator credential's instance.
//! - AN UNREGISTERED AUTH MODULE IS REFUSED WITH THE v1.5.5 BYTES (S-R20). An identity provider naming an auth
//!   module nothing answers, with the plugin subsystem off, is refused before anything binds, with v1.5.5's exit
//!   status and its refusal text (golden cell BOOT-133) carried whole inside 1.6.0's coded line.
//! - AN EMPTY ADMIN CHAIN ADMITS NO ONE (S-R18). `auth.admin_auth: []` (the removed open admin posture) is
//!   refused at boot, beside an empty data chain and beside the `keys` verifier: no listener is ever bound, so
//!   nothing is admitted. On a served admin listener, an admin read and an admin write with no credential or a
//!   wrong one answer the `401 unauthorized` envelope with a `Bearer` challenge, and the refused write mints
//!   nothing.
//!
//! The control in each: the same configuration over a real operator token starts and serves both listeners, so
//! each refusal is its own defect's and no other's.

#![cfg(unix)]

#[path = "common/boot.rs"]
mod boot;

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// The SHA-256 of the empty string: the digest a blank admin token hashes to.
const EMPTY_DIGEST: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// The control's operator token.
const REAL_TOKEN: &str = "admin-boot-refusals-control-operator-token";

/// The operator credential as a 1.6 digest template over `BUSBAR_ADMIN_TOKEN_SHA256`.
const TEMPLATE: &str =
    "{ module: admin-tokens, settings: { sha256: \"${BUSBAR_ADMIN_TOKEN_SHA256}\" } }";

/// The admin read and the admin write probed on a served admin listener.
const ADMIN_READ: &str = "/api/v1/admin/info";
const ADMIN_WRITE: &str = "/api/v1/admin/keys";

/// The key name the refused admin write asks for: it must never be minted.
const PROBE_KEY: &str = "admin-boot-refusals-unauthorized-probe";

/// The serving deadline and the refusal deadline of one start.
const DEADLINE: Duration = Duration::from_secs(60);

/// v1.5.5's answer to an identity provider naming an unregistered auth module (golden cell BOOT-133).
const BOOT_133: &str = include_str!(
    "../../../testing/shadow-oracle/golden/1.5.5/cells/boot.refusal__BOOT-133__boot.json"
);

/// The auth block of a closed admin posture: the `keys` verifier as the data chain (1.6.0 refuses an empty
/// one), the operator credential as the admin chain.
const OPERATOR_ADMIN: &str = "auth:\n  chain: [keys]\n  admin_auth: [admin-tokens]\n";

fn workdir(tag: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "busbar-admin-boot-refusals-{}-{tag}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the test's work directory");
    dir
}

/// One start's configuration: the operator credential's instance written as `operator` (its YAML after
/// `admin-tokens: `), `idps` further `identity-providers:` lines, and `auth` the whole `auth:` block.
struct Boot<'a> {
    operator: &'a str,
    idps: &'a str,
    auth: &'a str,
    /// `BUSBAR_ADMIN_TOKEN` and `BUSBAR_ADMIN_TOKEN_SHA256`.
    env: &'a str,
}

impl Boot<'_> {
    fn write_configs(&self, dir: &Path, data: u16, admin: u16) {
        std::fs::write(
            dir.join("providers.yaml"),
            "mock:\n  protocol: openai\n  base_url: \"http://127.0.0.1:9\"\n  error_map: {}\n",
        )
        .expect("providers.yaml");
        // The `keys` verifier needs the signing key 1.6.0 no longer generates: one the binary under test
        // generated for this run, as a file reference.
        let signing_key = if self.auth.contains("[keys]") {
            let file = dir.join("signing.key");
            std::fs::write(&file, signing_key()).expect("signing.key");
            format!("  signing_key: {{ file: \"{}\" }}\n", file.display())
        } else {
            String::new()
        };
        std::fs::write(
            dir.join("config.yaml"),
            format!(
                r#"config_version: 1
listen: "127.0.0.1:{data}"
listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test listener" }}
admin_listen: "127.0.0.1:{admin}"
admin_listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test admin listener" }}
store: {{ module: memory }}
identity-providers:
  admin-tokens: {operator}
{idps}{auth}{signing_key}providers:
  mock:
    api_key: {{ env: MOCK_KEY }}
models:
  test-model:
    provider: mock
"#,
                operator = self.operator,
                idps = self.idps,
                auth = self.auth,
            ),
        )
        .expect("config.yaml");
    }

    /// Start the binary in `dir`: the node and its data and admin ports.
    fn start(&self, dir: &Path) -> (boot::Reap, u16, u16) {
        let (data, admin) = (boot::free_port(), boot::free_port());
        self.write_configs(dir, data, admin);
        let log = std::fs::File::create(dir.join("out.log")).expect("the boot log");
        let node = boot::Reap(
            Command::new(boot::exe())
                .current_dir(dir)
                .env("BUSBAR_CONFIG", dir.join("config.yaml"))
                .env_remove("BUSBAR_PROVIDERS")
                .env("MOCK_KEY", "x")
                .env("BUSBAR_ADMIN_TOKEN", self.env)
                .env("BUSBAR_ADMIN_TOKEN_SHA256", self.env)
                .stdout(log.try_clone().expect("the boot log"))
                .stderr(log)
                .spawn()
                .expect("start the default binary"),
        );
        (node, data, admin)
    }

    /// Start the binary and wait for it to exit refused: its exit status and its log. Panics if either
    /// listener ever answers, or if the start neither exits nor serves before the deadline.
    fn refused(&self, what: &str) -> (ExitStatus, String) {
        let dir = workdir("refused");
        let (mut node, data, admin) = self.start(&dir);
        let deadline = Instant::now() + DEADLINE;
        let status = loop {
            if let Some(status) = node.try_wait().expect("poll the binary") {
                break status;
            }
            if Instant::now() > deadline
                || boot::healthz_answers(data)
                || std::net::TcpStream::connect(("127.0.0.1", admin)).is_ok()
            {
                panic!("{what}: the binary bound a listener; log:\n{}", log(&dir));
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let out = log(&dir);
        assert!(
            !status.success(),
            "{what}: the start is refused; log:\n{out}"
        );
        assert!(
            !out.contains("busbar listening"),
            "{what}: nothing is bound; log:\n{out}"
        );
        assert!(
            std::net::TcpStream::connect(("127.0.0.1", admin)).is_err(),
            "{what}: the admin port admits no connection; log:\n{out}"
        );
        let _ = std::fs::remove_dir_all(&dir);
        (status, out)
    }

    /// Start the binary and wait until it serves both listeners: the node, its work directory and its admin
    /// port. Panics if it exits or never serves.
    fn serving(&self, tag: &str) -> (boot::Reap, PathBuf, u16) {
        let dir = workdir(tag);
        let (mut node, data, admin) = self.start(&dir);
        let deadline = Instant::now() + DEADLINE;
        loop {
            if let Some(status) = node.try_wait().expect("poll the binary") {
                panic!(
                    "the control exited ({status:?}) over a real token; log:\n{}",
                    log(&dir)
                );
            }
            assert!(
                Instant::now() < deadline,
                "the control never served; log:\n{}",
                log(&dir)
            );
            if boot::healthz_answers(data)
                && std::net::TcpStream::connect(("127.0.0.1", admin)).is_ok()
                && boot::log_shows_data_and_admin_listening(&log(&dir))
            {
                return (node, dir, admin);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

/// The control: the operator credential as a digest template over the real token's digest.
fn control_digest() -> String {
    busbar_contract::redacted::sha256_hex(REAL_TOKEN.as_bytes())
}

fn log(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("out.log")).unwrap_or_default()
}

/// One HTTP/1.1 exchange on the admin port: the status, the response head (lower-cased) and the body.
fn exchange(
    port: u16,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: &[u8],
) -> (u16, String, String) {
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect to busbar");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("read timeout");
    let authorization = bearer
        .map(|token| format!("Authorization: Bearer {token}\r\n"))
        .unwrap_or_default();
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{authorization}Content-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).expect("write the head");
    stream.write_all(body).expect("write the body");
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let (head, body) = text.split_once("\r\n\r\n").map_or_else(
        || (text.clone(), String::new()),
        |(h, b)| (h.to_owned(), b.to_owned()),
    );
    (status, head.to_ascii_lowercase(), body)
}

#[test]
fn admin_boot_refusals_blank_admin_token_refuses_to_start() {
    let digest_of_empty =
        format!("{{ module: admin-tokens, settings: {{ sha256: \"{EMPTY_DIGEST}\" }} }}");
    let referenced = "{ module: admin-tokens, token: { env: BUSBAR_ADMIN_TOKEN } }";
    let inline = "{ module: admin-tokens, token: \"   \" }";
    let cases: [(&str, &str, &str); 7] = [
        ("the digest of an empty token", &digest_of_empty, "unused"),
        ("a template over an empty variable", TEMPLATE, ""),
        (
            "a template over a whitespace-only variable",
            TEMPLATE,
            "   ",
        ),
        ("a reference resolving to an empty token", referenced, ""),
        (
            "a reference resolving to a whitespace-only token",
            referenced,
            "   ",
        ),
        (
            "a reference resolving to tabs and newlines",
            referenced,
            "\n\t ",
        ),
        ("a whitespace-only token written inline", inline, "unused"),
    ];
    for (what, operator, env) in cases {
        let (_, out) = Boot {
            operator,
            idps: "",
            auth: OPERATOR_ADMIN,
            env,
        }
        .refused(what);
        assert!(
            out.contains("admin-tokens"),
            "{what}: the refusal names the operator credential's instance; log:\n{out}"
        );
    }

    // The control: the same configuration over a real token starts and serves both listeners.
    let digest = control_digest();
    let (node, dir, _) = Boot {
        operator: TEMPLATE,
        idps: "",
        auth: OPERATOR_ADMIN,
        env: &digest,
    }
    .serving("blank-control");
    drop(node);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn admin_boot_refusals_an_unregistered_auth_module_is_refused_with_the_1_5_5_bytes() {
    let cell: serde_json::Value = serde_json::from_str(BOOT_133).expect("the golden cell parses");
    let golden_status = cell["status"]
        .as_i64()
        .expect("the cell records its exit status");
    let golden = cell["effects"]["stderr"]
        .as_str()
        .expect("the cell records stderr")
        .lines()
        .find_map(|line| line.strip_prefix("[error] "))
        .expect("the cell records an [error] line");
    // 1.6.0 prints every boot refusal as one coded line, `[error] BUSBAR-NNNN: <detail>. See <link>`: the
    // v1.5.5 text is the detail, whole, its own final period giving way to the code's.
    let detail = golden.strip_suffix('.').unwrap_or(golden);

    let digest = control_digest();
    let unregistered = "  oracle-oidc: { module: oidc }\n";
    let (status, out) = Boot {
        operator: TEMPLATE,
        idps: unregistered,
        auth: OPERATOR_ADMIN,
        env: &digest,
    }
    .refused("an identity provider naming an unregistered auth module");
    assert_eq!(
        status.code().map(i64::from),
        Some(golden_status),
        "the refusal exits with v1.5.5's status; log:\n{out}"
    );
    let line = out
        .lines()
        .find(|line| line.contains(detail))
        .unwrap_or_else(|| panic!("the refusal carries v1.5.5's bytes\n  {detail}\nlog:\n{out}"));
    assert!(
        line.starts_with("[error] "),
        "the refusal is the boot's error line, as in v1.5.5: {line}"
    );

    // The control: the same configuration without the unregistered provider serves.
    let (node, dir, _) = Boot {
        operator: TEMPLATE,
        idps: "",
        auth: OPERATOR_ADMIN,
        env: &digest,
    }
    .serving("unregistered-control");
    drop(node);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn admin_boot_refusals_an_empty_admin_chain_admits_no_one() {
    let digest = control_digest();
    let cases = [
        (
            "an empty admin chain beside an empty data chain",
            "auth:\n  chain: []\n  admin_auth: []\n",
        ),
        (
            "an empty admin chain beside the keys verifier",
            "auth:\n  chain: [keys]\n  admin_auth: []\n",
        ),
    ];
    for (what, auth) in cases {
        let (_, out) = Boot {
            operator: TEMPLATE,
            idps: "",
            auth,
            env: &digest,
        }
        .refused(what);
        assert!(
            out.contains("auth.admin_auth"),
            "{what}: the refusal names the admin chain; log:\n{out}"
        );
    }

    // On the served admin listener the chain admits no request it does not identify: an admin read and an
    // admin write with no credential, or with a wrong one, answer the 401 envelope and its challenge.
    let (node, dir, admin) = Boot {
        operator: TEMPLATE,
        idps: "",
        auth: OPERATOR_ADMIN,
        env: &digest,
    }
    .serving("empty-chain-control");
    let write = format!(r#"{{"name":"{PROBE_KEY}"}}"#);
    let probes: [(&str, &str, &str, Option<&str>, &[u8]); 4] = [
        ("a read with no credential", "GET", ADMIN_READ, None, b""),
        (
            "a read with a wrong token",
            "GET",
            ADMIN_READ,
            Some("admin-boot-refusals-wrong-token"),
            b"",
        ),
        (
            "a write with no credential",
            "POST",
            ADMIN_WRITE,
            None,
            write.as_bytes(),
        ),
        (
            "a write with a wrong token",
            "POST",
            ADMIN_WRITE,
            Some("admin-boot-refusals-wrong-token"),
            write.as_bytes(),
        ),
    ];
    for (what, method, path, bearer, body) in probes {
        let (status, head, body) = exchange(admin, method, path, bearer, body);
        assert_eq!(
            status,
            401,
            "{what}: 401; body: {body}; log:\n{}",
            log(&dir)
        );
        assert!(
            head.contains("\r\nwww-authenticate: bearer"),
            "{what}: the Bearer challenge; head:\n{head}"
        );
        assert!(
            body.contains(r#""code":"unauthorized""#),
            "{what}: the admin error envelope's `unauthorized`; body: {body}"
        );
        assert!(
            !body.contains(PROBE_KEY),
            "{what}: the refusal echoes nothing of the request; body: {body}"
        );
    }

    // The control: the operator's own token reads, and the refused writes minted nothing.
    let (status, _, body) = exchange(admin, "GET", ADMIN_READ, Some(REAL_TOKEN), b"");
    assert_eq!(
        status,
        200,
        "the operator reads; body: {body}; log:\n{}",
        log(&dir)
    );
    let (status, _, body) = exchange(admin, "GET", ADMIN_WRITE, Some(REAL_TOKEN), b"");
    assert_eq!(status, 200, "the operator lists keys; body: {body}");
    assert!(
        !body.contains(PROBE_KEY),
        "no refused write minted a key; keys: {body}"
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&dir);
}
