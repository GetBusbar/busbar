// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SIGV4 BOTH WAYS, proven on the real binary: the shipped `busbar` VERIFIES an inbound AWS SigV4
//! request (the linked `sigv4` auth plugin's `verify`, reading the virtual key's AWS secret through
//! the host's `records.secret`) and SIGNS the outbound one (the same plugin, bound to the bedrock
//! lane's `ACCESS:SECRET` credential).
//!
//! One node: `auth.chain: [keys, aws]` (`aws`: the `sigv4` module as an inbound verifier, granted
//! the `sigv4` issued kind it reads, `issued_kinds: [sigv4]`; on the open-relay node it is defined
//! and opened but not in the chain), an admin token, one `bedrock` provider whose `base_url` is a
//! capturing upstream on loopback. A virtual key with an AWS credential is minted through the admin
//! API, exactly as an operator would, and then:
//!
//! 1. a correctly signed Converse request is ADMITTED, and the request the upstream received carries
//!    a SigV4 `authorization` under the PROVIDER's AccessKeyId for the `bedrock` service — whose
//!    signature this test recomputes from the provider secret over the received bytes (canonical
//!    URI double-encoded, as non-S3 SigV4 requires), so it is proven VALID, not merely present;
//! 2. the same request with one body byte changed (the signed payload hash no longer matches) is
//!    REFUSED with the bedrock dialect's auth refusal, and the upstream sees nothing;
//! 3. a correctly signed request under an UNKNOWN AccessKeyId is refused with the byte-identical
//!    response (no oracle between "bad signature" and "no such key");
//! 4. the key's own signed token carried as `Authorization: Bearer` on the same route is still
//!    admitted (the plugin passes a non-SigV4 credential, the `keys` bearer path admits it);
//! 5. a body over the size cap under a MALFORMED SigV4 authorization line is refused AT THE CAP
//!    (413), before any verdict, and nothing reaches the upstream: the body the kernel holds for the
//!    `HeadBody` verify is bounded by the cap.
//!
//! And a second node whose `auth.chain` does NOT name `keys` (`chain: [anonymous]`, the 1.6 open
//! relay; an empty chain is refused at load), admin on its token:
//! `POST /keys {"issue": ["sigv4"]}` (1.6's kind-generic mint, docs/admin-api.md `POST /keys`; it
//! replaces 1.5.5's `issue_aws_credential`) still answers 201 with the AccessKeyId and the secret
//! access key beside the token, as `issued: [{kind: "sigv4", public_id, secret}]`. 1.5.5 minted the
//! credential whatever the chain (v1.5.5 `crates/busbar/src/admin/mod.rs:919`, `:997-1000`,
//! `:1103-1108`, `:1118`).
#![cfg(unix)]
#![cfg(linked_section_pools)]

mod common;

use busbar_contract::json::{self, JsonValueTrait};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const ADMIN_TOKEN: &str = "sigv4-both-ways-admin";

const UPSTREAM_CREDS_ENV: &str = "SIGV4_E2E_UPSTREAM_CREDS";
const UPSTREAM_AKID: &str = "AKIAUPSTREAMLANE0001";
const UPSTREAM_SECRET: &str = "upstreamLaneSecret/0123456789+abcdefghijklmn";

const MODEL: &str = "test-model";
const WIRE_MODEL: &str = "anthropic.claude-test-v1:0";
const REGION: &str = "us-east-1";
const SERVICE: &str = "bedrock";

const BOOT_BUDGET: Duration = Duration::from_secs(60);
const IO_TIMEOUT: Duration = Duration::from_secs(30);

#[test]
fn sigv4_is_verified_inbound_and_signed_outbound() {
    let dir = fixture_dir();
    let upstream = Upstream::spawn();
    let data_port = common::boot::free_port();
    let admin_port = common::boot::free_port();
    write_configs(&dir, data_port, admin_port, upstream.port, "[keys, aws]");

    let log_path = dir.join("out.log");
    let log = std::fs::File::create(&log_path).unwrap();
    let log_err = log.try_clone().unwrap();
    let child = Command::new(common::boot::exe())
        .env("BUSBAR_CONFIG", dir.join("config.yaml"))
        .env_remove("BUSBAR_PROVIDERS")
        .env(
            UPSTREAM_CREDS_ENV,
            format!("{UPSTREAM_AKID}:{UPSTREAM_SECRET}"),
        )
        .env("BUSBAR_ADMIN_TOKEN", ADMIN_TOKEN)
        .env("RUST_LOG", "warn")
        .stdout(log)
        .stderr(log_err)
        .spawn()
        .expect("spawn busbar");
    let mut node = Node {
        child,
        dir,
        log_path,
    };
    node.wait_listening(data_port, admin_port);

    let minted = node.mint_aws_key(admin_port);
    let (vk_akid, vk_secret) = node.issued_sigv4(&minted);

    if !(vk_akid.len() == 20
        && vk_akid.starts_with("AKIA")
        && vk_akid[4..]
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()))
    {
        node.fail(&format!("the AccessKeyId is not 1.5.5's shape: {vk_akid}"));
    }
    if !(vk_secret.len() == 40
        && vk_secret
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/'))
    {
        node.fail("the secret access key is not 1.5.5's shape");
    }
    let vk_token = minted["token"]
        .as_str()
        .unwrap_or_else(|| node.fail(&format!("the mint carried no token: {minted}")))
        .to_string();

    let host = format!("127.0.0.1:{data_port}");
    let path = format!("/model/{MODEL}/converse");
    let body = br#"{"messages":[{"role":"user","content":[{"text":"hi"}]}]}"#.to_vec();

    let signed = sign_client_request(&vk_akid, &vk_secret, &host, &path, &body);
    let ok = send(data_port, &host, &path, &signed, &body);
    if ok.status != 200 {
        node.fail(&format!(
            "a correctly signed bedrock request must be admitted (200), got {}:\n{}",
            ok.status, ok.text
        ));
    }
    let seen = upstream.captured();
    if seen.len() != 1 {
        node.fail(&format!(
            "the upstream must have received exactly the one admitted request, got {}",
            seen.len()
        ));
    }
    let out = &seen[0];
    assert_outbound_signed(&node, out, &vk_akid);

    let mut tampered = body.clone();
    let at = tampered
        .windows(2)
        .position(|w| w == b"hi")
        .expect("the body carries `hi`")
        + 1;
    tampered[at] = b'j';
    assert_eq!(tampered.len(), body.len());
    let bad_sig = send(data_port, &host, &path, &signed, &tampered);
    assert_eq!(
        bad_sig.status,
        403,
        "a request whose body no longer matches its signature must get the bedrock auth refusal \
         (403): {}\nlog:\n{}",
        bad_sig.text,
        node.log()
    );
    assert!(
        bad_sig.header("x-amzn-errortype").is_some(),
        "the refusal is the bedrock dialect's native error (x-amzn-errortype): {}",
        bad_sig.text
    );
    assert_eq!(
        upstream.captured().len(),
        1,
        "a refused request must never reach the upstream"
    );

    let unknown = sign_client_request(
        "AKIAUNKNOWNKEY000000",
        "notTheSecretOfAnyKeyBusbarHolds0123456789",
        &host,
        &path,
        &body,
    );
    let no_key = send(data_port, &host, &path, &unknown, &body);
    assert_eq!(
        no_key.status,
        403,
        "an unknown AccessKeyId must get the bedrock auth refusal (403): {}\nlog:\n{}",
        no_key.text,
        node.log()
    );
    assert_eq!(
        upstream.captured().len(),
        1,
        "a refused request must never reach the upstream"
    );
    assert_eq!(
        no_key.masked(),
        bad_sig.masked(),
        "an unknown AccessKeyId and a bad signature must be refused byte-identically (only the \
         per-response request id and date may differ), or the refusal is an oracle"
    );

    let bearer = vec![
        ("authorization".to_string(), format!("Bearer {vk_token}")),
        ("content-type".to_string(), "application/json".to_string()),
    ];
    let via_bearer = send(data_port, &host, &path, &bearer, &body);
    if via_bearer.status != 200 {
        node.fail(&format!(
            "a Bearer-carried virtual key on the bedrock route must still be admitted (200), got \
             {}:\n{}",
            via_bearer.status, via_bearer.text
        ));
    }
    let seen = upstream.captured();
    if seen.len() != 2 {
        node.fail(&format!(
            "the bearer request must reach the upstream (2 total), got {}",
            seen.len()
        ));
    }
    assert_outbound_signed(&node, &seen[1], &vk_akid);

    let bogus = vec![
        (
            "authorization".to_string(),
            "AWS4-HMAC-SHA256 not-a-credential-at-all".to_string(),
        ),
        ("x-amz-date".to_string(), "20260101T000000Z".to_string()),
        (
            "x-amz-content-sha256".to_string(),
            "0000000000000000000000000000000000000000000000000000000000000000".to_string(),
        ),
        ("content-type".to_string(), "application/json".to_string()),
    ];
    let malformed = send(data_port, &host, &path, &bogus, &body);
    assert_eq!(
        (malformed.status, malformed.masked()),
        (403, bad_sig.masked()),
        "a malformed authorization on a bounded body keeps the opaque auth refusal"
    );
    let over = vec![b'x'; BODY_CAP + 1];
    let at_cap = send(data_port, &host, &path, &bogus, &over);
    assert_eq!(
        (at_cap.status, at_cap.header("x-amzn-errortype"), at_cap.body.as_slice()),
        (413, Some("ValidationException"), br#"{"__type":"ValidationException","message":"request body exceeds the maximum allowed size"}"#.as_slice()),
        "a body over the cap under a malformed SigV4 line is refused before a verifier: \
         {}\nlog:\n{}",
        at_cap.text,
        node.log()
    );
    assert_eq!(
        upstream.captured().len(),
        2,
        "an over-cap request must never reach the upstream"
    );

    let signed_over = sign_client_request(&vk_akid, &vk_secret, &host, &path, &over);
    let refused = send(data_port, &host, &path, &signed_over, &over);
    assert_eq!(
        (refused.status, refused.masked()),
        (413, at_cap.masked()),
        "a correctly signed body over the cap keeps the same exact size refusal: \
         {}\nlog:\n{}",
        refused.text,
        node.log()
    );
    assert_eq!(
        upstream.captured().len(),
        2,
        "an over-cap request must never reach the upstream"
    );

    drop(node);
}

#[test]
fn the_aws_credential_mints_when_the_chain_does_not_name_keys() {
    let dir = fixture_dir();
    let upstream = Upstream::spawn();
    let data_port = common::boot::free_port();
    let admin_port = common::boot::free_port();
    write_configs(&dir, data_port, admin_port, upstream.port, "[anonymous]");

    let log_path = dir.join("out.log");
    let log = std::fs::File::create(&log_path).unwrap();
    let log_err = log.try_clone().unwrap();
    let child = Command::new(common::boot::exe())
        .env("BUSBAR_CONFIG", dir.join("config.yaml"))
        .env_remove("BUSBAR_PROVIDERS")
        .env(
            UPSTREAM_CREDS_ENV,
            format!("{UPSTREAM_AKID}:{UPSTREAM_SECRET}"),
        )
        .env("BUSBAR_ADMIN_TOKEN", ADMIN_TOKEN)
        .env("RUST_LOG", "warn")
        .stdout(log)
        .stderr(log_err)
        .spawn()
        .expect("spawn busbar");
    let mut node = Node {
        child,
        dir,
        log_path,
    };
    node.wait_listening(data_port, admin_port);

    let minted = node.mint(
        admin_port,
        br#"{"name":"no-keys-in-chain","issue":["sigv4"]}"#,
    );
    if minted.status != 201 {
        node.fail(&format!(
            "1.5.5 answers 201 to an AWS-credential mint whatever the chain, got {}:\n{}",
            minted.status, minted.text
        ));
    }
    let body: json::Value = json::parse_value(&minted.body).unwrap_or_else(|e| {
        node.fail(&format!(
            "the mint answered non-JSON ({e}): {}",
            minted.text
        ))
    });
    let (akid, secret) = node.issued_sigv4(&body);
    let (akid, secret) = (akid.as_str(), secret.as_str());
    if !(akid.len() == 20
        && akid.starts_with("AKIA")
        && akid[4..]
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()))
    {
        node.fail(&format!("the AccessKeyId is not 1.5.5's shape: {body}"));
    }
    if !(secret.len() == 40
        && secret
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/'))
    {
        node.fail("the secret access key is not 1.5.5's shape");
    }
    if !(body["token"]
        .as_str()
        .is_some_and(|t| t.starts_with("bbk_"))
        && body["state"] == "active"
        && body["group_provisioned"] == false
        && body["expires_at"].is_u64()
        && body["id"].is_str())
    {
        node.fail(&format!(
            "the mint body is not 1.5.5's CreatedKeyView: {body}"
        ));
    }

    let plain = node.mint(admin_port, br#"{"name":"plain"}"#);
    if plain.status != 201 {
        node.fail(&format!(
            "a bearer-only mint must create a key, got {}:\n{}",
            plain.status, plain.text
        ));
    }
    let plain: json::Value = json::parse_value(&plain.body).unwrap_or_else(|e| {
        node.fail(&format!(
            "the plain mint answered non-JSON ({e}): {}",
            plain.text
        ))
    });
    if !(plain["token"]
        .as_str()
        .is_some_and(|t| t.starts_with("bbk_"))
        && plain["state"] == "active"
        && plain["id"].is_str())
    {
        node.fail(&format!(
            "the bearer-only mint did not return a created key: {plain}"
        ));
    }
    if !(plain["issued"].is_null()
        && plain["aws_access_key_id"].is_null()
        && plain["aws_secret_access_key"].is_null())
    {
        node.fail(&format!(
            "a bearer-only key must not carry an issued credential: {plain}"
        ));
    }

    drop(node);
}

/// AUTH-KEYS-AWS-CHAIN: under `auth.chain: [keys, aws]` the Bedrock routes (which state their
/// caller's credential header, `authorization`) are judged by every chain member that reads that
/// header: the `sigv4` verifier AND the built-in `keys`, which reads a core key from
/// `authorization` as a Bearer. A plain virtual key (no AWS credential issued) carried as
/// `Authorization: Bearer` is admitted on `/converse` and `/converse-stream` and reaches the
/// upstream signed under the provider's credential.
///
/// SECURITY, unchanged: a Bearer no member accepts (a forged core token, a foreign bearer) and a
/// request presenting nothing are still refused, and none of them reaches the upstream.
#[test]
fn a_bearer_key_is_admitted_on_the_bedrock_routes_under_keys_then_aws() {
    let dir = fixture_dir();
    let upstream = Upstream::spawn();
    let data_port = common::boot::free_port();
    let admin_port = common::boot::free_port();
    write_configs(&dir, data_port, admin_port, upstream.port, "[keys, aws]");

    let log_path = dir.join("out.log");
    let log = std::fs::File::create(&log_path).unwrap();
    let log_err = log.try_clone().unwrap();
    let child = Command::new(common::boot::exe())
        .env("BUSBAR_CONFIG", dir.join("config.yaml"))
        .env_remove("BUSBAR_PROVIDERS")
        .env(
            UPSTREAM_CREDS_ENV,
            format!("{UPSTREAM_AKID}:{UPSTREAM_SECRET}"),
        )
        .env("BUSBAR_ADMIN_TOKEN", ADMIN_TOKEN)
        .env("RUST_LOG", "warn")
        .stdout(log)
        .stderr(log_err)
        .spawn()
        .expect("spawn busbar");
    let mut node = Node {
        child,
        dir,
        log_path,
    };
    node.wait_listening(data_port, admin_port);

    let minted = node.mint(admin_port, br#"{"name":"bedrock-bearer"}"#);
    if minted.status != 201 {
        node.fail(&format!(
            "a bearer-only mint must create a key, got {}:\n{}",
            minted.status, minted.text
        ));
    }
    let minted: json::Value = json::parse_value(&minted.body).unwrap_or_else(|e| {
        node.fail(&format!(
            "the mint answered non-JSON ({e}): {}",
            minted.text
        ))
    });
    let token = minted["token"]
        .as_str()
        .unwrap_or_else(|| node.fail(&format!("the mint carried no token: {minted}")))
        .to_string();

    let host = format!("127.0.0.1:{data_port}");
    let body = br#"{"messages":[{"role":"user","content":[{"text":"hi"}]}]}"#.to_vec();
    let bearer = |credential: &str| {
        vec![
            ("authorization".to_string(), format!("Bearer {credential}")),
            ("content-type".to_string(), "application/json".to_string()),
        ]
    };

    let converse = format!("/model/{MODEL}/converse");
    let ok = send(data_port, &host, &converse, &bearer(&token), &body);
    if ok.status != 200 {
        node.fail(&format!(
            "a Bearer key on /converse under [keys, aws] must be admitted (200), got {}:\n{}",
            ok.status, ok.text
        ));
    }
    let seen = upstream.captured();
    if seen.len() != 1 {
        node.fail(&format!(
            "the admitted /converse request must reach the upstream once, got {}",
            seen.len()
        ));
    }
    assert_outbound_signed(&node, &seen[0], "AKIA-NONE-ISSUED");

    // The stream route is admitted the same way: the request reaches the upstream (whatever the
    // plane then makes of the capture's non-stream answer).
    let stream = format!("/model/{MODEL}/converse-stream");
    let streamed = send(data_port, &host, &stream, &bearer(&token), &body);
    if matches!(streamed.status, 401 | 403) || upstream.captured().len() != 2 {
        node.fail(&format!(
            "a Bearer key on /converse-stream under [keys, aws] must be admitted and reach the \
             upstream, got {} ({} upstream requests):\n{}",
            streamed.status,
            upstream.captured().len(),
            streamed.text
        ));
    }

    // SECURITY: no member accepts these; each is refused and reaches nothing.
    let forged = {
        let last = if token.ends_with('A') { 'B' } else { 'A' };
        format!("{}{last}", &token[..token.len() - 1])
    };
    let refused_cases: [(&str, Vec<(String, String)>); 3] = [
        ("a forged core token", bearer(&forged)),
        ("a foreign bearer", bearer("not-a-key-busbar-issued")),
        (
            "no credential at all",
            vec![("content-type".to_string(), "application/json".to_string())],
        ),
    ];
    for (what, headers) in refused_cases {
        for path in [&converse, &stream] {
            let refused = send(data_port, &host, path, &headers, &body);
            if !matches!(refused.status, 401 | 403) {
                node.fail(&format!(
                    "{what} on {path} must be refused (401/403), got {}:\n{}",
                    refused.status, refused.text
                ));
            }
        }
    }
    assert_eq!(
        upstream.captured().len(),
        2,
        "a refused request must never reach the upstream"
    );

    drop(node);
}

const BODY_CAP: usize = 64 * 1024;

fn assert_outbound_signed(node: &Node, out: &Captured, client_akid: &str) {
    let ctx = || format!("upstream received:\n{out:#?}\nlog:\n{}", node.log());
    let auth = out
        .header("authorization")
        .unwrap_or_else(|| node.fail(&format!("no outbound authorization; {}", ctx())));
    assert!(
        auth.starts_with(&format!("AWS4-HMAC-SHA256 Credential={UPSTREAM_AKID}/")),
        "the outbound request must be SigV4-signed under the PROVIDER's AccessKeyId; {}",
        ctx()
    );
    assert!(
        !auth.contains(client_akid),
        "the client's own AccessKeyId must never be forwarded upstream; {}",
        ctx()
    );
    let amzdate = out
        .header("x-amz-date")
        .unwrap_or_else(|| node.fail(&format!("no outbound x-amz-date; {}", ctx())));
    let content_sha = out
        .header("x-amz-content-sha256")
        .unwrap_or_else(|| node.fail(&format!("no outbound x-amz-content-sha256; {}", ctx())));
    assert_eq!(
        content_sha,
        sha256_hex(&out.body),
        "x-amz-content-sha256 must be the hash of the body the upstream actually received; {}",
        ctx()
    );
    assert_eq!(out.method, "POST", "{}", ctx());
    assert_eq!(
        out.path,
        format!("/model/{}/converse", uri_encode(WIRE_MODEL)),
        "the wire path carries the encoded Bedrock modelId; {}",
        ctx()
    );

    let parsed = parse_authorization(auth).unwrap_or_else(|| {
        node.fail(&format!(
            "the outbound authorization is malformed; {}",
            ctx()
        ))
    });
    assert_eq!(
        parsed.service,
        SERVICE,
        "the scope names bedrock; {}",
        ctx()
    );
    assert_eq!(
        parsed.datestamp,
        &amzdate[..8],
        "the scope date is the x-amz-date's day; {}",
        ctx()
    );
    for required in ["host", "x-amz-content-sha256", "x-amz-date"] {
        assert!(
            parsed.signed_headers.split(';').any(|h| h == required),
            "the outbound signature must cover `{required}`; {}",
            ctx()
        );
    }

    let mut canonical_headers = String::new();
    for name in parsed.signed_headers.split(';') {
        let value = out.header(name).unwrap_or_else(|| {
            node.fail(&format!(
                "the signature names `{name}` but the upstream received no such header; {}",
                ctx()
            ))
        });
        canonical_headers.push_str(&format!("{name}:{}\n", canonical_value(value)));
    }
    let canonical_request = format!(
        "POST\n{}\n\n{canonical_headers}\n{}\n{}",
        uri_encode(&out.path),
        parsed.signed_headers,
        sha256_hex(&out.body)
    );
    let expected = signature(
        UPSTREAM_SECRET,
        amzdate,
        &parsed.datestamp,
        &parsed.region,
        &parsed.service,
        &canonical_request,
    );
    assert_eq!(
        parsed.signature,
        expected,
        "the outbound SigV4 signature must VERIFY under the lane secret over the received request \
         (canonical request:\n{canonical_request}\n); {}",
        ctx()
    );
}

fn sign_client_request(
    akid: &str,
    secret: &str,
    host: &str,
    path: &str,
    body: &[u8],
) -> Vec<(String, String)> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let (amzdate, datestamp) = format_amz_time(now);
    let payload_hash = sha256_hex(body);
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_request = format!(
        "POST\n{}\n\nhost:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amzdate}\n\n\
         {signed_headers}\n{payload_hash}",
        uri_encode(path)
    );
    let sig = signature(
        secret,
        &amzdate,
        &datestamp,
        REGION,
        SERVICE,
        &canonical_request,
    );
    vec![
        (
            "authorization".to_string(),
            format!(
                "AWS4-HMAC-SHA256 Credential={akid}/{datestamp}/{REGION}/{SERVICE}/aws4_request, \
                 SignedHeaders={signed_headers}, Signature={sig}"
            ),
        ),
        ("x-amz-date".to_string(), amzdate),
        ("x-amz-content-sha256".to_string(), payload_hash),
        ("content-type".to_string(), "application/json".to_string()),
    ]
}

fn signature(
    secret: &str,
    amzdate: &str,
    datestamp: &str,
    region: &str,
    service: &str,
    canonical_request: &str,
) -> String {
    let scope = format!("{datestamp}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amzdate}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let k_date = hmac_sha256(format!("AWS4{secret}").as_bytes(), datestamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()))
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    busbar_contract::crypto::hmac_sha256(key, msg)
        .expect("HMAC-SHA256")
        .to_vec()
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(busbar_contract::crypto::sha256(bytes))
}

fn uri_encode(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for &b in path.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn canonical_value(v: &str) -> String {
    v.split(' ')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

fn format_amz_time(epoch: u64) -> (String, String) {
    let days = (epoch / 86_400) as i64;
    let sod = epoch % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    let date = format!("{y:04}{m:02}{d:02}");
    let stamp = format!(
        "{date}T{:02}{:02}{:02}Z",
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    );
    (stamp, date)
}

struct ParsedAuth {
    datestamp: String,
    region: String,
    service: String,
    signed_headers: String,
    signature: String,
}

fn parse_authorization(v: &str) -> Option<ParsedAuth> {
    let rest = v.strip_prefix("AWS4-HMAC-SHA256 ")?;
    let mut credential = None;
    let mut signed_headers = None;
    let mut signature = None;
    for part in rest.split(',') {
        let (k, val) = part.trim().split_once('=')?;
        match k {
            "Credential" => credential = Some(val),
            "SignedHeaders" => signed_headers = Some(val),
            "Signature" => signature = Some(val),
            _ => return None,
        }
    }
    let scope: Vec<&str> = credential?.split('/').collect();
    if scope.len() != 5 || scope[4] != "aws4_request" {
        return None;
    }
    Some(ParsedAuth {
        datestamp: scope[1].to_string(),
        region: scope[2].to_string(),
        service: scope[3].to_string(),
        signed_headers: signed_headers?.to_string(),
        signature: signature?.to_string(),
    })
}

struct Node {
    child: Child,
    dir: PathBuf,
    log_path: PathBuf,
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if !std::thread::panicking() {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

impl Node {
    fn log(&self) -> String {
        std::fs::read_to_string(&self.log_path).unwrap_or_default()
    }

    fn fail(&self, why: &str) -> ! {
        panic!("{why}\nbusbar log:\n{}", self.log())
    }

    fn wait_listening(&mut self, data_port: u16, admin_port: u16) {
        let deadline = Instant::now() + BOOT_BUDGET;
        loop {
            if let Some(status) = self.child.try_wait().expect("try_wait") {
                self.fail(&format!(
                    "busbar exited before listening (status {status:?})"
                ));
            }
            let up = |p: u16| {
                TcpStream::connect_timeout(
                    &format!("127.0.0.1:{p}").parse().unwrap(),
                    Duration::from_millis(300),
                )
                .is_ok()
            };
            if up(data_port) && up(admin_port) {
                return;
            }
            if Instant::now() >= deadline {
                self.fail(&format!("busbar did not listen within {BOOT_BUDGET:?}"));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn mint(&self, admin_port: u16, body: &[u8]) -> Response {
        let host = format!("127.0.0.1:{admin_port}");
        let headers = vec![
            ("authorization".to_string(), format!("Bearer {ADMIN_TOKEN}")),
            ("content-type".to_string(), "application/json".to_string()),
        ];
        let deadline = Instant::now() + IO_TIMEOUT;
        loop {
            let r = send(admin_port, &host, "/api/v1/admin/keys", &headers, body);
            if r.status != 0 || Instant::now() >= deadline {
                return r;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    /// One AWS-credential mint. A mint is an admin mutation and every answered one is charged to
    /// the operator's per-minute mutation budget, so only an unanswered request (the admin listener
    /// not yet accepting) is retried: the first answer is the verdict, never a 429 earned by
    /// re-asking.
    fn mint_aws_key(&self, admin_port: u16) -> json::Value {
        let r = self.mint(
            admin_port,
            br#"{"name":"sigv4-both-ways","issue":["sigv4"]}"#,
        );
        if r.status != 201 {
            self.fail(&format!(
                "the admin API must mint an AWS key (201), got {}:\n{}",
                r.status, r.text
            ));
        }
        json::parse_value(&r.body)
            .unwrap_or_else(|e| self.fail(&format!("the mint answered non-JSON ({e}): {}", r.text)))
    }

    /// The one `sigv4` credential a mint naming `issue: ["sigv4"]` answers, shown once: its
    /// AccessKeyId (`public_id`) and secret access key.
    fn issued_sigv4(&self, minted: &json::Value) -> (String, String) {
        let issued = &minted["issued"];
        if !(issued.is_array() && issued[1].is_null() && issued[0]["kind"] == "sigv4") {
            self.fail(&format!(
                "the mint must issue exactly the one sigv4 credential: {minted}"
            ));
        }
        let text = |field: &str| {
            issued[0][field]
                .as_str()
                .unwrap_or_else(|| {
                    self.fail(&format!("the issued credential has no {field}: {minted}"))
                })
                .to_string()
        };
        (text("public_id"), text("secret"))
    }
}

fn fixture_dir() -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "busbar-sigv4-both-ways-{}-{}",
        std::process::id(),
        {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            format!(
                "{}-{}-{}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos()),
                line!(),
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            )
        }
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn write_configs(dir: &Path, data_port: u16, admin_port: u16, upstream_port: u16, chain: &str) {
    std::fs::write(
        dir.join("providers.yaml"),
        format!(
            "bedrock-lane:\n  protocol: bedrock\n  base_url: \"http://127.0.0.1:{upstream_port}\"\n  error_map: {{}}\n"
        ),
    )
    .unwrap();
    let signing_key = Command::new(common::boot::exe())
        .arg("--generate-signing-key")
        .output()
        .expect("generate a signing key");
    assert!(signing_key.status.success(), "--generate-signing-key");
    std::fs::write(dir.join("signing.key"), &signing_key.stdout).unwrap();

    std::fs::write(
        dir.join("config.yaml"),
        format!(
            r#"listen: "127.0.0.1:{data_port}"
admin_listen: "127.0.0.1:{admin_port}"
store: {{module: memory}}
limits:
  request_body_max_bytes: {cap}
admin_require_mtls: false
identity-providers:
  admin-tokens:
    module: admin-tokens
    token: {{ env: BUSBAR_ADMIN_TOKEN }}
  aws:
    module: sigv4
    issued_kinds: [sigv4]
auth:
  chain: {chain}
  signing_key: {{ file: "{signing}" }}
  admin_auth:
    - admin-tokens
providers:
  bedrock-lane:
    api_key: {{ env: {UPSTREAM_CREDS_ENV} }}
models:
  {MODEL}:
    provider: bedrock-lane
    upstream_model: "{WIRE_MODEL}"
"#,
            signing = dir.join("signing.key").display(),
            cap = BODY_CAP,
        ),
    )
    .unwrap();
}

#[derive(Debug, Clone)]
struct Captured {
    method: String,
    path: String,
    /// Lowercased names, values as received.
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Captured {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

struct Upstream {
    port: u16,
    seen: Arc<Mutex<Vec<Captured>>>,
}

impl Upstream {
    fn spawn() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = seen.clone();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(stream) = conn else { continue };
                let sink = sink.clone();
                std::thread::spawn(move || serve_one(stream, &sink));
            }
        });
        Self { port, seen }
    }

    fn captured(&self) -> Vec<Captured> {
        self.seen.lock().unwrap().clone()
    }
}

fn serve_one(mut stream: TcpStream, sink: &Mutex<Vec<Captured>>) {
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut line = String::new();
    if reader.read_line(&mut line).unwrap_or(0) == 0 {
        return;
    }
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let path = parts.next().unwrap_or_default().to_string();
    let mut headers = Vec::new();
    loop {
        let mut h = String::new();
        if reader.read_line(&mut h).unwrap_or(0) == 0 {
            return;
        }
        let h = h.trim_end_matches(['\r', '\n']);
        if h.is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    let find = |n: &str| {
        headers
            .iter()
            .find(|(k, _)| k == n)
            .map(|(_, v): &(String, String)| v.clone())
    };
    let mut body = Vec::new();
    if find("transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
        loop {
            let mut size = String::new();
            if reader.read_line(&mut size).unwrap_or(0) == 0 {
                return;
            }
            let n = usize::from_str_radix(size.trim().split(';').next().unwrap_or("0"), 16)
                .unwrap_or(0);
            let mut chunk = vec![0u8; n + 2];
            if reader.read_exact(&mut chunk).is_err() {
                return;
            }
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
        }
    } else {
        let n: usize = find("content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        body.resize(n, 0);
        if reader.read_exact(&mut body).is_err() {
            return;
        }
    }
    sink.lock().unwrap().push(Captured {
        method,
        path,
        headers,
        body,
    });
    let payload = br#"{"output":{"message":{"role":"assistant","content":[{"text":"ok"}]}},"stopReason":"end_turn","usage":{"inputTokens":1,"outputTokens":1,"totalTokens":2},"metrics":{"latencyMs":1}}"#;
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nx-amzn-RequestId: 00000000-0000-4000-8000-000000000000\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(payload);
    let _ = stream.flush();
}

struct Response {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,

    text: String,
}

impl Response {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    fn masked(&self) -> String {
        self.text
            .split("\r\n")
            .map(|l| {
                let lower = l.to_ascii_lowercase();
                if lower.starts_with("x-amzn-requestid:") || lower.starts_with("date:") {
                    l.split(':').next().unwrap_or_default().to_string() + ": <masked>"
                } else {
                    l.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("\r\n")
    }
}

fn send(port: u16, host: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Response {
    let empty = Response {
        status: 0,
        headers: Vec::new(),
        body: Vec::new(),
        text: String::new(),
    };
    let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)) else {
        return empty;
    };
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let mut head = format!("POST {path} HTTP/1.1\r\nHost: {host}\r\n");
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Response {
            text: String::from_utf8_lossy(&raw).into_owned(),
            ..empty
        };
    };
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let chunked = headers
        .iter()
        .any(|(k, v)| k == "transfer-encoding" && v.eq_ignore_ascii_case("chunked"));
    let rest = &raw[split + 4..];
    Response {
        status,
        headers,
        body: if chunked {
            dechunk(rest)
        } else {
            rest.to_vec()
        },
        text: String::from_utf8_lossy(&raw).into_owned(),
    }
}

fn dechunk(mut rest: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(eol) = rest.windows(2).position(|w| w == b"\r\n") {
        let size = String::from_utf8_lossy(&rest[..eol]);
        let n =
            usize::from_str_radix(size.trim().split(';').next().unwrap_or("0"), 16).unwrap_or(0);
        rest = &rest[eol + 2..];
        if n == 0 || rest.len() < n {
            break;
        }
        out.extend_from_slice(&rest[..n]);
        rest = rest.get(n + 2..).unwrap_or_default();
    }
    out
}
