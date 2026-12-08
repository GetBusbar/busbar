// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//! Per-request signatures for the request-signing auth plugins, whose inbound credential is a
//! signature over the request itself: AWS Signature Version 4 and signed (webhook-style)
//! deliveries.
//!
//! A static signed request cannot train them. An AWS V4 signature is refused for a date more than
//! five minutes from the gateway's clock, and a signed delivery's message id is admitted once, so
//! every delivery needs its own id and timestamp. A case request names a [`SignSpec`]; the driver
//! turns it into a [`Signer`] and signs each request as it is sent (the headers only, the body is
//! the case's).
//!
//! The signing is the sender's side of what the plugins verify: the same canonical forms as the
//! engine's request-signing both-ways and signed-delivery end-to-end tests.

use aws_lc_rs::{digest, hmac};
use base64::Engine as _;
use http::{HeaderMap, HeaderName, HeaderValue};
use serde::Deserialize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

/// What a request spec says about signing (placeholders are filled before it becomes a [`Signer`]).
/// `corrupt` signs with a key that is not the verifier's, to train the refusal path.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum SignSpec {
    /// `Authorization: AWS4-HMAC-SHA256 ...` over the method, path, `host`, `x-amz-date` and the
    /// body's hash. The `host` signed is the authority the driver connects to.
    AwsV4 {
        access_key: String,
        secret_key: String,
        region: String,
        service: String,
        #[serde(default)]
        corrupt: bool,
    },
    /// `webhook-id`, `webhook-timestamp` and the `signature_header` the receiver reads
    /// (`v1,<base64 HMAC-SHA256 over id.timestamp.body>`). `secret` is the shared secret as the
    /// receiver is configured with it: base64, after an optional `<prefix>_` (base64 has no `_`).
    /// `timestamp_offset_secs` moves the timestamp off the clock (a negative value past the
    /// receiver's tolerance is a stale delivery).
    SignedDelivery {
        secret: String,
        signature_header: String,
        #[serde(default)]
        timestamp_offset_secs: i64,
        #[serde(default)]
        corrupt: bool,
    },
}

impl SignSpec {
    /// The spec with every text field passed through `fill` (the scenario's placeholders).
    pub fn filled(&self, fill: impl Fn(&str) -> String) -> SignSpec {
        match self {
            SignSpec::AwsV4 {
                access_key,
                secret_key,
                region,
                service,
                corrupt,
            } => SignSpec::AwsV4 {
                access_key: fill(access_key),
                secret_key: fill(secret_key),
                region: fill(region),
                service: fill(service),
                corrupt: *corrupt,
            },
            SignSpec::SignedDelivery {
                secret,
                signature_header,
                timestamp_offset_secs,
                corrupt,
            } => SignSpec::SignedDelivery {
                secret: fill(secret),
                signature_header: fill(signature_header),
                timestamp_offset_secs: *timestamp_offset_secs,
                corrupt: *corrupt,
            },
        }
    }
}

/// A request signer, ready to sign each request sent.
#[derive(Clone)]
pub enum Signer {
    AwsV4 {
        access_key: String,
        secret_key: Vec<u8>,
        region: String,
        service: String,
    },
    SignedDelivery {
        key: Vec<u8>,
        signature_header: HeaderName,
        timestamp_offset_secs: i64,
    },
}

/// Debug output never carries a secret: the keys print as `<redacted>`.
impl std::fmt::Debug for SignSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SignSpec::AwsV4 {
                access_key,
                region,
                service,
                corrupt,
                ..
            } => f
                .debug_struct("AwsV4")
                .field("access_key", access_key)
                .field("secret_key", &"<redacted>")
                .field("region", region)
                .field("service", service)
                .field("corrupt", corrupt)
                .finish(),
            SignSpec::SignedDelivery {
                signature_header,
                timestamp_offset_secs,
                corrupt,
                ..
            } => f
                .debug_struct("SignedDelivery")
                .field("secret", &"<redacted>")
                .field("signature_header", signature_header)
                .field("timestamp_offset_secs", timestamp_offset_secs)
                .field("corrupt", corrupt)
                .finish(),
        }
    }
}

impl std::fmt::Debug for Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Signer::AwsV4 {
                access_key,
                region,
                service,
                ..
            } => f
                .debug_struct("AwsV4")
                .field("access_key", access_key)
                .field("secret_key", &"<redacted>")
                .field("region", region)
                .field("service", service)
                .finish(),
            Signer::SignedDelivery {
                signature_header,
                timestamp_offset_secs,
                ..
            } => f
                .debug_struct("SignedDelivery")
                .field("key", &"<redacted>")
                .field("signature_header", signature_header)
                .field("timestamp_offset_secs", timestamp_offset_secs)
                .finish(),
        }
    }
}

impl Signer {
    /// The signer a filled spec names. A corrupt signer's key is one byte longer than the real one.
    pub fn from_spec(spec: SignSpec) -> Result<Signer, String> {
        match spec {
            SignSpec::AwsV4 {
                access_key,
                secret_key,
                region,
                service,
                corrupt,
            } => {
                if access_key.is_empty() || secret_key.is_empty() {
                    return Err("sign aws_v4: empty access_key or secret_key".into());
                }
                let mut secret_key = secret_key.into_bytes();
                if corrupt {
                    secret_key.push(b'!');
                }
                Ok(Signer::AwsV4 {
                    access_key,
                    secret_key,
                    region,
                    service,
                })
            }
            SignSpec::SignedDelivery {
                secret,
                signature_header,
                timestamp_offset_secs,
                corrupt,
            } => {
                let text = secret.trim();
                let text = text.rsplit_once('_').map_or(text, |(_, b64)| b64);
                let signature_header =
                    HeaderName::from_bytes(signature_header.trim().as_bytes())
                        .map_err(|e| format!("sign signed_delivery: signature_header: {e}"))?;
                let mut key = base64::engine::general_purpose::STANDARD
                    .decode(text)
                    .map_err(|e| format!("sign signed_delivery: secret is not base64: {e}"))?;
                if key.is_empty() {
                    return Err("sign signed_delivery: empty secret".into());
                }
                if corrupt {
                    key.push(b'!');
                }
                Ok(Signer::SignedDelivery {
                    key,
                    signature_header,
                    timestamp_offset_secs,
                })
            }
        }
    }

    /// Sign one request: add the signature headers to `headers`. `authority` is the `host` the
    /// request is sent to, `path` the path and query as sent, `body` the bytes sent.
    pub fn apply(
        &self,
        authority: &str,
        method: &str,
        path: &str,
        headers: &mut HeaderMap,
        body: &[u8],
    ) {
        let now = now_secs();
        match self {
            Signer::AwsV4 {
                access_key,
                secret_key,
                region,
                service,
            } => {
                let (amz_date, stamp) = amz_time(now);
                let payload_hash = sha256_hex(body);
                let signed_headers = "host;x-amz-content-sha256;x-amz-date";
                let (uri, query) = match path.split_once('?') {
                    Some((p, q)) => (p, canonical_query(q)),
                    None => (path, String::new()),
                };
                let canonical = format!(
                    "{method}\n{}\n{query}\nhost:{authority}\nx-amz-content-sha256:{payload_hash}\n\
                     x-amz-date:{amz_date}\n\n{signed_headers}\n{payload_hash}",
                    uri_encode(uri)
                );
                let sig =
                    aws_v4_signature(secret_key, &amz_date, &stamp, region, service, &canonical);
                put(
                    headers,
                    HeaderName::from_static("authorization"),
                    &format!(
                        "AWS4-HMAC-SHA256 Credential={access_key}/{stamp}/{region}/{service}/aws4_request, \
                         SignedHeaders={signed_headers}, Signature={sig}"
                    ),
                );
                put(headers, HeaderName::from_static("x-amz-date"), &amz_date);
                put(
                    headers,
                    HeaderName::from_static("x-amz-content-sha256"),
                    &payload_hash,
                );
            }
            Signer::SignedDelivery {
                key,
                signature_header,
                timestamp_offset_secs,
            } => {
                let id = next_message_id();
                let ts = now.saturating_add(*timestamp_offset_secs).to_string();
                let sig = delivery_signature(key, &id, &ts, body);
                put(headers, HeaderName::from_static("webhook-id"), &id);
                put(headers, HeaderName::from_static("webhook-timestamp"), &ts);
                put(headers, signature_header.clone(), &sig);
            }
        }
    }
}

fn put(headers: &mut HeaderMap, name: HeaderName, value: &str) {
    if let Ok(v) = HeaderValue::from_str(value) {
        headers.insert(name, v);
    }
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// A message id no earlier delivery of this process (or of another run) carries: the receiver
/// admits each id once.
fn next_message_id() -> String {
    static RUN: OnceLock<u128> = OnceLock::new();
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let run = *RUN.get_or_init(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    });
    format!("msg_{run:x}_{}", SEQ.fetch_add(1, Ordering::Relaxed))
}

/// `v1,<base64 HMAC-SHA256(id.timestamp.body)>`.
fn delivery_signature(key: &[u8], id: &str, timestamp: &str, body: &[u8]) -> String {
    let mut message = Vec::with_capacity(id.len() + timestamp.len() + body.len() + 2);
    message.extend_from_slice(id.as_bytes());
    message.push(b'.');
    message.extend_from_slice(timestamp.as_bytes());
    message.push(b'.');
    message.extend_from_slice(body);
    format!(
        "v1,{}",
        base64::engine::general_purpose::STANDARD.encode(hmac_sha256(key, &message))
    )
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> Vec<u8> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::sign(&key, message).as_ref().to_vec()
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex(digest::digest(&digest::SHA256, bytes).as_ref())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The AWS V4 signature (lower-case hex) of `canonical_request` under `secret`.
fn aws_v4_signature(
    secret: &[u8],
    amz_date: &str,
    stamp: &str,
    region: &str,
    service: &str,
    canonical_request: &str,
) -> String {
    let scope = format!("{stamp}/{region}/{service}/aws4_request");
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let mut seed = b"AWS4".to_vec();
    seed.extend_from_slice(secret);
    let k_date = hmac_sha256(&seed, stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    hex(&hmac_sha256(&k_signing, to_sign.as_bytes()))
}

/// The path as a non-S3 service canonicalises it: each byte outside the unreserved set and `/`
/// is percent-encoded (the case paths carry no byte that needs a second encoding).
fn uri_encode(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for &b in path.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(char::from(b));
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// A query whose names and values are already in canonical form, sorted by name then value.
fn canonical_query(query: &str) -> String {
    let mut pairs: Vec<(&str, &str)> = query
        .split('&')
        .filter(|s| !s.is_empty())
        .map(|kv| kv.split_once('=').unwrap_or((kv, "")))
        .collect();
    pairs.sort_unstable();
    pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// `(YYYYMMDDTHHMMSSZ, YYYYMMDD)` of Unix seconds `t` (UTC).
fn amz_time(t: i64) -> (String, String) {
    let days = t.div_euclid(86_400);
    let secs = t.rem_euclid(86_400);
    // Civil date from a day count (Howard Hinnant's days_from_civil, inverted).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let stamp = format!("{year:04}{month:02}{day:02}");
    let full = format!(
        "{stamp}T{:02}{:02}{:02}Z",
        secs / 3_600,
        secs % 3_600 / 60,
        secs % 60
    );
    (full, stamp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amz_time_is_the_utc_calendar() {
        assert_eq!(amz_time(0).0, "19700101T000000Z");
        assert_eq!(amz_time(1_700_000_000).0, "20231114T221320Z");
        assert_eq!(amz_time(951_782_400).0, "20000229T000000Z");
        assert_eq!(amz_time(1_700_000_000).1, "20231114");
    }

    /// AWS's published SigV4 example request (IAM ListUsers, 2015-08-30) under a test secret; the
    /// expected signature is computed independently (openssl HMAC-SHA256 chain, which reproduces the
    /// published signature under the documentation's own key). To recompute: kDate = HMAC("AWS4" + key,
    /// "20150830"), then HMAC over "us-east-1", "iam", "aws4_request", and the signature is the hex
    /// HMAC of "AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/iam/aws4_request\n" + the hex
    /// SHA-256 of `canonical` (e.g. `openssl dgst -sha256 -mac HMAC -macopt hexkey:<k>` per step).
    #[test]
    fn aws_v4_signature_is_the_known_answer() {
        let canonical = "GET\n/\nAction=ListUsers&Version=2010-05-08\n\
                         content-type:application/x-www-form-urlencoded; charset=utf-8\n\
                         host:iam.amazonaws.com\nx-amz-date:20150830T123600Z\n\n\
                         content-type;host;x-amz-date\n\
                         e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        assert_eq!(
            aws_v4_signature(
                b"hammer-sigv4-known-answer-key",
                "20150830T123600Z",
                "20150830",
                "us-east-1",
                "iam",
                canonical
            ),
            "8e817ea59fe2a3b57366745a5a2ce7f19cbaf3c71952b436d4a3c88b3ca920aa"
        );
    }

    #[test]
    fn the_query_is_sorted_by_name_then_value() {
        assert_eq!(canonical_query("b=2&a=2&a=1&c="), "a=1&a=2&b=2&c=");
        assert_eq!(uri_encode("/model/m-1/converse"), "/model/m-1/converse");
        assert_eq!(uri_encode("/a b"), "/a%20b");
    }

    fn webhook_signer(corrupt: bool) -> Signer {
        Signer::from_spec(SignSpec::SignedDelivery {
            secret: format!(
                "whsec_{}",
                base64::engine::general_purpose::STANDARD
                    .encode(b"0123456789abcdef0123456789abcdef")
            ),
            signature_header: "webhook-signature".into(),
            timestamp_offset_secs: 0,
            corrupt,
        })
        .expect("a signer")
    }

    #[test]
    fn a_webhook_delivery_is_signed_over_id_timestamp_and_body_with_a_fresh_id() {
        let signer = webhook_signer(false);
        let mut a = HeaderMap::new();
        let mut b = HeaderMap::new();
        signer.apply("127.0.0.1:1", "POST", "/hook", &mut a, b"{\"x\":1}");
        signer.apply("127.0.0.1:1", "POST", "/hook", &mut b, b"{\"x\":1}");
        let get = |h: &HeaderMap, n: &str| h[n].to_str().unwrap().to_string();
        assert_ne!(get(&a, "webhook-id"), get(&b, "webhook-id"), "one id, once");
        assert!(!get(&a, "webhook-id").contains('.'));
        let want = delivery_signature(
            b"0123456789abcdef0123456789abcdef",
            &get(&a, "webhook-id"),
            &get(&a, "webhook-timestamp"),
            b"{\"x\":1}",
        );
        assert_eq!(get(&a, "webhook-signature"), want);
        assert!(want.starts_with("v1,"));
    }

    #[test]
    fn a_corrupt_signer_signs_with_another_key() {
        let mut good = HeaderMap::new();
        let mut bad = HeaderMap::new();
        webhook_signer(false).apply("h", "POST", "/", &mut good, b"b");
        webhook_signer(true).apply("h", "POST", "/", &mut bad, b"b");
        let real = delivery_signature(
            b"0123456789abcdef0123456789abcdef",
            bad["webhook-id"].to_str().unwrap(),
            bad["webhook-timestamp"].to_str().unwrap(),
            b"b",
        );
        assert_ne!(bad["webhook-signature"].to_str().unwrap(), real);
        assert!(good.contains_key("webhook-signature"));
    }

    #[test]
    fn an_aws_v4_request_carries_the_three_headers_naming_its_credential_scope() {
        let signer = Signer::from_spec(SignSpec::AwsV4 {
            access_key: "hammer-access-key-id".into(),
            secret_key: "secret".into(),
            region: "us-east-1".into(),
            service: "bedrock".into(),
            corrupt: false,
        })
        .unwrap();
        let mut h = HeaderMap::new();
        signer.apply("127.0.0.1:9", "POST", "/model/m/converse", &mut h, b"{}");
        let auth = h["authorization"].to_str().unwrap();
        assert!(
            auth.starts_with("AWS4-HMAC-SHA256 Credential=hammer-access-key-id/"),
            "{auth}"
        );
        assert!(auth.contains("/us-east-1/bedrock/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="));
        assert_eq!(h["x-amz-content-sha256"], sha256_hex(b"{}").as_str());
        assert_eq!(h["x-amz-date"].len(), 16);
    }

    #[test]
    fn bad_specs_are_refused() {
        assert!(Signer::from_spec(SignSpec::SignedDelivery {
            secret: "whsec_!!!".into(),
            signature_header: "webhook-signature".into(),
            timestamp_offset_secs: 0,
            corrupt: false
        })
        .is_err());
        assert!(Signer::from_spec(SignSpec::AwsV4 {
            access_key: String::new(),
            secret_key: "s".into(),
            region: "r".into(),
            service: "s".into(),
            corrupt: false
        })
        .is_err());
    }
}
