// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Independent SigV4 verifier for the HTTP/2 loopback peer. Input is the
//! received request head and contiguous body bytes across all DATA boundaries.

use crate::e2e_support::{amz_time, aws_encode, xdialect::crc32};
use busbar_contract::{crypto::hmac_sha256, sha256_hex};
use http::request::Parts;

const MARKER: &str = "STREAMING-AWS4-HMAC-SHA256-EVENTS";

pub const SIGNING: Signing<'static> = Signing {
    access_key: "AKIDEXAMPLE",
    secret: "fixture-signing-material",
    region: "us-east-1",
    service: "fixture",
};

#[derive(Clone, Copy)]
pub struct Signing<'a> {
    pub access_key: &'a str,
    pub secret: &'a str,
    pub region: &'a str,
    pub service: &'a str,
}

impl Signing<'_> {
    fn signature(&self, date: &str, text: &str) -> Result<[u8; 32], &'static str> {
        let mac = |key: &[u8], input: &str| {
            hmac_sha256(key, input.as_bytes()).map_err(|_| "fixture HMAC")
        };
        let dated = mac(format!("AWS4{}", self.secret).as_bytes(), date)?;
        let regional = mac(&dated, self.region)?;
        let service = mac(&regional, self.service)?;
        mac(&mac(&service, "aws4_request")?, text)
    }

    fn scope(&self, date: &str) -> String {
        format!("{date}/{}/{}/aws4_request", self.region, self.service)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum End {
    Orderly,
    Cut,
}

#[derive(Clone)]
pub struct Stream<'a> {
    signing: Signing<'a>,
    prior: [u8; 32],
}

impl<'a> Stream<'a> {
    pub fn from_head(head: &Parts, signing: Signing<'a>) -> Result<Self, &'static str> {
        let header = |name: &str| head.headers.get(name).and_then(|v| v.to_str().ok());
        if head.headers.contains_key("content-length")
            || header("x-amz-content-sha256") != Some(MARKER)
        {
            return Err("expected a streaming request head");
        }
        let time = header("x-amz-date").ok_or("missing request date")?;
        let date = time.get(..8).ok_or("invalid request date")?;
        let scope = signing.scope(date);
        let auth = header("authorization").ok_or("missing request signature")?;
        let fields = auth
            .strip_prefix("AWS4-HMAC-SHA256 ")
            .ok_or("request algorithm")?;
        let field = |key: &str| {
            fields
                .split(',')
                .find_map(|part| part.trim().strip_prefix(key))
        };
        if field("Credential=") != Some(format!("{}/{scope}", signing.access_key).as_str()) {
            return Err("request credential or scope");
        }
        let names = field("SignedHeaders=").ok_or("missing signed header names")?;
        for required in ["host", "x-amz-date"] {
            if !names.split(';').any(|name| name == required) {
                return Err("missing required signed header");
            }
        }
        let mut canonical = String::new();
        for name in names.split(';') {
            let value = if name == "host" {
                head.uri
                    .authority()
                    .map(|v| v.as_str())
                    .or_else(|| header(name))
            } else {
                header(name)
            }
            .ok_or("signed field absent from wire head")?;
            canonical.push_str(name);
            canonical.push(':');
            canonical.push_str(&value.split_ascii_whitespace().collect::<Vec<_>>().join(" "));
            canonical.push('\n');
        }
        // The fixture route has no query. Verify exactly the path the peer received.
        if head.uri.query().is_some() {
            return Err("unexpected query on loopback route");
        }
        let request = format!(
            "{}\n{}\n\n{canonical}\n{names}\n{MARKER}",
            head.method,
            aws_encode(head.uri.path(), true)
        );
        let text = format!(
            "AWS4-HMAC-SHA256\n{time}\n{scope}\n{}",
            sha256_hex(request.as_bytes())
        );
        let seed = signing.signature(date, &text)?;
        if field("Signature=") != Some(hex::encode(seed).as_str()) {
            return Err("request signature");
        }
        Ok(Self {
            signing,
            prior: seed,
        })
    }

    /// Verify the complete body after the peer observes END_STREAM or RST_STREAM.
    pub fn verify(
        &self,
        mut body: &[u8],
        expected: &[&[u8]],
        end: End,
    ) -> Result<(), &'static str> {
        let mut stream = self.clone();
        for payload in expected
            .iter()
            .copied()
            .chain((end == End::Orderly).then_some(&[][..]))
        {
            body = stream.verify_one(body, payload)?;
        }
        if body.is_empty() {
            Ok(())
        } else {
            Err("bytes after expected frames")
        }
    }
    /// Authenticate a frame and advance its chain only after the signature matches.
    pub fn verify_one<'b>(
        &mut self,
        body: &'b [u8],
        payload: &[u8],
    ) -> Result<&'b [u8], &'static str> {
        let (frame, rest) = Frame::read(body)?;
        if frame.payload != payload {
            return Err("unexpected frame payload");
        }
        let (time, date) = amz_time(frame.epoch_ms / 1000);
        let text = format!(
            "AWS4-HMAC-SHA256-PAYLOAD\n{time}\n{}\n{}\n{}\n{}",
            self.signing.scope(&date),
            hex::encode(self.prior),
            sha256_hex(frame.date_header),
            sha256_hex(frame.payload)
        );
        let next = self.signing.signature(&date, &text)?;
        if frame.signature != next {
            return Err("chunk signature");
        }
        self.prior = next;
        Ok(rest)
    }
}

struct Frame<'a> {
    payload: &'a [u8],
    date_header: &'a [u8],
    epoch_ms: u64,
    signature: &'a [u8],
}

impl<'a> Frame<'a> {
    fn read(body: &'a [u8]) -> Result<(Self, &'a [u8]), &'static str> {
        let mut cursor = body;
        let total = u32::from_be_bytes(take(&mut cursor)?) as usize;
        let headers_len = u32::from_be_bytes(take(&mut cursor)?) as usize;
        let prelude_crc = u32::from_be_bytes(take(&mut cursor)?);
        if crc32(&body[..8]) != prelude_crc {
            return Err("prelude CRC");
        }
        let (message, rest) = body.split_at_checked(total).ok_or("truncated frame")?;
        let (covered, trailer) = message.split_last_chunk::<4>().ok_or("frame length")?;
        if crc32(covered).to_be_bytes() != *trailer {
            return Err("message CRC");
        }
        let (mut headers, payload) = covered
            .get(12..)
            .and_then(|block| block.split_at_checked(headers_len))
            .ok_or("headers length")?;
        let mut date = None;
        let mut signature = None;
        while !headers.is_empty() {
            let start = headers;
            let [len] = take(&mut headers)?;
            let (name, tail) = headers
                .split_at_checked(usize::from(len))
                .ok_or("header name")?;
            headers = tail;
            match (name, take::<1>(&mut headers)?) {
                (b":date", [8]) if date.is_none() => {
                    let millis = u64::try_from(i64::from_be_bytes(take(&mut headers)?))
                        .map_err(|_| "negative timestamp")?;
                    date = Some((millis, &start[..start.len() - headers.len()]));
                }
                (b":chunk-signature", [6]) if signature.is_none() => {
                    if u16::from_be_bytes(take(&mut headers)?) != 32 {
                        return Err("signature length");
                    }
                    let (mac, tail) = headers.split_at_checked(32).ok_or("truncated signature")?;
                    signature = Some(mac);
                    headers = tail;
                }
                _ => return Err("unexpected event header"),
            }
        }
        let (epoch_ms, date_header) = date.ok_or("missing timestamp")?;
        Ok((
            Self {
                payload,
                date_header,
                epoch_ms,
                signature: signature.ok_or("missing chunk signature")?,
            },
            rest,
        ))
    }
}

fn take<const N: usize>(cursor: &mut &[u8]) -> Result<[u8; N], &'static str> {
    let (bytes, tail) = (*cursor)
        .split_first_chunk::<N>()
        .ok_or("truncated frame")?;
    *cursor = tail;
    Ok(*bytes)
}

/// The distribution links the signer. Inspect the separately provisioned image
/// without staging a second copy of the same plugin identity in the binary.
pub fn require_sigv4_image() {
    let path = std::env::var_os("BUSBAR_TEST_AUTH_SIGV4_CDYLIB")
        .expect("root-tests must provision BUSBAR_TEST_AUTH_SIGV4_CDYLIB");
    let image = crate::common::plugins::native_image(std::path::Path::new(&path));
    assert_eq!(image.name, "busbar-auth-sigv4");
}

#[path = "sigv4_eventstream_vectors.rs"]
mod vectors;
