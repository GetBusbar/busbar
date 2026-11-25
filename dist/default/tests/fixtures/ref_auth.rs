// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE REFERENCE AUTH (auth 3.0): the smallest image that uses what the revision changes for an auth plugin:
//! the sync `verify` over the one call shape (head `flags, _r, now_s`; texts `method, path, query, authority,
//! peer`; blobs `headers[pairs], tls_peer_cert, body, issued`) and the host's HMAC OVER PARTS (core 2.0), which
//! `busbar-auth-webhook-signature` uses so that a signed body is MACed where it lies and never copied.
//!
//! The scheme, chosen so the boundary test needs no second MAC implementation: the signed message is the value
//! of the `x-ref-id` header followed by the body, handed to the host as two parts; the presented signature is
//! the lowercase hex of HMAC-SHA256 under the configured key, in `x-ref-signature`. With key `Jefe`, id
//! `what do ya want ` and body `for nothing?` the two parts concatenate to RFC 4231 test case 2, whose tag is
//! published: a host whose parts MAC is not the MAC of the concatenation, an adapter that hands the body in
//! the wrong blob, or a header list that is not the pair list, all fail the one known answer.
//!
//! No credential header: REFUSED NOT_MINE. A malformed or wrong signature: REFUSED BAD_CREDENTIAL. A match:
//! ID_SUBJECT = the configured subject.
//!
//! A1 (test only): the outbound style `hmac-chain` (STYLE_FRAME | STYLE_PER_REQUEST, M_OUTBOUND | M_FRAME), which
//! frames every message of a held stream. `outbound` answers CHAIN_SEED = HMAC(key, "seed"); `frame` answers
//! FR_CHAIN_NEXT = HMAC(key, chain, payload, FRAME_LAST byte) and FR_OUT = that tag followed by the payload, so the
//! terminator (FRAME_LAST, empty payload) is the bare tag. A zero-length payload without FRAME_LAST is REFUSED
//! BAD_CREDENTIAL. The style keeps nothing between calls: the state is only what core passes in FR_CHAIN.

use std::collections::HashMap;

use busbar_plugin_sdk::auth::{self, AuthReq};
use busbar_plugin_sdk::fail::refused::R_CONFIG;
use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::host::{Digest, Hash, Host, HostExt};
use busbar_plugin_sdk::need::ChainBytes;
use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
use busbar_plugin_sdk::records::{tag as record, Out, Records, Reply, Writer};
use busbar_plugin_sdk::Auth;

/// The header that carries the signed id.
pub const ID_HEADER: &str = "x-ref-id";
/// The header that carries the signature (the D_CARRIER this plugin declares).
pub const SIGNATURE_HEADER: &str = "x-ref-signature";
/// The outbound frame style (A1, test only) and the header its `outbound` presents the chain seed in (hex).
const FRAME_STYLE: &str = "hmac-chain";
const CHAIN_HEADER: &str = "x-ref-chain";

/// The reference auth: one key, one subject.
pub struct RefAuth {
    key: Vec<u8>,
    subject: String,
}

fn read(config: &[u8]) -> Result<(Vec<u8>, String), Fail> {
    let mut bag =
        busbar_plugin_sdk::json::parse::<HashMap<String, String>>(config).map_err(|_| {
            Fail::refused_because(
                R_CONFIG,
                "config must be {\"key\": text, \"subject\": text}",
            )
        })?;
    if bag.remove("style").is_some_and(|s| s != FRAME_STYLE) {
        return Err(Fail::refused_because(R_CONFIG, "unknown outbound style"));
    }
    match (bag.remove("key"), bag.remove("subject")) {
        (Some(key), Some(subject)) if !key.is_empty() && !subject.is_empty() && bag.is_empty() => {
            Ok((key.into_bytes(), subject))
        }
        _ => Err(Fail::refused_because(
            R_CONFIG,
            "config must be {\"key\": text, \"subject\": text}, both non-empty",
        )),
    }
}

/// The 32 bytes a 64-digit lowercase hex text names; `None` for any other text.
fn tag_of(hex: &[u8]) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let digit = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let mut tag = [0u8; 32];
    for (byte, pair) in tag.iter_mut().zip(hex.as_chunks::<2>().0) {
        *byte = (digit(pair[0])? << 4) | digit(pair[1])?;
    }
    Some(tag)
}

impl Open for RefAuth {
    async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        let (key, subject) = config.with(read)?;
        Ok(RefAuth { key, subject })
    }

    fn check(_h: &Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        read(config).map(|_| ())
    }

    fn describe(d: &mut Describe<'_>) {
        d.schema(
            r#"{"type":"object","required":["key","subject"],"additionalProperties":false,"properties":{"key":{"type":"string","minLength":1},"subject":{"type":"string","minLength":1},"style":{"enum":["hmac-chain"]}}}"#,
        );
        d.methods(auth::M_VERIFY | auth::M_OUTBOUND | auth::M_FRAME);
        d.facts(auth::FB_NEEDS_BODY);
        d.item_pod_nested(
            auth::tag::D_CARRIER,
            &auth::CarrierRec {
                place: auth::CF_HEADER,
                flags: 0,
            },
            |nested| nested.put_text(auth::tag::DC_FIELD, SIGNATURE_HEADER),
        );
        d.item_text(auth::tag::D_OUTBOUND_STYLE, FRAME_STYLE);
        let flags = auth::STYLE_FRAME | auth::STYLE_PER_REQUEST;
        d.item_parts(
            auth::tag::D_STYLE_FLAGS,
            &[&flags.to_le_bytes(), FRAME_STYLE.as_bytes()],
        );
    }
}

impl Auth for RefAuth {
    fn verify(&self, h: &Host, req: &AuthReq<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
        let header = |name: &str| {
            req.headers
                .get()
                .iter()
                .find(|pair| pair.name.get().eq_ignore_ascii_case(name))
                .map(|pair| pair.value.get())
        };
        let Some(presented) = header(SIGNATURE_HEADER) else {
            return Err(Fail::refused(auth::NOT_MINE));
        };
        let id = header(ID_HEADER).unwrap_or_default();
        // The message is two borrowed parts: the id where the header lies, the body where the host lent it.
        let mut expected = Digest::empty();
        h.hmac_parts_into(
            Hash::Sha256,
            &self.key,
            &[id, req.body.get()],
            &mut expected,
        )
        .map_err(Fail::from)?;
        match tag_of(presented.trim_ascii()) {
            Some(tag) if expected.ct_eq(&tag) => out
                .put_text(record::ID_SUBJECT, &self.subject)
                .map_err(Fail::from),
            _ => Err(Fail::refused(auth::BAD_CREDENTIAL)),
        }
    }

    /// `hmac-chain`: the head carries the seed in hex, and CHAIN_SEED starts the held stream's chain.
    async fn outbound(&self, h: &'static Host, _req: ChainBytes) -> Result<Reply, Fail> {
        let mut seed = Digest::empty();
        h.hmac_parts_into(Hash::Sha256, &self.key, &[b"seed".as_slice()], &mut seed)
            .map_err(Fail::from)?;
        let mut hex = Vec::with_capacity(seed.as_slice().len() * 2);
        for byte in seed.as_slice() {
            hex.extend_from_slice(&[HEX[usize::from(byte >> 4)], HEX[usize::from(byte & 15)]]);
        }
        let mut reply = Reply::new();
        reply
            .put_pair(auth::tag::SET_HEADER, CHAIN_HEADER, &hex)
            .map_err(Fail::from)?;
        reply
            .put(auth::tag::CHAIN_SEED, seed.as_slice())
            .map_err(Fail::from)?;
        Ok(reply)
    }

    /// `hmac-chain`: one message of a held stream, chained to the state core passed.
    async fn frame(&self, h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
        req.with(|bytes| {
            let mut last = None;
            let mut chain = None;
            let mut payload = None;
            for rec in Records::new(bytes) {
                let rec = rec.map_err(|_| Fail::refused(auth::BAD_CREDENTIAL))?;
                match rec.tag {
                    auth::tag::FR_HEAD => {
                        let head = rec
                            .pod::<auth::FrameRec>()
                            .map_err(|_| Fail::refused(auth::BAD_CREDENTIAL))?;
                        last = Some(head.flags & auth::FRAME_LAST != 0);
                    }
                    auth::tag::FR_CHAIN => chain = Some(rec.body),
                    auth::tag::FR_PAYLOAD => payload = Some(rec.body),
                    _ => {}
                }
            }
            let (Some(last), Some(chain), Some(payload)) = (last, chain, payload) else {
                return Err(Fail::refused(auth::BAD_CREDENTIAL));
            };
            if payload.is_empty() != last {
                return Err(Fail::refused(auth::BAD_CREDENTIAL));
            }
            let mut next = Digest::empty();
            h.hmac_parts_into(
                Hash::Sha256,
                &self.key,
                &[chain, payload, &[u8::from(last)]],
                &mut next,
            )
            .map_err(Fail::from)?;
            let mut reply = Reply::new();
            reply
                .put_parts(auth::tag::FR_OUT, &[next.as_slice(), payload])
                .map_err(Fail::from)?;
            reply
                .put(auth::tag::FR_CHAIN_NEXT, next.as_slice())
                .map_err(Fail::from)?;
            Ok(reply)
        })
    }
}

/// Lowercase hex digits, for the seed header.
const HEX: &[u8; 16] = b"0123456789abcdef";

busbar_plugin_sdk::plugin!(Auth, RefAuth, former_names: "ref-auth", name: "reference-auth");
