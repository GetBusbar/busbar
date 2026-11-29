// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Real realtime calls for the placed-call tests (`tests/e2e_realtime_ticket.rs`,
//! `tests/e2e_realtime_media.rs`): the node they boot, the ticket a key's holder mints, the call a
//! browser places with it, and the OpenAI Realtime provider stood up on loopback.
//!
//! The caller is an in-process WebRTC peer ([`Caller`]: one opus audio line and the `oai-events`
//! channel on a loopback UDP socket). It posts its own offer, applies the node's answer and
//! connects (connectivity checks, DTLS, the channel open). Only then can the node dial the
//! provider: the transport holds the dialled leg's opening until the caller's channel is open, so
//! a description that never connects never reaches the provider at all.
//!
//! The provider answers the ticket mint (`POST /v1/realtime/client_secrets`) as a GA provider does
//! ([`realtime_mint_answer`]) and a placed call (`POST /v1/realtime/calls`) as OpenAI does: `201`,
//! `application/sdp`, a `Location` naming the provider's call, and a real description answering the
//! offer busbar dialled with ([`provider_answer`]), so the streaming plane's RV_REMOTE is a
//! description the dialled leg can use. It keeps every request it was sent.

use std::io::Write;
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use busbar_contract::json::{json, JsonContainerTrait as _, JsonValueTrait as _, Value};

use crate::common;
use crate::e2e_support::{
    bearer, post_json, provider_answer, realtime, realtime_mint_answer, realtime_section, send,
    wait_until, Caller, Deployment, Node, Reply, WAIT,
};

/// The path of a placed call (the plane's SDP door, and the provider's own).
pub const CALLS: &str = "/v1/realtime/calls";

/// The path of the ticket mint.
pub const MINT: &str = "/v1/realtime/client_secrets";

/// The data channel an OpenAI Realtime browser client opens.
pub const CHANNEL: &str = "oai-events";

/// The provider is plaintext on loopback: only the plane's own audited acceptance admits that dial
/// (configuration.md, "The plaintext rule"; no loopback exemption). The mint dials it (D9105), so
/// every node here states it.
pub const LOOPBACK: &str =
    "  insecure_transport: { accept: plaintext, reason: \"loopback test provider\" }\n";

/// The SDP door's media listener (`routes.<id>.media.listen`, core route config; the SDP door is the
/// streaming plane's route 2, `POST /v1/realtime/calls`): the IP address, no port, the caller's media
/// arrives on, loopback here. Each media session binds its own UDP port on it.
pub const MEDIA: &str = "  routes:\n    \"2\": { media: { listen: \"127.0.0.1\" } }\n";

/// `deployment` serving realtime calls on `provider`: the streaming plane's section with the
/// provider's plaintext acceptance and the SDP door's media listener; `extra` is appended inside it.
pub fn calls_deployment(deployment: Deployment, provider: &Provider, extra: &str) -> Deployment {
    realtime(deployment, &provider.url(""))
        .section(&realtime_section(&format!("{LOOPBACK}{MEDIA}{extra}")))
}

/// Mint a ticket as the holder of a new key minted from `spec` (its grants and group): the key's
/// token and the ticket.
pub fn mint_ticket_with(node: &Node, spec: &Value) -> (String, String) {
    let key = node.mint(spec);
    (key.token.clone(), mint_ticket_for(node, &key.token))
}

/// One more ticket minted by the holder of `token`.
pub fn mint_ticket_for(node: &Node, token: &str) -> String {
    let minted = post_json(
        node.data,
        MINT,
        token,
        br#"{"session":{"type":"realtime","model":"test-model"}}"#,
    );
    assert_eq!(minted.status, 200, "the mint: {}", minted.text());
    fn find(value: &Value) -> Option<String> {
        if let Some(text) = value.as_str() {
            text.starts_with("ek_").then(|| text.to_owned())
        } else if let Some(items) = value.as_array() {
            items.iter().find_map(find)
        } else {
            value
                .as_object()
                .and_then(|members| members.iter().find_map(|(_, member)| find(member)))
        }
    }
    find(&minted.json()).unwrap_or_else(|| panic!("a mint states its ticket: {}", minted.text()))
}

/// Mint a ticket as a new key's holder: the key's token and the ticket.
pub fn mint_ticket_as(node: &Node, name: &str) -> (String, String) {
    // Key access is deny by default: the mint's ENTITLE asks `streams:test-model`, the grant the
    // key holds under `allowed_streams` (configuration.md).
    mint_ticket_with(
        node,
        &json!({ "name": name, "allowed_streams": ["test-model"] }),
    )
}

/// Place a call with `caller`'s offer as the browser does, presenting `ticket` (none: no
/// credential at all).
pub fn call(node: &Node, ticket: Option<&str>, caller: &Caller) -> Reply {
    let authorization = ticket.map(bearer);
    let mut headers = vec![("Content-Type", "application/sdp")];
    if let Some(authorization) = authorization.as_deref() {
        headers.push(("Authorization", authorization));
    }
    let offer = caller.offer();
    send(node.data, "POST", CALLS, &headers, offer.as_bytes())
}

/// The admitted call `placed` carried through: the caller applies the node's answer and connects,
/// and the node then dials the provider. `dials` is how many placed calls the provider has seen
/// once this one reached it.
pub fn connect(placed: &Reply, caller: &mut Caller, provider: &Provider, dials: usize) {
    caller.answer(&placed.text());
    assert!(
        caller.connect(WAIT),
        "the caller's media never connected to the node (its answer: {} {})",
        placed.status,
        placed.text()
    );
    assert!(
        wait_until(WAIT, || provider.posts(CALLS) >= dials),
        "the connected call never reached the provider: {:?}",
        provider.post_heads(CALLS)
    );
    assert_eq!(
        provider.posts(CALLS),
        dials,
        "the provider is dialled once for one call: {:?}",
        provider.post_heads(CALLS)
    );
}

/// Where the provider says the call it accepted lives: the plane reads the provider's call id
/// (`rtc_...`) from it.
const PROVIDER_CALL: &str = "/v1/realtime/calls/rtc_e2e_provider_call";

/// A realtime provider on loopback that keeps what it was sent.
pub struct Provider {
    pub port: u16,
    #[allow(clippy::type_complexity)] // shape of a one-off test fixture; a named type adds nothing
    received: Arc<Mutex<Vec<(String, Vec<u8>)>>>,
}

impl Provider {
    /// Start answering: a mint with [`realtime_mint_answer`], a placed call with
    /// [`provider_answer`] of the offer it carries.
    pub fn start() -> Provider {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the realtime provider");
        let port = listener.local_addr().expect("its address").port();
        let mint = realtime_mint_answer().to_string();
        let received = Arc::new(Mutex::new(Vec::new()));
        let requests = Arc::clone(&received);
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let (requests, mint) = (Arc::clone(&requests), mint.clone());
                std::thread::spawn(move || {
                    let mut conn = conn;
                    let Some((head, body)) = common::upstream::read_request(&mut conn) else {
                        return;
                    };
                    let line = head.lines().next().unwrap_or("").to_owned();
                    let offer = offer_of(&head, &body);
                    requests.lock().expect("the requests").push((head, body));
                    if line.contains(CALLS) {
                        let answer = provider_answer(&offer);
                        answer_with(
                            &mut conn,
                            201,
                            "application/sdp",
                            Some(PROVIDER_CALL),
                            &answer,
                        );
                    } else {
                        answer_with(&mut conn, 200, "application/json", None, &mint);
                    }
                });
            }
        });
        Provider { port, received }
    }

    pub fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }

    /// How many POSTs arrived whose request line names `path_part`.
    pub fn posts(&self, path_part: &str) -> usize {
        self.post_heads(path_part).len()
    }

    /// The request heads (request line and headers) of every POST whose request line names
    /// `path_part`, in arrival order.
    pub fn post_heads(&self, path_part: &str) -> Vec<String> {
        self.received
            .lock()
            .expect("the requests")
            .iter()
            .filter(|(head, _)| {
                let line = head.lines().next().unwrap_or("");
                line.starts_with("POST ") && line.contains(path_part)
            })
            .map(|(head, _)| head.clone())
            .collect()
    }
}

/// The SDP offer a placed call carries: the `sdp` part of a `multipart/form-data` body (the GA
/// call form the plane sends, its boundary read from the head's `content-type`), or the whole body
/// when it is a bare `application/sdp`.
fn offer_of(head: &str, body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body).into_owned();
    let boundary = head.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        if !name.trim().eq_ignore_ascii_case("content-type") {
            return None;
        }
        let (_, boundary) = value.split_once("boundary=")?;
        Some(boundary.trim().trim_matches('"').to_owned())
    });
    let Some(boundary) = boundary else {
        return text;
    };
    let Some(at) = text.find("name=\"sdp\"") else {
        return text;
    };
    let part = &text[at..];
    let Some(start) = part.find("\r\n\r\n") else {
        return text;
    };
    let sdp = &part[start + 4..];
    let end = sdp.find(&format!("\r\n--{boundary}")).unwrap_or(sdp.len());
    sdp[..end].to_owned()
}

/// One whole answer, then the connection closes.
fn answer_with(
    conn: &mut impl Write,
    status: u16,
    content_type: &str,
    location: Option<&str>,
    body: &str,
) {
    let location = location.map_or_else(String::new, |at| format!("location: {at}\r\n"));
    let _ = write!(
        conn,
        "HTTP/1.1 {status} OK\r\ncontent-type: {content_type}\r\n{location}content-length: {}\r\n\
         connection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = conn.flush();
}
