// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SOAK (CHAT-8K-CAP): a long run of priced chat calls on one kept-alive connection is served
//! whole, settles every call exactly once, and leaves the node's memory flat.
//!
//! Every finished request keeps its process admission until its money custody settles. When
//! settlement costs more than serving, the custody backlog grows with every call; at about 8,160
//! finished-but-unsettled calls (the data listeners' share of `max_inbound_concurrent`, 8192) every
//! new call was refused 503 "The gateway is at capacity", and each unsettled call held about 60 KB.
//! v1.5.5 serves every one of these calls at a flat 147 MiB.
//!
//! The real binary, a priced model behind a kept-alive scripted upstream, one kept-alive client:
//! [`CALLS`] sequential `POST /v1/chat/completions` under one minted key, each answer read whole
//! before the next call. Every answer is 200. The key's filed usage reaches exactly [`CALLS`]
//! requests at exactly [`CALLS`] times the call's price (each unit recorded once). And the node's
//! resident memory (`VmRSS` of `/proc/<pid>/status`) after the last call exceeds its reading after
//! call [`WARM`] by less than [`FLAT_BOUND`]: the calls between them retain under 210 bytes each,
//! where the backlog retained about 60 KB each.
//!
//! A soak-job test only: it is built in the release profile alone (the soak job's
//! `cargo nextest run --release`), the profile the shipped binary is; a debug test build (root
//! tests) leaves it out, where 50,000 debug calls run far past the per-test time limit.

#![cfg(not(debug_assertions))]
#![cfg(target_os = "linux")]
#![cfg(all(
    linked_section_pools,
    linked_section_tools,
    linked_section_agents,
    linked_section_decisions,
    linked_section_streams
))]

use crate::common;
use crate::e2e_support;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

use busbar_contract::json::{json, JsonContainerTrait as _, JsonValueTrait as _, Value};
use e2e_support::{bearer, chat_answer, dechunk, Deployment, WAIT};

/// The calls of the run (CHAT-8K-CAP: at least 50,000, six times the old refusal point).
const CALLS: usize = 50_000;
/// The call after which memory is first read: past the node's warm-up (pools, caches, the
/// allocator's arenas), and above the old refusal point's first readings.
const WARM: usize = 10_000;
/// The flat-memory bound (card SPEED-USAGECUST's number, owner to review): the growth of the
/// node's resident memory over the last 40,000 calls, under 210 bytes a call.
const FLAT_BOUND: u64 = 8 * 1024 * 1024;
/// The model the calls name, the only lane the rate card prices.
const MODEL: &str = "soak-model";
/// The rate card's per-token prices, in micro-units.
const INPUT_UTOK: u128 = 2000;
const OUTPUT_UTOK: u128 = 8000;
/// What the scripted upstream reports for every call.
const PROMPT_TOKENS: u64 = 7;
const COMPLETION_TOKENS: u64 = 3;

/// The `pools:` block: the model on the scripted upstream, its lane priced per token with every
/// declared class priced (`common::llm_card`), no flat fee.
fn pools() -> String {
    format!(
        "pools:\n  models:\n    {MODEL}:\n      provider: mock\n  \
         insecure_transport: {{ accept: plaintext, reason: \"loopback scripted upstream\" }}\n  \
         rate_card:\n{}  fees: {{ per_request: 0 }}\n",
        common::llm_card::lane(MODEL, INPUT_UTOK, OUTPUT_UTOK)
    )
}

/// A far end that keeps every connection and answers each request on it with `answer`.
fn kept_alive_upstream(answer: &Value) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind the upstream");
    let port = listener.local_addr().expect("its address").port();
    let body = answer.to_string();
    std::thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let body = body.clone();
            std::thread::spawn(move || {
                let mut conn = conn;
                while common::upstream::read_request(&mut conn).is_some() {
                    let answered = write!(
                        conn,
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                         content-length: {}\r\n\r\n{body}",
                        body.len()
                    )
                    .and_then(|()| conn.flush());
                    if answered.is_err() {
                        return;
                    }
                }
            });
        }
    });
    port
}

/// One answer on a kept-alive connection: its status and its body, framed by its
/// `content-length` or its chunks.
fn answer(conn: &mut TcpStream) -> (u16, Vec<u8>) {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let split = loop {
        if let Some(at) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
            break at;
        }
        let n = conn.read(&mut chunk).expect("read the answer head");
        assert!(n > 0, "the node closed the connection mid-run");
        raw.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or_else(|| panic!("the answer has a status line: {head}"));
    let field = |name: &str| {
        head.lines().skip(1).find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim()
                .eq_ignore_ascii_case(name)
                .then(|| value.trim().to_owned())
        })
    };
    let mut body = raw[split + 4..].to_vec();
    if let Some(len) = field("content-length").and_then(|len| len.parse::<usize>().ok()) {
        while body.len() < len {
            let n = conn.read(&mut chunk).expect("read the answer body");
            assert!(n > 0, "the node closed the connection mid-answer");
            body.extend_from_slice(&chunk[..n]);
        }
        return (status, body);
    }
    assert!(
        field("transfer-encoding").is_some_and(|value| value.eq_ignore_ascii_case("chunked")),
        "a kept-alive answer states its length or its chunks: {head}"
    );
    while !body.ends_with(b"0\r\n\r\n") {
        let n = conn.read(&mut chunk).expect("read the answer chunks");
        assert!(n > 0, "the node closed the connection mid-answer");
        body.extend_from_slice(&chunk[..n]);
    }
    let body = dechunk(&body).unwrap_or_else(|why| panic!("a chunked answer is whole: {why}"));
    (status, body)
}

/// The node's resident memory, in bytes (`VmRSS` of `/proc/<pid>/status`).
fn resident(pid: u32) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).expect("the node's status");
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))
        .and_then(|value| value.trim().strip_suffix("kB"))
        .and_then(|kib| kib.trim().parse::<u64>().ok())
        .map(|kib| kib * 1024)
        .expect("VmRSS in kB")
}

/// A decimal integer written as a JSON number or as a string.
fn exact(value: &Value) -> Option<u128> {
    value
        .as_u64()
        .map(u128::from)
        .or_else(|| value.as_str().and_then(|s| s.parse().ok()))
}

#[test]
fn e2e_chat_soak_every_call_is_served_settled_once_and_memory_stays_flat() {
    let upstream = kept_alive_upstream(&chat_answer(PROMPT_TOKENS, COMPLETION_TOKENS));
    let node = Deployment::new("chat-soak")
        .keyless_provider("mock", "openai", &format!("http://127.0.0.1:{upstream}"))
        .section(&pools())
        .boot();
    // Key access is deny by default: the key is granted every pool.
    let key = node.mint(&json!({ "name": "chat-soak", "allowed_pools": ["*"] }));
    let chat =
        json!({ "model": MODEL, "messages": [{ "role": "user", "content": "hi" }] }).to_string();
    let request = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: {auth}\r\n\
         Content-Type: application/json\r\nContent-Length: {len}\r\n\r\n{chat}",
        port = node.data,
        auth = bearer(&key.token),
        len = chat.len()
    );
    let mut conn = TcpStream::connect(("127.0.0.1", node.data)).expect("connect to the node");
    conn.set_nodelay(true).expect("the client's TCP_NODELAY");
    conn.set_read_timeout(Some(Duration::from_secs(30)))
        .expect("a read timeout");

    let started = Instant::now();
    let mut warm = 0;
    for call in 1..=CALLS {
        conn.write_all(request.as_bytes()).expect("send the call");
        let (status, body) = answer(&mut conn);
        assert_eq!(
            status,
            200,
            "call {call} of {CALLS} is served (after {:?}): {}",
            started.elapsed(),
            String::from_utf8_lossy(&body)
        );
        if call == WARM {
            warm = resident(node.pid());
            let _ = writeln!(
                std::io::stderr(),
                "e2e_chat_soak: {WARM} calls in {:?}; VmRSS {warm} B",
                started.elapsed()
            );
        }
    }
    let last = resident(node.pid());
    let _ = writeln!(
        std::io::stderr(),
        "e2e_chat_soak: {CALLS} calls in {:?}; VmRSS after call {WARM} {warm} B, after call \
         {CALLS} {last} B",
        started.elapsed()
    );
    assert!(
        last < warm + FLAT_BOUND,
        "the node's memory grew by {} B over the last {} calls, not under {FLAT_BOUND} B",
        last.saturating_sub(warm),
        CALLS - WARM
    );

    // Every call is filed exactly once at the rate card's exact price.
    let per_call =
        u128::from(PROMPT_TOKENS) * INPUT_UTOK + u128::from(COMPLETION_TOKENS) * OUTPUT_UTOK;
    let deadline = Instant::now() + WAIT;
    loop {
        let reply = node.operator("GET", "/api/v1/admin/usage", None);
        assert_eq!(reply.status, 200, "the usage read: {}", reply.text());
        let usage = reply.json();
        let row = usage["by_key"]
            .as_array()
            .and_then(|rows| rows.iter().find(|row| row["id"] == key.id.as_str()));
        let filed = row.and_then(|row| exact(&row["requests"]));
        if filed == Some(CALLS as u128) {
            assert_eq!(
                row.and_then(|row| exact(&row["spend_micros"])),
                Some(per_call * CALLS as u128),
                "the key's spend is every call at the exact price, once: {usage}"
            );
            break;
        }
        assert!(
            filed.is_none_or(|filed| filed < CALLS as u128),
            "the key was filed more calls than it made: {usage}"
        );
        assert!(
            Instant::now() < deadline,
            "the engine never filed all {CALLS} calls for the key (filed {filed:?})"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}
