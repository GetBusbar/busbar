// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Which credential goes upstream when the caller brings its own key.

use super::*;

/// Answers one request with `200` and returns the head it was sent.
fn one_request(listener: &TcpListener) -> String {
    let (mut stream, _) = listener.accept().expect("a connection");
    let timeout = Some(Duration::from_secs(5));
    stream.set_read_timeout(timeout).expect("read timeout");
    let mut raw = Vec::new();
    let end = read_request_headers(&mut stream, &mut raw).expect("a whole head");
    let head = String::from_utf8_lossy(&raw[..end]).into_owned();
    let body = content_length_of(&raw[..end]);
    raw.drain(..end + 4);
    assert!(read_exact_more(&mut stream, &mut raw, body), "a whole body");
    let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
    stream.write_all(answer).expect("answered");
    head
}

#[test]
fn a_callers_own_key_is_the_one_credential_sent_upstream() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let upstream = thread::spawn(move || one_request(&listener));
    let node = build_byok_llm_node_with(port, Some("Bearer sk-operator"));
    let mut head = Reply::new();
    head.put_text(g::H_METHOD, "POST").expect("method");
    head.put_text(g::H_PATH, "/v1/messages").expect("path");
    head.put_pair(g::PAIR, llm_plane::POOL_HEADER, b"byok")
        .expect("pool");
    head.put_pair(g::PAIR, "x-upstream-key", b"sk-caller")
        .expect("caller key");
    let req = Request {
        head: head.as_bytes().to_vec(),
        body: br#"{"op":"hi"}"#.to_vec(),
        ..Request::default()
    };
    assert_eq!(serve_once(&node, &req).status, 200);
    let sent = upstream.join().expect("the upstream was reached");
    let keys: Vec<&str> = sent
        .lines()
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _)| name.eq_ignore_ascii_case("authorization"))
        .map(|(_, value)| value.trim())
        .collect();
    assert_eq!(keys, ["sk-caller"], "the caller's, bare as it was carried");
    assert!(!sent.contains("sk-operator"), "{sent}");
}
