// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Which credential goes upstream when the caller brings its own key, and how a walk goes on after
//! an answer or a refusal.

use super::*;

/// Reads one whole request and returns its head.
fn read_one(stream: &mut TcpStream) -> String {
    let timeout = Some(Duration::from_secs(5));
    stream.set_read_timeout(timeout).expect("read timeout");
    let mut raw = Vec::new();
    let end = read_request_headers(stream, &mut raw).expect("a whole head");
    let head = String::from_utf8_lossy(&raw[..end]).into_owned();
    let body = content_length_of(&raw[..end]);
    raw.drain(..end + 4);
    assert!(read_exact_more(stream, &mut raw, body), "a whole body");
    head
}

/// Answers one request with `200` and returns the head it was sent.
fn one_request(listener: &TcpListener) -> String {
    let (mut stream, _) = listener.accept().expect("a connection");
    let head = read_one(&mut stream);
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

#[test]
fn a_follow_up_opened_after_the_walks_bound_is_still_served() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let upstream = thread::spawn(move || {
        let (mut first, _) = listener.accept().expect("the first exchange");
        read_one(&mut first);
        let head = b"HTTP/1.1 200 OK\r\nx-test-open-followup: 1\r\nContent-Length: 5\r\n\
                     Connection: close\r\n\r\n";
        first.write_all(head).expect("its head, at once");
        // The bound is stated in whole seconds: the body has to outlast the shortest one.
        thread::sleep(Duration::from_millis(1200));
        first.write_all(b"first").expect("its body");
        drop(first);
        let (mut second, _) = listener.accept().expect("the follow-up");
        read_one(&mut second);
        let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nsecond";
        second.write_all(answer).expect("answered");
    });
    let fallback = ok_fallback();
    let bound = "    failover: { timeout_secs: 1 }\n";
    let node = build_llm_node_with(port, fallback.port, None, open_http_transport(), bound);
    let out = serve_once(
        &node,
        &post_request("/v1/messages", "two_member", br#"{"op":"two"}"#),
    );
    assert_eq!(
        out.status, 200,
        "a member that has answered is past the bound"
    );
    assert_eq!(out.body, b"second");
    assert_eq!(fallback.hits(), 0);
    upstream.join().expect("both exchanges were read");
}

#[test]
fn a_member_that_refused_is_not_asked_again_in_the_fallback_pool() {
    let refusal = Action::Respond {
        status: 400,
        retry_after: None,
        body: b"{}".to_vec(),
        keep_alive: false,
    };
    let primary = MockServer::start(Vec::new(), refusal);
    let fallback = ok_fallback();
    // Both pools hold the primary member; the second one leads with it.
    let solo = "  solo:\n    members:\n      - { model: m-primary }\n    \
                on_exhausted:\n      fallback_pool: two_member\n";
    let node = build_llm_node_with(
        primary.port,
        fallback.port,
        None,
        open_http_transport(),
        solo,
    );
    let out = serve_once(
        &node,
        &post_request("/v1/messages", "solo", br#"{"op":"long"}"#),
    );
    assert_eq!(out.status, 200);
    assert_eq!(out.body, b"from-fallback");
    assert_eq!(fallback.hits(), 1);
    assert_eq!(primary.hits(), 1, "one refusal is enough");
}
