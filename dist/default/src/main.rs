// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `busbar` binary (rc3): `dist/default/Cargo.toml` compiles this file with `dist/default/build.rs`
//! as its build script, which writes `LINKED` from that manifest's `[package.metadata.busbar.rc3]` table. This
//! source names no plugin.

#![forbid(unsafe_code)]

#[cfg(not(target_env = "msvc"))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[cfg(target_env = "msvc")]
#[global_allocator]
static GLOBAL: std::alloc::System = std::alloc::System;

include!(concat!(env!("OUT_DIR"), "/linked.rs"));

fn main() -> std::process::ExitCode {
    let rest = std::env::args_os().skip(1);
    let args = rest.map(std::ffi::OsString::into_string);
    match args.collect::<Result<Vec<String>, _>>() {
        Ok(args) => busbar::main(LINKED, BUILD, &args),
        Err(arg) => {
            eprintln!("[error] a command-line argument is not valid UTF-8: {arg:?}");
            std::process::ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod dist_tests {
    use busbar_plugin_sdk::ffi::kind;

    /// M1: the one linked store image is admitted through the ABI (stamp judged against the SDK's contract),
    /// describes itself, and opens and closes an instance.
    #[test]
    fn the_linked_store_loads_through_the_abi() {
        let images = busbar::admit_all(super::LINKED).expect("every linked image is admitted");
        let store = images
            .iter()
            .find(|i| i.alias == "store-memory")
            .expect("store-memory is linked");
        assert_eq!(store.kind, busbar_plugin_sdk::ffi::KindCode::Store);
        assert!(
            store.name.contains("store-memory"),
            "stamp name: {}",
            store.name
        );
        let described = store.describe().expect("describe answers OK");
        assert!(!described.is_empty(), "describe wrote its items");
        store
            .open_close::<kind::Store>(b"{}")
            .expect("open and close answer OK");
    }

    #[test]
    fn the_table_names_exactly_the_manifest_rows() {
        let aliases: Vec<&str> = super::LINKED.iter().map(|l| l.alias).collect();
        assert_eq!(
            aliases,
            [
                "store-memory",
                "secret-env",
                "secret-file",
                "transport-http",
                "transport-webrtc",
                "plane-models-door",
                "plane-decisions",
                "plane-tools-door",
                "plane-streams",
                "plane-agents-door",
                "hooks-ranking",
                "hooks-complexity",
                "hooks-guardrails",
                "auth-admin-tokens",
                "auth-header",
                "auth-sigv4",
                "auth-oauth",
                "transport-ws",
                "transport-grpc"
            ]
        );
    }

    /// M3a: the transport that declares the `listen` slot opens through the ABI, and one server session frames a
    /// probe request and its answer (the bytes a socket would carry), with no socket.
    #[test]
    fn the_listen_transport_frames_a_probe_and_its_answer() {
        use busbar_host::kinds::{method_and_target, Conn, Event, Session, Transport, ROLE_SERVER};
        use busbar_plugin_sdk::records::Records;
        let images = busbar::admit_all(super::LINKED).expect("every linked image is admitted");
        let image = busbar_host::carriers::supplier(&images, "listen")
            .expect("one transport serves `listen`");
        let transport = Transport::open(image, "listen").expect("the transport opens");
        let mut out = Vec::new();
        let conn = Conn {
            role: ROLE_SERVER,
            peer: "127.0.0.1:40000",
            local: "127.0.0.1:8080",
            ..Conn::default()
        };
        let (mut session, _) = Session::begin(&transport, &conn, &mut out, &mut |_| {})
            .expect("a server session begins");
        let request = b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
        let mut framed = Vec::new();
        let flow = session
            .ingest(request, &mut out, &mut |event: Event<'_>| {
                if let Event::Head { stream, head, .. } = event {
                    let (method, target) = method_and_target(head);
                    framed.push((stream, format!("{method} {target}")));
                }
            })
            .expect("the request is framed");
        assert_eq!(
            flow.taken,
            request.len(),
            "the session takes the whole request"
        );
        let [(stream, line)] = framed.as_slice() else {
            panic!("one request: {framed:?}");
        };
        assert_eq!(line, "GET /healthz");
        let mut head = busbar_plugin_sdk::records::Reply::new();
        {
            use busbar_plugin_sdk::records::{tag, U32Rec, Writer as _};
            head.put_pod(tag::H_STATUS, &U32Rec { value: 200, _r: 0 })
                .and_then(|()| head.put_pair(tag::PAIR, "content-length", b"2"))
                .expect("fits");
        }
        out.clear();
        let pieces = busbar_plugin_sdk::transport::E_HEAD
            | busbar_plugin_sdk::transport::E_BODY
            | busbar_plugin_sdk::transport::E_END;
        session
            .emit(
                *stream,
                pieces,
                0,
                &[head.as_bytes(), b"ok", &[]],
                &mut out,
                &mut |_| {},
            )
            .expect("the answer is framed");
        let wire = String::from_utf8_lossy(&out);
        assert!(wire.starts_with("HTTP/1.1 200 OK\r\n"), "{wire}");
        assert!(wire.ends_with("\r\n\r\nok"), "{wire}");
        assert!(Records::new(head.as_bytes()).count() == 2);
    }

    /// M3b: the linked plane opens with the benchmark's settings bag, mounts the chat route, answers the harness's
    /// chat call with FORWARD and the member it names, and encodes exchange 0 for that member.
    #[test]
    fn the_plane_forwards_the_benchmark_chat_call_and_encodes_its_upstream() {
        use busbar_host::kinds::Plane;
        use busbar_plugin_sdk::host_side::codec::plane::answer::{decode_answer, Call, Silent};
        use busbar_plugin_sdk::host_side::codec::plane::out::{FactRef, PlaneOut};
        use busbar_plugin_sdk::host_side::codec::plane::usage::Declaration;
        use busbar_plugin_sdk::plane::{self as p, PlaneReq, Target};
        use busbar_plugin_sdk::types::{Bytes, Pair, Slice, Str};
        let images = busbar::admit_all(super::LINKED).expect("every linked image is admitted");
        let image = images
            .iter()
            .find(|i| i.is_plane())
            .expect("the plane is linked");
        let settings = r#"{"models":{"gpt-4o-mini":{"provider":"mock-openai"}}}"#;
        let accept = busbar_host::egress::Accept::default();
        let plane = Plane::open(image, "pools", settings.as_bytes(), None, accept)
            .expect("the plane opens");
        let routes = plane
            .describe()
            .flatten()
            .filter(|r| r.tag == p::tag::D_ROUTE)
            .filter_map(|r| r.pod_tail::<p::RouteRec>().ok())
            .find(|(_, path)| *path == b"/v1/chat/completions".as_slice())
            .map(|(route, _)| route);
        let route = routes.expect("the chat route is mounted");
        let declaration = Declaration::legacy().with_additions(plane.additions());
        let body = br#"{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}],"max_tokens":16}"#;
        let headers = [Pair {
            name: Str::new("content-type"),
            value: Bytes::new(b"application/json"),
        }];
        let req = PlaneReq {
            route: route.route,
            flags: 0,
            auth: p::CALLER_HOLDER,
            _r: 0,
            method: Str::new("POST"),
            path: Str::new("/v1/chat/completions"),
            query: Str::EMPTY,
            headers: Slice::new(&headers),
            identity: Bytes::EMPTY,
            request_id: 1,
            carrier: 0,
            work: Str::EMPTY,
            ticket_record: Bytes::EMPTY,
        };
        let mut buf = Plane::buffer();
        let (session, answer) = plane
            .request(&mut buf, &req, body)
            .expect("request answers");
        let (mut forward, mut member) = (false, String::new());
        decode_answer(
            Call::Request,
            false,
            declaration,
            answer.records(),
            &mut |item| match item {
                PlaneOut::Forward { .. } => forward = true,
                PlaneOut::Want(p::W_MEMBER, FactRef::Text(name)) => name.clone_into(&mut member),
                _ => {}
            },
            &mut Silent,
        )
        .expect("the answer passes the walk");
        assert!(forward, "the chat call is forwarded");
        assert_eq!(member, "gpt-4o-mini");
        let mut session = session.expect("a session");
        let target = Target {
            attempt: 1,
            flags: 0,
            protocol: Str::new("openai"),
            member: Str::new("gpt-4o-mini"),
            base_path: Str::EMPTY,
            upstream: Str::new("catalog-0"),
            provider: Str::new("{}"),
            params: Slice::EMPTY,
            admission: Bytes::EMPTY,
        };
        let answer = Plane::upstream(&mut session, &mut buf, &target).expect("upstream answers");
        let (mut method, mut path, mut sent) = (String::new(), String::new(), 0);
        decode_answer(
            Call::Upstream,
            false,
            declaration,
            answer.records(),
            &mut |item| match item {
                PlaneOut::UpMethod(m) => m.clone_into(&mut method),
                PlaneOut::UpPath(at) => at.clone_into(&mut path),
                PlaneOut::UpBody(b) => sent += b.len(),
                // A same-dialect request goes out as the caller sent it: core sends the body it holds.
                PlaneOut::UpBodyUnchanged => sent += body.len(),
                _ => {}
            },
            &mut Silent,
        )
        .expect("the upstream answer passes the walk");
        assert_eq!(
            (method.as_str(), path.as_str()),
            ("POST", "/v1/chat/completions")
        );
        assert!(sent > 0, "the request body is encoded");
    }

    /// The socket path the root test `thread_per_core_boots_and_serves_healthz` takes: a bound listener served by a
    /// worker answers GET /healthz with 200 over TCP and, the request saying `Connection: close`, then closes the
    /// socket (the root rows read to EOF: an answer whose socket stays open is no answer to them).
    #[test]
    fn a_worker_answers_healthz_over_a_socket() {
        use std::io::{Read as _, Write as _};
        let images = busbar::admit_all(super::LINKED).expect("every linked image is admitted");
        let image = busbar_host::carriers::supplier(&images, "listen").expect("a listen transport");
        let transport = std::sync::Arc::new(
            busbar_host::kinds::Transport::open(image, "listen").expect("the transport opens"),
        );
        let listener = busbar_host::carriers::bind("127.0.0.1:0", transport, 1, None)
            .expect("the listener binds");
        let addr = listener.addr();
        let node = std::sync::Arc::new(busbar_engine::Node::default());
        let running =
            busbar_host::carriers::serve(vec![listener], node).expect("the worker starts");
        let mut tcp = std::net::TcpStream::connect(addr).expect("connect");
        tcp.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .expect("timeout");
        tcp.write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .expect("send");
        let mut answer = Vec::new();
        let read = tcp.read_to_end(&mut answer);
        running.stop();
        let text = String::from_utf8_lossy(&answer);
        assert!(
            read.is_ok() && text.starts_with("HTTP/1.1 200"),
            "{read:?}: {text:?}"
        );
    }
}
