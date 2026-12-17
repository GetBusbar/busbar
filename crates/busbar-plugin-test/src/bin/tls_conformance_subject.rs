// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Standalone TLS conformance subject driving `busbar-host`'s production TLS listener and carrier
//! (`busbar_host::tls::server` + `busbar_host::carriers::{Tls, bind, serve}`) directly with an
//! in-process HTTP/1.x responder transport and zero dependency on any external transport plugin.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use busbar_host::carriers::{self, Exchange, Request, Respond, Tls};
use busbar_host::image::{self, Linked};
use busbar_host::kinds::Transport as HostTransport;
use busbar_host::tls::{self, Material};
use busbar_plugin_sdk::fail::{failed, refused, Fail};
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::need::ChainBytes;
use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
use busbar_plugin_sdk::records::{tag as head_tag, Out, Reply, U32Rec, Writer as _};
use busbar_plugin_sdk::transport::{
    self as proto, tag, CloseRec, ConnInfo, StreamHead, WireEnd, WirePart,
};
use busbar_plugin_sdk::types::{Bytes, Slice};
use busbar_plugin_sdk::Transport;

/// Maximum buffered request bytes per connection before closing cleanly.
const MAX_REQ_BYTES: usize = 64 * 1024;
/// Default TLS handshake timeout (`limits.tls_handshake_timeout_secs` = 10 s).
const DEFAULT_HANDSHAKE_SECS: u64 = 10;

/// Minimal in-process HTTP/1.x server transport for TLS protocol conformance probing.
pub struct Http1TlsSubject;

#[derive(Clone, Copy, Debug)]
struct PendingResponse {
    stream: u64,
    http10: bool,
    close: bool,
}

/// Per-connection HTTP/1.x framing state.
pub struct Http1Session {
    buf: Vec<u8>,
    next_stream: u64,
    pending: VecDeque<PendingResponse>,
    closing: bool,
}

impl Open for Http1TlsSubject {
    async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
        Ok(Self)
    }

    fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        Ok(())
    }

    fn describe(d: &mut Describe<'_>) {
        d.methods(proto::M_BEGIN | proto::M_INGEST | proto::M_EMIT | proto::M_OFFER)
            .facts(proto::FB_SERVER)
            .schema(r#"{"type":"object"}"#);
    }
}

fn full<T>(_: T) -> Fail {
    Fail::failed(failed::F_LIMIT)
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedRequest {
    method: String,
    target: String,
    http10: bool,
    close: bool,
    consumed: usize,
}

fn find_head_end(buf: &[u8]) -> Option<(usize, usize)> {
    for (i, w) in buf.windows(4).enumerate() {
        if w == b"\r\n\r\n" {
            return Some((i, i + 4));
        }
    }
    for (i, w) in buf.windows(2).enumerate() {
        if w == b"\n\n" {
            return Some((i, i + 2));
        }
    }
    None
}

fn parse_one_request(buf: &[u8]) -> Option<ParsedRequest> {
    let (head_end, body_start) = find_head_end(buf)?;
    let head = core::str::from_utf8(buf.get(..head_end)?).ok()?;
    let mut lines = head.lines();
    let req_line = lines.next()?.trim_end_matches('\r');
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let target = parts.next().unwrap_or("/").to_owned();
    let version = parts.next().unwrap_or("HTTP/1.1");
    let http10 = version.eq_ignore_ascii_case("HTTP/1.0");
    let mut close = http10;
    let mut content_length: usize = 0;

    for raw_line in lines {
        let line = raw_line.trim_end_matches('\r');
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let val = val.trim();
        if name.eq_ignore_ascii_case("connection") {
            let mut saw_keep_alive = false;
            let mut saw_close = false;
            for tok in val.split(',').map(str::trim) {
                if tok.eq_ignore_ascii_case("close") {
                    saw_close = true;
                } else if tok.eq_ignore_ascii_case("keep-alive") {
                    saw_keep_alive = true;
                }
            }
            if saw_close {
                close = true;
            } else if saw_keep_alive {
                close = false;
            }
        } else if name.eq_ignore_ascii_case("content-length") {
            if let Ok(len) = val.parse::<usize>() {
                content_length = len;
            }
        }
    }

    let consumed = body_start.checked_add(content_length)?;
    if buf.len() < consumed {
        return None;
    }

    Some(ParsedRequest {
        method,
        target,
        http10,
        close,
        consumed,
    })
}

fn format_http_headers(http10: bool, body_len: usize) -> String {
    let proto = if http10 { "HTTP/1.0" } else { "HTTP/1.1" };
    format!(
        "{proto} 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {body_len}\r\nstrict-transport-security: max-age=63072000; includeSubDomains\r\nx-content-type-options: nosniff\r\n\r\n"
    )
}

impl Transport for Http1TlsSubject {
    type Session = Http1Session;

    fn begin(
        &self,
        _h: &Host,
        conn: &ConnInfo<'_>,
        out: &mut Out<'_>,
    ) -> Result<Http1Session, Fail> {
        if conn.role != proto::ROLE_SERVER {
            return Err(Fail::refused_because(
                refused::R_UNSUPPORTED,
                "tls-conformance-http1 serves ROLE_SERVER connections only",
            ));
        }
        out.put_pod(
            tag::SESSION,
            &proto::SessionRec {
                flags: 0,
                stream_window: 0,
                conn_window: 0,
                _r: 0,
            },
        )
        .map_err(full)?;
        Ok(Http1Session {
            buf: Vec::new(),
            next_stream: 0,
            pending: VecDeque::new(),
            closing: false,
        })
    }

    fn ingest(
        &self,
        _h: &Host,
        s: &mut Http1Session,
        bytes: Bytes<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let rx = bytes.get();
        let taken = u32::try_from(rx.len()).unwrap_or(u32::MAX);
        out.put_pod(
            tag::TAKEN,
            &U32Rec {
                value: taken,
                _r: 0,
            },
        )
        .map_err(full)?;
        if rx.is_empty() {
            out.put_pod(
                tag::CLOSE,
                &CloseRec {
                    how: proto::CLOSE_GRACEFUL,
                    _r: 0,
                },
            )
            .map_err(full)?;
            return Ok(());
        }
        if s.closing || s.buf.len().saturating_add(rx.len()) > MAX_REQ_BYTES {
            out.put_pod(
                tag::CLOSE,
                &CloseRec {
                    how: proto::CLOSE_GRACEFUL,
                    _r: 0,
                },
            )
            .map_err(full)?;
            return Ok(());
        }
        s.buf.extend_from_slice(rx);
        while let Some(req) = parse_one_request(&s.buf) {
            s.buf.drain(..req.consumed);
            s.next_stream = s.next_stream.saturating_add(1);
            let stream = s.next_stream;
            s.pending.push_back(PendingResponse {
                stream,
                http10: req.http10,
                close: req.close,
            });
            let mut head = Reply::new();
            head.put_text(head_tag::H_METHOD, &req.method)
                .and_then(|()| head.put_text(head_tag::H_PATH, &req.target))
                .map_err(full)?;
            out.put_pod_tail(
                tag::STREAM_HEAD,
                &StreamHead {
                    stream,
                    flags: proto::SH_END_STREAM,
                    _r: 0,
                },
                head.as_bytes(),
            )
            .map_err(full)?;
            if req.close {
                s.closing = true;
                break;
            }
        }
        Ok(())
    }

    fn emit(
        &self,
        _h: &Host,
        s: &mut Http1Session,
        stream: u64,
        pieces: u32,
        _arg: u32,
        _credit: u64,
        parts: Slice<'_, Bytes<'_>>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let info = if let Some(idx) = s.pending.iter().position(|p| p.stream == stream) {
            s.pending.remove(idx).unwrap_or(PendingResponse {
                stream,
                http10: false,
                close: false,
            })
        } else {
            PendingResponse {
                stream,
                http10: false,
                close: false,
            }
        };
        let slice = parts.get();
        let body: &[u8] = if pieces & proto::E_BODY != 0 {
            let idx = usize::from(pieces & proto::E_HEAD != 0);
            slice.get(idx).copied().map_or(&[], Bytes::get)
        } else {
            &[]
        };

        if pieces & proto::E_HEAD != 0 {
            let headers = format_http_headers(info.http10, body.len());
            out.put_pod_tail(
                tag::WIRE_PART,
                &WirePart {
                    stream,
                    class: proto::WIRE_CONTROL,
                    _r: 0,
                },
                headers.as_bytes(),
            )
            .map_err(full)?;
        }
        if pieces & proto::E_BODY != 0 && !body.is_empty() {
            out.put_pod_tail(
                tag::WIRE_PART,
                &WirePart {
                    stream,
                    class: proto::WIRE_PAYLOAD,
                    _r: 0,
                },
                body,
            )
            .map_err(full)?;
        }
        if pieces & proto::E_END != 0 {
            let how = if info.close {
                proto::END_SHUTDOWN
            } else {
                proto::END_FLUSH
            };
            out.put_pod(
                tag::WIRE_END,
                &WireEnd {
                    stream,
                    how,
                    arg: 0,
                },
            )
            .map_err(full)?;
            if info.close {
                out.put_pod(
                    tag::CLOSE,
                    &CloseRec {
                        how: proto::CLOSE_GRACEFUL,
                        _r: 0,
                    },
                )
                .map_err(full)?;
            }
        }
        Ok(())
    }

    fn offer(&self, _h: &Host, role: u32, out: &mut Out<'_>) -> Result<(), Fail> {
        match role {
            proto::ROLE_SERVER => out.put_text(tag::ALPN, "http/1.1").map_err(full),
            proto::ROLE_CLIENT => Ok(()),
            _ => Err(Fail::refused(refused::R_UNSUPPORTED)),
        }
    }
}

busbar_plugin_sdk::plugin!(Transport, Http1TlsSubject, name: "tls-conformance-http1");

struct OkExchange;

impl Exchange for OkExchange {
    async fn serve<R: Respond>(&self, _request: &Request, out: &mut R) {
        let mut head = Reply::new();
        let _ = head.put_pod(head_tag::H_STATUS, &U32Rec { value: 200, _r: 0 });
        let _ = head.put_pair(head_tag::PAIR, "content-length", b"3");
        let pieces = proto::E_HEAD | proto::E_BODY | proto::E_END;
        if out
            .emit(pieces, 0, &[head.as_bytes(), b"ok\n", &[]])
            .is_err()
        {
            out.cut();
        }
    }
}

struct CliArgs {
    listen: String,
    cert: String,
    key: String,
    client_ca: Option<String>,
    optional: bool,
    handshake_timeout_secs: u64,
    workers: usize,
}

fn parse_args(args: &[String]) -> Result<CliArgs, String> {
    let mut listen: Option<String> = None;
    let mut cert: Option<String> = None;
    let mut key: Option<String> = None;
    let mut client_ca: Option<String> = None;
    let mut optional = false;
    let mut handshake_timeout_secs = DEFAULT_HANDSHAKE_SECS;
    let mut workers = carriers::workers();

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        let next = |idx: &mut usize, name: &str| -> Result<String, String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| format!("missing value for {name}"))
        };
        match flag {
            "--listen" => listen = Some(next(&mut i, "--listen")?),
            "--cert" => cert = Some(next(&mut i, "--cert")?),
            "--key" => key = Some(next(&mut i, "--key")?),
            "--client-ca" => client_ca = Some(next(&mut i, "--client-ca")?),
            "--client-auth" => {
                let mode = next(&mut i, "--client-auth")?;
                match mode.as_str() {
                    "optional" => optional = true,
                    "required" => optional = false,
                    other => {
                        return Err(format!(
                            "invalid --client-auth '{other}' (expected optional or required)"
                        ))
                    }
                }
            }
            "--handshake-timeout-secs" => {
                let raw = next(&mut i, "--handshake-timeout-secs")?;
                handshake_timeout_secs = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --handshake-timeout-secs '{raw}'"))?;
            }
            "--workers" => {
                let raw = next(&mut i, "--workers")?;
                workers = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --workers '{raw}'"))?
                    .max(1);
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
        i += 1;
    }

    Ok(CliArgs {
        listen: listen.ok_or_else(|| "--listen is required".to_owned())?,
        cert: cert.ok_or_else(|| "--cert is required".to_owned())?,
        key: key.ok_or_else(|| "--key is required".to_owned())?,
        client_ca,
        optional,
        handshake_timeout_secs,
        workers,
    })
}

fn open_transport() -> Result<Arc<HostTransport>, String> {
    let img = image::admit(
        Linked {
            alias: "tls-conformance-http1",
            plugin: &PLUGIN,
        },
        1,
    )
    .map_err(|e| format!("admit tls-conformance-http1: {e}"))?;
    let transport = HostTransport::open(&img, "listen")
        .map_err(|e| format!("open tls-conformance-http1: {e}"))?;
    Ok(Arc::new(transport))
}

fn run(args: &[String]) -> Result<(), String> {
    let cli = parse_args(args)?;
    let cert_pem =
        std::fs::read_to_string(&cli.cert).map_err(|e| format!("read cert {}: {e}", cli.cert))?;
    let key_pem = zeroize::Zeroizing::new(
        std::fs::read_to_string(&cli.key).map_err(|e| format!("read key {}: {e}", cli.key))?,
    );
    let ca_pem = cli
        .client_ca
        .as_deref()
        .map(|p| std::fs::read_to_string(p).map(|text| (p, text)))
        .transpose()
        .map_err(|e| format!("read client_ca: {e}"))?;

    let material = Material {
        cert: (cli.cert.as_str(), cert_pem.as_str()),
        key: (cli.key.as_str(), key_pem.as_str()),
        client_ca: ca_pem.as_ref().map(|(src, pem)| (*src, pem.as_str())),
        optional: cli.optional,
    };
    let server_config = tls::server(&material)?;
    let tls_cfg = Tls::new(
        server_config,
        Duration::from_secs(cli.handshake_timeout_secs),
    );
    let transport = open_transport()?;
    let listener = carriers::bind(&cli.listen, transport, cli.workers, Some(tls_cfg))
        .map_err(|e| format!("bind {}: {e}", cli.listen))?;
    let bound = listener.addr();
    let running = carriers::serve(vec![listener], Arc::new(OkExchange))
        .map_err(|e| format!("serve {bound}: {e}"))?;
    eprintln!("busbar-tls-conformance-subject: listening on {bound}");
    let _ = carriers::complete(carriers::wait_signal());
    running.stop();
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("busbar-tls-conformance-subject: {why}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read as _, Write as _};

    #[test]
    fn parses_http10_and_http11_keep_alive_requests() {
        let r10 = parse_one_request(b"GET / HTTP/1.0\r\n\r\n").expect("HTTP/1.0 parses");
        assert!(r10.http10);
        assert!(r10.close);
        assert_eq!(r10.method, "GET");
        assert_eq!(r10.target, "/");

        let r11 = parse_one_request(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .expect("HTTP/1.1 parses");
        assert!(!r11.http10);
        assert!(!r11.close);

        let r11_close =
            parse_one_request(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .expect("HTTP/1.1 close parses");
        assert!(r11_close.close);

        assert_eq!(
            format_http_headers(true, 3).len() + 3,
            164,
            "HTTP/1.0 response length must stay fixed at 164 bytes"
        );
        assert_eq!(
            format_http_headers(false, 3).len() + 3,
            164,
            "HTTP/1.1 response length must stay fixed at 164 bytes"
        );
        assert!(parse_one_request(b"GET / HTTP/1.1\r\nHost: localhost\r\n").is_none());
    }

    #[test]
    fn drives_production_busbar_host_tls_listener_end_to_end() {
        let ck = busbar_contract::crypto::testing::cert::generate_simple_self_signed(vec![
            "localhost".into(),
        ])
        .expect("self-signed test cert");
        let cert_pem = ck.cert.pem();
        let key_pem = ck.signing_key.serialize_pem();
        let server_config = tls::server(&Material {
            cert: ("test-cert", &cert_pem),
            key: ("test-key", &key_pem),
            client_ca: None,
            optional: false,
        })
        .expect("busbar-host tls::server builds config");
        assert!(
            server_config.ticketer.enabled(),
            "ListenerTickets must be active on the conformance subject"
        );
        let tls_cfg = Tls::new(server_config, Duration::from_secs(5));
        let transport = open_transport().expect("transport opens");
        let listener =
            carriers::bind("127.0.0.1:0", transport, 1, Some(tls_cfg)).expect("listener binds");
        let addr = listener.addr();
        let running = carriers::serve(vec![listener], Arc::new(OkExchange)).expect("workers start");

        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(ck.cert.der().clone())
            .expect("add test root cert");
        let verifier = busbar_contract::crypto::tls::server_verifier(Arc::new(roots))
            .expect("server verifier");
        let client_cfg = busbar_contract::crypto::tls::client_config(|b| {
            Ok(b.with_webpki_verifier(verifier).with_no_client_auth())
        })
        .expect("client config");
        let server_name =
            rustls::pki_types::ServerName::try_from("localhost").expect("server name");
        let conn = rustls::ClientConnection::new(client_cfg, server_name).expect("client conn");
        let tcp = std::net::TcpStream::connect(addr).expect("tcp connect");
        tcp.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("read timeout");
        let mut tls_stream = rustls::StreamOwned::new(conn, tcp);
        tls_stream
            .write_all(b"GET / HTTP/1.0\r\n\r\n")
            .expect("write HTTP/1.0 request");
        tls_stream.flush().expect("flush");
        let mut response = Vec::new();
        let _ = tls_stream.read_to_end(&mut response);
        running.stop();

        let text = String::from_utf8_lossy(&response);
        assert!(
            text.starts_with("HTTP/1.0 200 OK\r\n"),
            "unexpected HTTP/1.0 response: {text:?}"
        );
        assert_eq!(
            response.len(),
            164,
            "unexpected HTTP/1.0 response length: {} ({text:?})",
            response.len()
        );
        assert!(
            text.ends_with("\r\n\r\nok\n"),
            "unexpected response body: {text:?}"
        );
    }
}
