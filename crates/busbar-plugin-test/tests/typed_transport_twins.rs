// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The typed transport adapter is the legacy wire, byte for byte: one toy framer written twice, once on the legacy
//! `Open` + `Transport` traits and records (as the rc.2 transports are) and once on `typed`, writing every answer
//! record a transport can (SESSION, WIRE_*, STREAM_*, TAKEN, WAKE_AT, CLOSE, UPGRADE, the datagram answers, ALPN)
//! and reading every input view (ConnInfo, the emit scatter list and its head, datagrams, events). The golden
//! recorder's transcripts of the two images (describe, check, open, every crossing) are equal.

use busbar_plugin_sdk::records::{tag as g, Reply, Writer};
use busbar_plugin_sdk::transport::{self as t, ConnInfo};
use busbar_plugin_sdk::types::{Bytes, Str};
use busbar_plugin_test::golden::{transport as transcript, Step};

const SCHEMA: &str = r#"{"type":"object","maxProperties":0}"#;
const ERRORS: &[u16] = &[7001];

fn opened(settings: &[u8]) -> Result<(), busbar_plugin_sdk::fail::Fail> {
    match settings {
        b"" | b"{}" => Ok(()),
        _ => Err(busbar_plugin_sdk::fail::Fail::refused_because(
            busbar_plugin_sdk::fail::refused::R_CONFIG,
            "takes no settings",
        )),
    }
}

fn refuse(why: &'static str) -> busbar_plugin_sdk::fail::Fail {
    busbar_plugin_sdk::fail::Fail::refused_because(busbar_plugin_sdk::fail::refused::R_INVALID, why)
}

mod legacy {
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{tag as g, Out, Records, Reply, U32Rec, U64Rec, Writer};
    use busbar_plugin_sdk::transport::{self as t, tag, ConnInfo};
    use busbar_plugin_sdk::types::{Bytes, Slice};
    use busbar_plugin_sdk::Transport;

    pub struct Toy;
    impl Open for Toy {
        async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
            config.with(super::opened)?;
            Ok(Toy)
        }
        fn check(_h: &'static Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            super::opened(config)
        }
        fn describe(d: &mut Describe<'_>) {
            d.methods(t::ALL)
                .facts(t::FB_SERVER | t::FB_CLIENT | t::FB_DATAGRAM);
            d.item_text(tag::D_LISTENER_SLOT, "listen");
            d.schema(super::SCHEMA).errors(super::ERRORS);
            d.item_text(tag::D_PROTOCOL, "toy");
            for (scheme, port, flags) in [("toy", 7u32, 0u32), ("toys", 8, t::SCH_TLS)] {
                let mut head = [0u8; 8];
                head[..4].copy_from_slice(&port.to_le_bytes());
                head[4..].copy_from_slice(&flags.to_le_bytes());
                d.item_parts(tag::D_SCHEME, &[&head, scheme.as_bytes()]);
            }
            d.item_text(tag::D_UPGRADE_WORD, "toy");
            d.item(tag::D_MESSAGES, &[]);
            d.item_text(tag::D_OWNED_HEAD, "x-toy");
            d.item(tag::D_IDLE, &[]);
            d.item(tag::D_FLUSH, &[]);
            d.item(tag::D_PACED, &[]);
        }
    }

    fn head_buf() -> Reply {
        let mut h = Reply::new();
        h.put_pod(g::H_STATUS, &U32Rec { value: 200, _r: 0 })
            .unwrap();
        h.put_pair(g::PAIR, "server", b"toy").unwrap();
        h
    }

    impl Transport for Toy {
        type Session = u32;
        fn begin(&self, _h: &Host, conn: &ConnInfo<'_>, out: &mut Out<'_>) -> Result<u32, Fail> {
            if !matches!(
                conn.role,
                t::ROLE_SERVER | t::ROLE_CLIENT | t::ROLE_DATAGRAM
            ) {
                return Err(super::refuse("no such role"));
            }
            let s = t::SessionRec {
                flags: t::S_MULTIPLEX,
                stream_window: 65535,
                conn_window: 1 << 20,
                _r: 0,
            };
            out.put_pod(tag::SESSION, &s)?;
            let hello = t::WirePart {
                stream: 0,
                class: t::WIRE_CONTROL,
                _r: 0,
            };
            out.put_pod_tail(tag::WIRE_PART, &hello, conn.alpn.get().as_bytes())?;
            if !conn.leftover.get().is_empty() {
                out.put_pod_tail(tag::WIRE_PART, &hello, conn.leftover.get())?;
            }
            let flags =
                conn.flags & (t::CONN_UPGRADED | t::CONN_ACCEPT | t::CONN_DIAL | t::CONN_TLS);
            out.put_pod(
                tag::WAKE_AT,
                &t::WakeAt {
                    mono_ns: conn.mono_ns + u64::from(flags),
                },
            )?;
            Ok(conn.peer.get().len() as u32)
        }
        fn ingest(
            &self,
            _h: &Host,
            s: &mut u32,
            bytes: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            let rx = bytes.get();
            if rx.is_empty() {
                out.put_pod(tag::TAKEN, &U32Rec { value: 0, _r: 0 })?;
                return Ok(out.put_pod(
                    tag::CLOSE,
                    &t::CloseRec {
                        how: t::CLOSE_GRACEFUL,
                        _r: 0,
                    },
                )?);
            }
            *s += 1;
            out.put_pod(
                tag::TAKEN,
                &U32Rec {
                    value: rx.len() as u32,
                    _r: 0,
                },
            )?;
            let sh = t::StreamHead {
                stream: 1,
                flags: 0,
                _r: 0,
            };
            out.put_pod_nested(tag::STREAM_HEAD, &sh, |n| {
                n.put_text(g::H_METHOD, "GET")?;
                n.put_text(g::H_PATH, "/x")?;
                n.put_text(g::H_AUTHORITY, "a")?;
                n.put_text(g::H_SCHEME, "http")?;
                n.put_pair(g::PAIR, "k", rx)
            })?;
            out.put_pod_tail(
                tag::STREAM_BODY,
                &t::StreamBody {
                    stream: 1,
                    flags: t::MSG_TEXT | t::MSG_FIN,
                    _r: 0,
                },
                rx,
            )?;
            out.put_pod_nested(tag::STREAM_TRAILERS, &t::StreamFlow { stream: 1 }, |n| {
                n.put_pair(g::PAIR, "t", b"v")
            })?;
            out.put_pod(tag::STREAM_END, &t::StreamFlow { stream: 1 })?;
            let h = head_buf();
            out.put_pod_tail(
                tag::STREAM_HEAD,
                &t::StreamHead {
                    stream: 3,
                    flags: t::SH_END_STREAM,
                    _r: 0,
                },
                h.as_bytes(),
            )?;
            out.put_pod_tail(
                tag::STREAM_TRAILERS,
                &t::StreamFlow { stream: 3 },
                h.as_bytes(),
            )?;
            let mut later = Reply::new();
            later.put_pod(
                tag::STREAM_RESET,
                &t::StreamReset {
                    stream: 5,
                    code: 8,
                    flags: t::RESET_NOT_PROCESSED,
                },
            )?;
            later.put_pod(tag::STREAM_OPENED, &t::StreamFlow { stream: 7 })?;
            later.put_pod(tag::STREAM_FULL, &t::StreamFlow { stream: 7 })?;
            later.put_pod(tag::STREAM_WRITABLE, &t::StreamFlow { stream: 7 })?;
            later.put(tag::STREAM_BUSY, &[])?;
            later.put(tag::NO_NEW_STREAMS, &[])?;
            later.put_text(tag::UPGRADE, "ws")?;
            later.put(tag::LEFTOVER, b"lo")?;
            Ok(out.put_records(&later)?)
        }
        fn emit(
            &self,
            _h: &Host,
            _s: &mut u32,
            stream: u64,
            pieces: u32,
            arg: u32,
            credit: u64,
            parts: Slice<'_, Bytes<'_>>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            let parts = parts.get();
            let ctl = t::WirePart {
                stream,
                class: t::WIRE_CONTROL,
                _r: 0,
            };
            if pieces == t::E_CLOSE {
                return Ok(out.put_pod(
                    tag::CLOSE,
                    &t::CloseRec {
                        how: t::CLOSE_ABORT,
                        _r: 0,
                    },
                )?);
            }
            out.put_pod_tail(tag::WIRE_PART, &ctl, &[arg as u8, credit as u8])?;
            let mut at = 0;
            if pieces & t::E_HEAD != 0 {
                let mut slot = 0;
                for rec in Records::new(parts.first().map_or(&[][..], |p| p.get())) {
                    let rec = rec.map_err(|_| super::refuse("bad head"))?;
                    match rec.tag {
                        g::H_METHOD | g::H_PATH => {
                            let text = rec.text().map_err(|_| super::refuse("bad text"))?;
                            out.put_pod_tail(tag::WIRE_PART, &ctl, text.as_bytes())?;
                        }
                        g::H_STATUS => {
                            let s = rec
                                .pod::<U32Rec>()
                                .map_err(|_| super::refuse("bad status"))?
                                .value;
                            out.put_pod_tail(tag::WIRE_PART, &ctl, &s.to_le_bytes())?;
                        }
                        g::H_BUDGET_NS => {
                            let n = rec
                                .pod::<U64Rec>()
                                .map_err(|_| super::refuse("bad budget"))?
                                .value;
                            out.put_pod_tail(tag::WIRE_PART, &ctl, &n.to_le_bytes())?;
                        }
                        g::PAIR => {
                            let (name, value) =
                                rec.pair().map_err(|_| super::refuse("bad pair"))?;
                            out.put_parts(
                                tag::WIRE_PART,
                                &[
                                    &super::part_fixed(stream, t::WIRE_CONTROL),
                                    name.as_bytes(),
                                    value,
                                ],
                            )?;
                        }
                        g::H_SEALED_PAIR => {
                            let len = u32::from_le_bytes(rec.body[4..8].try_into().unwrap());
                            let sealed = t::WireSealed {
                                stream,
                                slot,
                                offset: 0,
                                len,
                                _r: 0,
                            };
                            out.put_pod(tag::WIRE_SEALED, &sealed)?;
                            slot += 1;
                        }
                        _ => {}
                    }
                }
                at += 1;
            }
            if pieces & t::E_BODY != 0 {
                let body = parts.get(at).map_or(&[][..], |p| p.get());
                out.put_parts(
                    tag::WIRE_PART,
                    &[&super::part_fixed(stream, t::WIRE_PAYLOAD), body, body],
                )?;
            }
            if pieces & t::E_END != 0 {
                out.put_pod(
                    tag::WIRE_END,
                    &t::WireEnd {
                        stream,
                        how: t::END_FLUSH,
                        arg: 0,
                    },
                )?;
            }
            Ok(())
        }
        fn timer(&self, _h: &Host, _s: &mut u32, out: &mut Out<'_>) -> Result<(), Fail> {
            out.put_pod(tag::TAKEN, &U32Rec { value: 0, _r: 0 })?;
            out.put_pod(tag::STREAM_WRITABLE, &t::StreamFlow { stream: 1 })?;
            Ok(out.put_pod(tag::WAKE_AT, &t::WakeAt { mono_ns: 7 })?)
        }
        fn datagram(
            &self,
            _h: &Host,
            _s: &mut u32,
            path: u32,
            flags: u32,
            bytes: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            out.put_pod_tail(tag::SEND_TO, &t::SendTo { path, flags }, bytes.get())?;
            out.put_text(tag::PATH_TARGET, "192.0.2.1:5")?;
            let secure = t::SecureRec {
                path,
                role: t::DTLS_CLIENT,
                alg: t::FP_SHA256,
                digest_len: 32,
            };
            out.put_pod_tail(tag::SECURE, &secure, &[7; 32])?;
            Ok(out.put(tag::RENDEZVOUS, b"v=0")?)
        }
        fn event(
            &self,
            _h: &Host,
            _s: &mut u32,
            ev: u32,
            arg: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            let rec = match Records::new(arg.get()).next_rec() {
                Some(Ok(rec)) => rec,
                Some(Err(e)) => return Err(Fail::from(e)),
                None => return Err(super::refuse("no argument")),
            };
            match ev {
                t::EV_PATH if rec.tag == tag::EVENT_PATH => {
                    let (p, addr) = rec.pod_tail::<t::PathRec>().map_err(Fail::from)?;
                    out.put_pod(
                        tag::PATH_BIND,
                        &t::PathReqRec {
                            path: p.path,
                            from: 0,
                        },
                    )?;
                    out.put_pod(
                        tag::PATH_REBIND,
                        &t::PathReqRec {
                            path: p.path + 1,
                            from: p.path,
                        },
                    )?;
                    out.put(tag::RENDEZVOUS, addr)?;
                }
                t::EV_KEYING if rec.tag == tag::EVENT_KEYING => {
                    let (k, material) = rec.pod_tail::<t::KeyingRec>().map_err(Fail::from)?;
                    out.put_pod(
                        tag::PATH_PROVEN,
                        &t::PathReqRec {
                            path: k.path,
                            from: 0,
                        },
                    )?;
                    out.put_pod_tail(
                        tag::SEND_TO,
                        &t::SendTo {
                            path: k.path,
                            flags: t::DG_SECURED,
                        },
                        material,
                    )?;
                }
                t::EV_RENDEZVOUS if rec.tag == g::TEXT => out.put(tag::RENDEZVOUS, rec.body)?,
                _ => return Err(super::refuse("not this event")),
            }
            Ok(())
        }
        fn offer(&self, _h: &Host, role: u32, out: &mut Out<'_>) -> Result<(), Fail> {
            match role {
                t::ROLE_SERVER => {
                    out.put_text(tag::ALPN, "h2")?;
                    out.put_text(tag::ALPN, "http/1.1")?;
                }
                t::ROLE_CLIENT => {
                    out.put_text(tag::ALPN, "h2")?;
                    out.put_pair(g::PAIR, "accept", b"*/*")?;
                }
                _ => return Err(Fail::unsupported()),
            }
            Ok(())
        }
    }
    busbar_plugin_sdk::plugin!(Transport, Toy, name: "twin");
}

fn part_fixed(stream: u64, class: u32) -> [u8; 16] {
    let mut fixed = [0u8; 16];
    fixed[..8].copy_from_slice(&stream.to_le_bytes());
    fixed[8..12].copy_from_slice(&class.to_le_bytes());
    fixed
}

mod typed {
    use busbar_plugin_sdk::typed::transport::{
        close, end, msg, path, piece, scheme, Backlog, Conn, Declare, Emit, Event, Head, HeadBuf,
        HeadWrite, Methods, Name, Role, Sides, Sink, Transport, Wire,
    };
    use busbar_plugin_sdk::typed::{Ctx, Fail, Plugin};

    pub struct Toy;
    impl Plugin for Toy {
        const SCHEMA: &'static str = super::SCHEMA;
        fn open(_cx: Ctx<'static>, settings: &[u8]) -> Result<Self, Fail> {
            super::opened(settings).map(|()| Toy)
        }
    }

    fn head_buf() -> HeadBuf {
        let mut h = HeadBuf::new();
        h.status(200).unwrap();
        h.pair("server", b"toy").unwrap();
        h
    }

    impl Transport for Toy {
        type Session = u32;
        fn declare(d: &mut Declare<'_, '_>) {
            let all = Methods::BEGIN | Methods::INGEST | Methods::EMIT | Methods::TIMER;
            d.methods(all | Methods::DATAGRAM | Methods::EVENT | Methods::OFFER)
                .sides(Sides::SERVER | Sides::CLIENT | Sides::DATAGRAM)
                .listener_slot("listen")
                .schema(super::SCHEMA)
                .errors(super::ERRORS)
                .protocol("toy")
                .scheme("toy", 7, 0)
                .scheme("toys", 8, scheme::TLS)
                .upgrade_word("toy")
                .messages()
                .owned_head("x-toy")
                .idle()
                .flush()
                .paced();
        }
        fn begin(
            &self,
            _cx: Ctx<'_>,
            conn: &Conn<'_>,
            out: &mut Wire<'_, '_>,
        ) -> Result<u32, Fail> {
            if matches!(conn.role(), Role::Other(_)) {
                return Err(super::refuse("no such role"));
            }
            out.session(true, 65535, 1 << 20)?;
            out.part(0, end::CONTROL, conn.alpn().as_bytes())?;
            if !conn.leftover().is_empty() {
                out.part(0, end::CONTROL, conn.leftover())?;
            }
            let flags = u64::from(conn.upgraded()) * 4
                + u64::from(conn.accepts())
                + u64::from(conn.dials()) * 2
                + u64::from(conn.tls()) * 8;
            out.wake_at(conn.mono_ns() + flags)?;
            Ok(conn.peer().len() as u32)
        }
        fn ingest(
            &self,
            _cx: Ctx<'_>,
            s: &mut u32,
            rx: &[u8],
            out: &mut Wire<'_, '_>,
        ) -> Result<(), Fail> {
            if rx.is_empty() {
                out.taken(0)?;
                return Ok(out.close(close::GRACEFUL)?);
            }
            *s += 1;
            out.taken(rx.len() as u32)?;
            out.head_with(1, false, |h| {
                h.method("GET")?;
                h.path("/x")?;
                h.authority("a")?;
                h.scheme("http")?;
                h.pair("k", rx)
            })?;
            out.body(1, msg::TEXT | msg::FIN, rx)?;
            out.trailers_with(1, |h| h.pair("t", b"v"))?;
            out.stream_end(1)?;
            let h = head_buf();
            out.head(3, true, &h)?;
            out.trailers(3, &h)?;
            let mut later = Backlog::new();
            later.reset(5, 8, end::NOT_PROCESSED)?;
            later.opened(7)?;
            later.full(7)?;
            later.writable(7)?;
            later.busy()?;
            later.no_new_streams()?;
            later.upgrade("ws")?;
            later.leftover(b"lo")?;
            Ok(out.append(&later)?)
        }
        fn emit(
            &self,
            _cx: Ctx<'_>,
            _s: &mut u32,
            e: &Emit<'_>,
            out: &mut Wire<'_, '_>,
        ) -> Result<(), Fail> {
            let stream = e.stream;
            if e.pieces == piece::CLOSE {
                return Ok(out.close(close::ABORT)?);
            }
            out.part(stream, end::CONTROL, &[e.arg as u8, e.credit as u8])?;
            let (lent, _) = e.lend::<4>();
            let mut at = 0;
            if e.pieces & piece::HEAD != 0 {
                let mut slot = 0;
                for f in Head::of(lent[0]).fields() {
                    let f = f.map_err(|_| super::refuse("bad head"))?;
                    match f.name {
                        Name::Method | Name::Path => {
                            let text = f.value.text().map_err(|_| super::refuse("bad text"))?;
                            out.part(stream, end::CONTROL, text.as_bytes())?;
                        }
                        Name::Status => {
                            let s = f.value.status().map_err(|_| super::refuse("bad status"))?;
                            out.part(stream, end::CONTROL, &s.to_le_bytes())?;
                        }
                        Name::BudgetNs => {
                            let n = f.value.number().map_err(|_| super::refuse("bad budget"))?;
                            out.part(stream, end::CONTROL, &n.to_le_bytes())?;
                        }
                        Name::Pair => {
                            let (name, value) =
                                f.value.pair().map_err(|_| super::refuse("bad pair"))?;
                            out.parts(stream, end::CONTROL, &[name.as_bytes(), value])?;
                        }
                        Name::SealedPair => {
                            let len = f.value.sealed().map_or(0, |(_, len)| len);
                            out.sealed(stream, slot, 0, len)?;
                            slot += 1;
                        }
                        _ => {}
                    }
                }
                at += 1;
            }
            if e.pieces & piece::BODY != 0 {
                let body = e.parts().get(at);
                out.parts(stream, end::PAYLOAD, &[body, body])?;
            }
            if e.pieces & piece::END != 0 {
                out.end(stream, end::FLUSH, 0)?;
            }
            Ok(())
        }
        fn timer(&self, _cx: Ctx<'_>, _s: &mut u32, out: &mut Wire<'_, '_>) -> Result<(), Fail> {
            out.taken(0)?;
            out.writable(1)?;
            Ok(out.wake_at(7)?)
        }
        fn datagram(
            &self,
            _cx: Ctx<'_>,
            _s: &mut u32,
            p: u32,
            flags: u32,
            dg: &[u8],
            out: &mut Wire<'_, '_>,
        ) -> Result<(), Fail> {
            out.send_to(p, flags, dg)?;
            out.path_target("192.0.2.1:5")?;
            out.secure(p, path::DTLS_CLIENT, path::FP_SHA256, &[7; 32])?;
            Ok(out.rendezvous(b"v=0")?)
        }
        fn event(
            &self,
            _cx: Ctx<'_>,
            _s: &mut u32,
            ev: Result<Event<'_>, Fail>,
            out: &mut Wire<'_, '_>,
        ) -> Result<(), Fail> {
            match ev? {
                Event::Path { path: p, addr, .. } => {
                    out.path_bind(p)?;
                    out.path_rebind(p + 1, p)?;
                    out.rendezvous(addr)?;
                }
                Event::Keying {
                    path: p, material, ..
                } => {
                    out.path_proven(p)?;
                    out.send_to(p, path::SECURED, material)?;
                }
                Event::Rendezvous(text) => out.rendezvous(text)?,
                Event::Empty => return Err(super::refuse("no argument")),
                Event::Other => return Err(super::refuse("not this event")),
            }
            Ok(())
        }
        fn offer(&self, _cx: Ctx<'_>, role: Role, out: &mut Wire<'_, '_>) -> Result<(), Fail> {
            match role {
                Role::Server => {
                    out.alpn("h2")?;
                    out.alpn("http/1.1")?;
                }
                Role::Client => {
                    out.alpn("h2")?;
                    out.line("accept", b"*/*")?;
                }
                _ => return Err(Fail::unsupported()),
            }
            Ok(())
        }
    }
    busbar_plugin_sdk::typed_plugin!(Transport, Toy, name: "twin");
}

fn conn(role: u32, flags: u32, leftover: &'static [u8]) -> ConnInfo<'static> {
    ConnInfo {
        role,
        flags,
        alpn: Str::new("h2"),
        sni: Str::new("example.test"),
        peer: Str::new("192.0.2.9:443"),
        local: Str::new("192.0.2.1:8443"),
        tls_peer_cert: Bytes::EMPTY,
        leftover: Bytes::new(leftover),
        head: Bytes::EMPTY,
        local_fingerprint: Str::EMPTY,
        mono_ns: 1_000,
    }
}

/// A head as core writes one for a ROLE_CLIENT emit: method, path, a pair, a sealed pair, the budget; and a 200.
fn client_head() -> Vec<u8> {
    let mut h = Reply::new();
    h.put_text(g::H_METHOD, "POST").unwrap();
    h.put_text(g::H_PATH, "/v1").unwrap();
    h.put_pair(g::PAIR, "x-a", b"1").unwrap();
    h.put_parts(
        g::H_SEALED_PAIR,
        &[&5u32.to_le_bytes(), &9u32.to_le_bytes(), b"token"],
    )
    .unwrap();
    h.put_pod(
        g::H_BUDGET_NS,
        &busbar_plugin_sdk::records::U64Rec { value: 77 },
    )
    .unwrap();
    h.put_pod(
        g::H_STATUS,
        &busbar_plugin_sdk::records::U32Rec { value: 200, _r: 0 },
    )
    .unwrap();
    h.as_bytes().to_vec()
}

fn event_arg(tag: u16, fixed: [u32; 2], tail: &[u8]) -> Vec<u8> {
    let mut r = Reply::new();
    r.put_parts(
        tag,
        &[&fixed[0].to_ne_bytes(), &fixed[1].to_ne_bytes(), tail],
    )
    .unwrap();
    r.as_bytes().to_vec()
}

fn script(run: impl Fn(&[Step<'_>]) -> String) -> String {
    let head = client_head();
    let path = event_arg(t::tag::EVENT_PATH, [3, t::PATH_NEW], b"192.0.2.1:5");
    let keying = event_arg(t::tag::EVENT_KEYING, [3, 1], b"keys");
    let mut text = Reply::new();
    text.put_text(g::TEXT, "v=0 far").unwrap();
    let steps = [
        Step::Offer(t::ROLE_SERVER),
        Step::Offer(t::ROLE_CLIENT),
        Step::Offer(9),
        Step::Begin(conn(t::ROLE_SERVER, 0, b"")),
        Step::Ingest(b"GET / HTTP/1.1\r\n\r\n"),
        Step::Emit {
            stream: 1,
            pieces: t::E_HEAD | t::E_BODY | t::E_END,
            arg: 0,
            credit: 0,
            parts: &[&head, b"body", b""],
        },
        Step::Emit {
            stream: 1,
            pieces: t::E_BODY,
            arg: t::MSG_TEXT,
            credit: 9,
            parts: &[b"more"],
        },
        Step::Timer,
        Step::Ingest(b""),
        Step::Emit {
            stream: 0,
            pieces: t::E_CLOSE,
            arg: t::CR_DRAIN,
            credit: 0,
            parts: &[],
        },
        Step::Drop,
        Step::Begin(conn(t::ROLE_SERVER, t::CONN_TLS, b"")),
        Step::Begin(conn(
            t::ROLE_CLIENT,
            t::CONN_UPGRADED | t::CONN_TLS,
            b"left",
        )),
        Step::Begin(conn(t::ROLE_DATAGRAM, t::CONN_DIAL, b"")),
        Step::Datagram {
            path: 3,
            flags: t::DG_SECURED,
            bytes: b"dg",
        },
        Step::Event {
            ev: t::EV_PATH,
            arg: &path,
        },
        Step::Event {
            ev: t::EV_KEYING,
            arg: &keying,
        },
        Step::Event {
            ev: t::EV_RENDEZVOUS,
            arg: text.as_bytes(),
        },
        Step::Event {
            ev: t::EV_RENDEZVOUS,
            arg: &[],
        },
        Step::Event {
            ev: t::EV_PATH,
            arg: text.as_bytes(),
        },
        Step::Event {
            ev: t::EV_KEYING,
            arg: &[1, 2, 3],
        },
        Step::Begin(conn(9, 0, b"")),
    ];
    run(&steps)
}

#[test]
fn the_typed_transport_is_the_legacy_wire() {
    let legacy = script(|s| transcript(&legacy::PLUGIN, b"{}", s));
    let typed = script(|s| transcript(&typed::PLUGIN, b"{}", s));
    assert!(legacy.lines().count() > 20, "the script ran:\n{legacy}");
    assert_eq!(typed, legacy);
}

#[test]
fn a_refused_open_is_the_legacy_wire() {
    let legacy = transcript(&legacy::PLUGIN, br#"{"x":1}"#, &[]);
    let typed = transcript(&typed::PLUGIN, br#"{"x":1}"#, &[]);
    assert_eq!(typed, legacy);
}
