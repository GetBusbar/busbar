// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Loopback fixture for one upstream interop case. Both connections use the admitted
//! transport image, and the relay forwards records without decoding their payloads.
use std::collections::VecDeque;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::time::Duration;

use busbar_plugin_sdk::transport as tp;
use busbar_plugin_test::{fake_needs::FakeNeeds, suites::harness::Harness};
use busbar_ports::transport::{ConnIn, EmitParts, TransportOut, TransportPort, TransportSession};

enum Piece {
    Head(Vec<u8>, bool),
    Body(Vec<u8>),
    Trailers(Vec<u8>),
    End,
    Reset(u32),
}

impl Piece {
    fn emit(&self) -> (u32, u32, EmitParts<'_>) {
        let mut parts = EmitParts::default();
        let (kind, arg) = match self {
            Self::Head(bytes, end) => {
                parts.head = Some(bytes);
                (tp::E_HEAD, if *end { tp::SH_END_STREAM } else { 0 })
            }
            Self::Body(bytes) => {
                parts.body = Some(bytes);
                (tp::E_BODY, 0)
            }
            Self::Trailers(bytes) => {
                parts.trailers = Some(bytes);
                (tp::E_TRAILERS, 0)
            }
            Self::End => {
                parts.end = Some(&[]);
                (tp::E_END, 0)
            }
            Self::Reset(code) => (tp::E_RESET, *code),
        };
        (kind, arg, parts)
    }
}

#[derive(Default)]
struct Output {
    wire: Vec<u8>,
    pieces: VecDeque<Piece>,
    stream: Option<u64>,
    full: bool,
    closed: bool,
    unexpected: bool,
    taken: usize,
}

impl Output {
    fn note(&mut self, out: TransportOut<'_>) {
        match out {
            TransportOut::WirePart { bytes, .. } => self.wire.extend_from_slice(bytes),
            TransportOut::StreamOpened(stream) => self.stream = Some(stream),
            TransportOut::StreamHead {
                stream,
                end_stream,
                head,
            } => {
                self.stream = Some(stream);
                self.pieces
                    .push_back(Piece::Head(head.rest().to_vec(), end_stream));
            }
            TransportOut::SlabHead {
                stream,
                end_stream,
                slab,
            } => {
                let mut reply = busbar_plugin_sdk::records::Reply::new();
                if busbar_plugin_sdk::slab::encode_slab_head(slab, &mut reply).is_ok() {
                    self.stream = Some(stream);
                    self.pieces
                        .push_back(Piece::Head(reply.as_bytes().to_vec(), end_stream));
                } else {
                    self.unexpected = true;
                }
            }
            TransportOut::StreamBody {
                bytes, flags: 0, ..
            } => {
                self.pieces.push_back(Piece::Body(bytes.to_vec()));
            }
            TransportOut::StreamTrailers { pairs, .. } => {
                self.pieces
                    .push_back(Piece::Trailers(pairs.rest().to_vec()));
            }
            TransportOut::StreamEnd(_) => self.pieces.push_back(Piece::End),
            TransportOut::StreamReset { code, .. } => self.pieces.push_back(Piece::Reset(code)),
            TransportOut::StreamFull(_) => self.full = true,
            TransportOut::Close { .. } => self.closed = true,
            TransportOut::Taken(n) => self.taken = n as usize,
            TransportOut::StreamWritable(_)
            | TransportOut::Session { .. }
            | TransportOut::NoNewStreams
            | TransportOut::WireEnd { .. }
            | TransportOut::WakeAt(_) => {}
            _ => self.unexpected = true,
        }
    }
}

struct Leg {
    socket: TcpStream,
    session: TransportSession,
    stream: u64,
    closed: bool,
    input: Vec<u8>,
    pending: VecDeque<Piece>,
}

impl Leg {
    fn start(socket: TcpStream, port: &dyn TransportPort, role: u32) -> Result<Self, String> {
        socket
            .set_read_timeout(Some(Duration::from_millis(2)))
            .map_err(io)?;
        socket
            .set_write_timeout(Some(Duration::from_secs(2)))
            .map_err(io)?;
        socket.set_nodelay(true).map_err(io)?;
        let peer = socket.peer_addr().map_err(io)?.to_string();
        let local = socket.local_addr().map_err(io)?.to_string();
        let mut out = Output::default();
        let session = port
            .begin(
                &ConnIn {
                    role,
                    flags: 0,
                    alpn: "",
                    sni: "",
                    peer: &peer,
                    local: &local,
                    tls_peer_cert: &[],
                    leftover: &[],
                    head: &[],
                    local_fingerprint: "",
                    mono_ns: 0,
                },
                &mut |item| out.note(item),
            )
            .map_err(port_error)?;
        let mut leg = Self {
            socket,
            session,
            stream: 0,
            closed: false,
            input: Vec::new(),
            pending: VecDeque::new(),
        };
        leg.apply(&out)?;
        Ok(leg)
    }

    fn apply(&mut self, out: &Output) -> Result<(), String> {
        if out.unexpected {
            return Err("unexpected transport record on the stream".to_owned());
        }
        if let Some(stream) = out.stream {
            self.stream = stream;
        }
        self.socket.write_all(&out.wire).map_err(io)?;
        self.closed |= out.closed;
        Ok(())
    }

    fn read(&mut self, port: &dyn TransportPort) -> Result<VecDeque<Piece>, String> {
        if self.closed {
            return Ok(VecDeque::new());
        }
        let mut chunk = [0; 8192];
        match self.socket.read(&mut chunk) {
            Ok(0) => self.closed = true,
            Ok(n) => self.input.extend_from_slice(&chunk[..n]),
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(io(e)),
        }

        let mut out = Output::default();
        if self.input.is_empty() {
            port.timer(&mut self.session, &mut |item| out.note(item))
                .map_err(port_error)?;
        } else {
            port.ingest(&mut self.session, &self.input, &mut |item| out.note(item))
                .map_err(port_error)?;
            self.input.drain(..out.taken);
        }
        self.apply(&out)?;
        Ok(out.pieces)
    }

    fn forward(
        &mut self,
        port: &dyn TransportPort,
        dialled: bool,
    ) -> Result<VecDeque<Piece>, String> {
        let mut response = VecDeque::new();
        while let Some(piece) = self.pending.front() {
            let (kind, arg, parts) = piece.emit();
            let stream = if dialled && kind == tp::E_HEAD {
                0
            } else {
                self.stream
            };
            let mut out = Output::default();
            port.emit(
                &mut self.session,
                stream,
                kind,
                arg,
                0,
                parts,
                &mut |item| out.note(item),
            )
            .map_err(port_error)?;
            self.apply(&out)?;
            response.append(&mut out.pieces);
            if out.full {
                break;
            }
            self.pending.pop_front();
        }
        Ok(response)
    }
}

fn io(error: std::io::Error) -> String {
    error.to_string()
}

fn port_error(error: busbar_ports::PortError) -> String {
    format!("transport: {error:?}")
}

pub fn target(args: &[String]) -> Result<(), String> {
    let [image, alias, upstream, ready] = args else {
        return Err(
            "usage: busbar-plugin-conformance transport-target IMAGE ALIAS LOOPBACK_UPSTREAM READY"
                .to_owned(),
        );
    };
    let upstream: SocketAddr = upstream
        .parse()
        .map_err(|_| "invalid upstream address".to_owned())?;
    if !upstream.ip().is_loopback() {
        return Err("the relay requires a loopback upstream".to_owned());
    }

    let image = crate::image::admit(Path::new(image), std::slice::from_ref(alias))
        .map_err(|error| error.to_string())?;
    let harness =
        Harness::admit_admitted(image, FakeNeeds::new()).map_err(|error| error.to_string())?;
    let port = harness
        .open_transport("interop", b"{}")
        .map_err(|error| format!("open: {error:?}"))?;
    let listener = TcpListener::bind("127.0.0.1:0").map_err(io)?;
    let address = listener.local_addr().map_err(io)?;
    let ready = Path::new(ready);
    let pending = ready.with_extension("pending");
    std::fs::write(&pending, address.port().to_string()).map_err(io)?;
    std::fs::rename(&pending, ready).map_err(io)?;

    let (caller, _) = listener.accept().map_err(io)?;
    let far = TcpStream::connect_timeout(&upstream, Duration::from_secs(2)).map_err(io)?;
    let mut server = Leg::start(caller, port.as_ref(), tp::ROLE_SERVER)?;
    let mut client = Leg::start(far, port.as_ref(), tp::ROLE_CLIENT)?;
    while !server.closed && !client.closed {
        client.pending.append(&mut server.read(port.as_ref())?);
        server
            .pending
            .append(&mut client.forward(port.as_ref(), true)?);
        server.pending.append(&mut client.read(port.as_ref())?);
        client
            .pending
            .append(&mut server.forward(port.as_ref(), false)?);
    }
    Ok(())
}
