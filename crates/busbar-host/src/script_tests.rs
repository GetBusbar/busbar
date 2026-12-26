// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A transport whose wire is a script, for the connection drivers' tests. Each input line is one frame, `<op><stream>
//! [data]`: `H` a head (an answer's data is its status, 200 without), `B` a body piece, `E` an end, `R` a reset, `W` a
//! window for a held answer, `P` a ping (answered
//! `echo <line>`). It multiplexes when its ALPN is `h2`. An answer piece is written `head <stream> <status>`,
//! `body <stream> <bytes>`, `end <stream>` or `reset <stream> <code>`; the body `hold` keeps the stream's end back until
//! its `W`, and `full` states STREAM_FULL too. `Q<frame>` keeps a frame for the timer, one a call: due at a `T` or once
//! the peer has closed. A dialled session answers E_CONSUMED `credit <stream> <bytes>`.

use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::need::ChainBytes;
use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
use busbar_plugin_sdk::records::{tag as g, Out, Records, Reply, U32Rec, Writer as _};
use busbar_plugin_sdk::transport::{self as t, tag, ConnInfo};
use busbar_plugin_sdk::types::{Bytes, Slice};
use busbar_plugin_sdk::Transport;

pub(crate) struct Script;

/// An answer kept back until its stream's window.
struct Held {
    stream: u64,
    full: bool,
    ended: bool,
}

pub(crate) struct Session {
    client: bool,
    line: Vec<u8>,
    held: Vec<Held>,
    /// Frames the timer hands over, and whether they are due.
    late: std::collections::VecDeque<String>,
    due: bool,
}

impl Open for Script {
    async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
        Ok(Self)
    }

    fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        Ok(())
    }

    fn describe(d: &mut Describe<'_>) {
        d.methods(t::M_BEGIN | t::M_INGEST | t::M_EMIT | t::M_TIMER | t::M_OFFER)
            .facts(t::FB_SERVER | t::FB_CLIENT)
            .schema(r#"{"type":"object"}"#);
    }
}

fn say(out: &mut Out<'_>, stream: u64, text: &str) -> Result<(), Fail> {
    let class = t::WIRE_CONTROL;
    let part = t::WirePart {
        stream,
        class,
        _r: 0,
    };
    out.put_pod_tail(tag::WIRE_PART, &part, text.as_bytes())?;
    Ok(())
}

fn over(out: &mut Out<'_>, stream: u64, how: u32) -> Result<(), Fail> {
    let arg = if how == t::END_FAILED {
        0
    } else {
        t::END_NO_BODY
    };
    out.put_pod(tag::WIRE_END, &t::WireEnd { stream, how, arg })?;
    Ok(())
}

impl Session {
    fn frame(&mut self, line: &str, out: &mut Out<'_>) -> Result<(), Fail> {
        let (op, rest) = line.split_at(line.len().min(1));
        let (stream, data) = rest.split_once(' ').unwrap_or((rest, ""));
        let stream: u64 = stream.parse().unwrap_or(0);
        match op {
            "P" => say(out, 0, &format!("echo {line}\n"))?,
            "H" => {
                let mut head = Reply::new();
                if self.client {
                    let value = data.parse().unwrap_or(200);
                    head.put_pod(g::H_STATUS, &U32Rec { value, _r: 0 })?;
                } else {
                    head.put_text(g::H_METHOD, "POST")?;
                    head.put_text(g::H_PATH, "/")?;
                }
                let at = t::StreamHead {
                    stream,
                    flags: 0,
                    _r: 0,
                };
                out.put_pod_tail(tag::STREAM_HEAD, &at, head.as_bytes())?;
            }
            "B" => {
                let at = t::StreamBody {
                    stream,
                    flags: 0,
                    _r: 0,
                };
                out.put_pod_tail(tag::STREAM_BODY, &at, data.as_bytes())?;
            }
            "E" => out.put_pod(tag::STREAM_END, &t::StreamFlow { stream })?,
            "R" => {
                let reset = t::StreamReset {
                    stream,
                    code: 0,
                    flags: 0,
                };
                out.put_pod(tag::STREAM_RESET, &reset)?;
                if !self.client {
                    over(out, stream, t::END_FAILED)?;
                }
            }
            "W" => {
                if let Some(at) = self.held.iter().position(|h| h.stream == stream) {
                    let held = self.held.swap_remove(at);
                    if held.full {
                        out.put_pod(tag::STREAM_WRITABLE, &t::StreamFlow { stream })?;
                    }
                    if held.ended {
                        say(out, stream, &format!("end {stream}\n"))?;
                        over(out, stream, t::END_FLUSH)?;
                    }
                }
            }
            "Q" => self.late.push_back(rest.to_owned()),
            "T" => self.due = true,
            _ => {}
        }
        Ok(())
    }

    /// Asks for the timer at once while a frame it keeps is due.
    fn wake(&self, out: &mut Out<'_>) -> Result<(), Fail> {
        if self.due && !self.late.is_empty() {
            out.put_pod(tag::WAKE_AT, &t::WakeAt { mono_ns: 1 })?;
        }
        Ok(())
    }
}

impl Transport for Script {
    type Session = Session;

    fn begin(&self, _h: &Host, conn: &ConnInfo<'_>, out: &mut Out<'_>) -> Result<Session, Fail> {
        let lanes = u32::from(conn.alpn.get() == "h2");
        out.put_pod(
            tag::SESSION,
            &t::SessionRec {
                flags: lanes * t::S_MULTIPLEX,
                stream_window: lanes * 65_536,
                conn_window: lanes * 65_536,
                _r: 0,
            },
        )?;
        Ok(Session {
            client: conn.role == t::ROLE_CLIENT,
            line: Vec::new(),
            held: Vec::new(),
            late: std::collections::VecDeque::new(),
            due: false,
        })
    }

    fn ingest(
        &self,
        _h: &Host,
        s: &mut Session,
        bytes: Bytes<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let value = u32::try_from(bytes.get().len()).unwrap_or(u32::MAX);
        out.put_pod(tag::TAKEN, &U32Rec { value, _r: 0 })?;
        s.line.extend_from_slice(bytes.get());
        while let Some(end) = s.line.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = s.line.drain(..=end).collect();
            let line = String::from_utf8_lossy(&line);
            s.frame(line.trim_end(), out)?;
        }
        s.due |= bytes.get().is_empty();
        s.wake(out)
    }

    fn timer(&self, _h: &Host, s: &mut Session, out: &mut Out<'_>) -> Result<(), Fail> {
        out.put_pod(tag::TAKEN, &U32Rec { value: 0, _r: 0 })?;
        if let Some(line) = s.late.pop_front() {
            s.frame(&line, out)?;
        }
        s.wake(out)
    }

    fn emit(
        &self,
        _h: &Host,
        s: &mut Session,
        stream: u64,
        pieces: u32,
        arg: u32,
        credit: u64,
        parts: Slice<'_, Bytes<'_>>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        match pieces {
            t::E_CONSUMED if s.client => {
                return say(out, 0, &format!("credit {stream} {credit}\n"));
            }
            t::E_CONSUMED => return Ok(()),
            t::E_CLOSE => return say(out, 0, "goaway\n"),
            t::E_RESET => {
                s.held.retain(|h| h.stream != stream);
                say(out, stream, &format!("reset {stream} {arg}\n"))?;
                return over(out, stream, t::END_FAILED);
            }
            _ => {}
        }
        if s.client {
            if pieces & t::E_HEAD != 0 {
                out.put_pod(tag::STREAM_OPENED, &t::StreamFlow { stream: 1 })?;
                say(out, 1, "go\n")?;
                over(out, 1, t::END_FLUSH)?;
            }
            return Ok(());
        }
        let mut parts = parts.get().iter().map(|part| part.get());
        if pieces & t::E_HEAD != 0 {
            let head = Records::new(parts.next().unwrap_or_default());
            let status = head.flatten().find(|rec| rec.tag == g::H_STATUS);
            let status = status.and_then(|rec| rec.pod::<U32Rec>().ok());
            let status = status.map_or(0, |s| s.value);
            say(out, stream, &format!("head {stream} {status}\n"))?;
        }
        if pieces & t::E_BODY != 0 {
            match parts.next().unwrap_or_default() {
                body @ (b"hold" | b"full") => {
                    let full = body == b"full";
                    if full {
                        out.put_pod(tag::STREAM_FULL, &t::StreamFlow { stream })?;
                    }
                    s.held.push(Held {
                        stream,
                        full,
                        ended: false,
                    });
                }
                body => {
                    let body = String::from_utf8_lossy(body);
                    say(out, stream, &format!("body {stream} {body}\n"))?;
                }
            }
        }
        if pieces & t::E_END != 0 {
            if let Some(held) = s.held.iter_mut().find(|h| h.stream == stream) {
                held.ended = true;
                return Ok(());
            }
            say(out, stream, &format!("end {stream}\n"))?;
            over(out, stream, t::END_FLUSH)?;
        }
        Ok(())
    }

    fn offer(&self, _h: &Host, _role: u32, _out: &mut Out<'_>) -> Result<(), Fail> {
        Ok(())
    }
}

busbar_plugin_sdk::plugin!(Transport, Script, name: "host-test-script");

/// The scripted transport, opened as `name`.
pub(crate) fn opened(name: &str) -> crate::kinds::Transport {
    let linked = crate::Linked {
        alias: "host-test-script",
        plugin: &PLUGIN,
    };
    let image = crate::admit(linked, 0).expect("admit the script");
    crate::kinds::Transport::open(&image, name).expect("open the script")
}
