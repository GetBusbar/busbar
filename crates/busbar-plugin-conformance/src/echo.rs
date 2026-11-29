// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The built-in message echo client: it opens the HTTP upgrade to the host target that serves the transport image
//! (busbar-plugin-test `native_stream`, kernel not present), speaks RFC 6455 framing (client frames masked), sends
//! each message and reads its echo. Plain std I/O; nothing here knows the plugin or its protocol's words: the
//! upgrade request's header lines and the answer header it needs come from the case ([`Upgrade`]).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

/// The client's frame mask (any value is valid on the wire; the server unmasks).
const MASK: [u8; 4] = [0x37, 0xfa, 0x21, 0x3d];
const OP_CONTINUATION: u8 = 0;
const OP_TEXT: u8 = 1;
const OP_BINARY: u8 = 2;
const OP_CLOSE: u8 = 8;
const OP_PING: u8 = 9;
const OP_PONG: u8 = 10;

/// The upgrade a case states: the request head's header lines after the request line and `Host` (each
/// `Name: value`, sent verbatim in order), and the header the `101` answer must carry with its exact value.
pub struct Upgrade<'u> {
    pub head: &'u [String],
    pub accept_header: &'u str,
    pub accept: &'u str,
}

impl Upgrade<'_> {
    /// The request head sent for `path` to `addr`: the request line, `Host`, the case's lines, the blank line.
    fn request(&self, addr: SocketAddr, path: &str) -> String {
        let mut request = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\n");
        for line in self.head {
            request.push_str(line);
            request.push_str("\r\n");
        }
        request.push_str("\r\n");
        request
    }
}

/// One message: its opcode (text or binary) and payload.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Message {
    pub binary: bool,
    pub bytes: Vec<u8>,
}

/// How one connection's exchange ended.
pub enum Outcome {
    /// Every message came back exactly.
    Echoed,
    /// Message `at` came back different (or not at all: `got` is `None`).
    Mismatch { at: usize, got: Option<Message> },
}

/// Open one connection to `addr`, upgrade on `path` with the case's `upgrade`, send `messages` one at a time and
/// read each echo, then close.
///
/// # Errors
/// An I/O failure, an upgrade the server refused or answered without the case's header and value, or a framing
/// error.
pub fn exchange(
    addr: SocketAddr,
    path: &str,
    upgrade: &Upgrade<'_>,
    messages: &[Message],
    budget: Duration,
) -> Result<Outcome, String> {
    let deadline = Instant::now() + budget;
    let mut stream =
        TcpStream::connect_timeout(&addr, budget).map_err(|e| format!("connect: {e}"))?;
    stream
        .set_nodelay(true)
        .map_err(|e| format!("nodelay: {e}"))?;
    stream
        .write_all(upgrade.request(addr, path).as_bytes())
        .map_err(|e| format!("send the upgrade: {e}"))?;
    let mut reader = Reader {
        stream,
        buf: Vec::new(),
        deadline,
    };
    reader.upgrade(upgrade)?;
    for (at, message) in messages.iter().enumerate() {
        reader.send(
            if message.binary { OP_BINARY } else { OP_TEXT },
            &message.bytes,
        )?;
        match reader.message()? {
            Some(got) if got == *message => {}
            got => return Ok(Outcome::Mismatch { at, got }),
        }
    }
    reader.send(OP_CLOSE, &1000u16.to_be_bytes())?;
    Ok(Outcome::Echoed)
}

struct Reader {
    stream: TcpStream,
    buf: Vec<u8>,
    deadline: Instant,
}

impl Reader {
    fn fill(&mut self, want: usize) -> Result<bool, String> {
        let mut chunk = [0u8; 16 * 1024];
        while self.buf.len() < want {
            let left = self.deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err("timed out waiting for the server".to_owned());
            }
            self.stream
                .set_read_timeout(Some(left))
                .map_err(|e| format!("read timeout: {e}"))?;
            match self.stream.read(&mut chunk) {
                Ok(0) => return Ok(false),
                Ok(n) => self.buf.extend_from_slice(&chunk[..n]),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
                    ) => {}
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                    return Err("timed out waiting for the server".to_owned())
                }
                Err(e) => return Err(format!("read: {e}")),
            }
        }
        Ok(true)
    }

    /// The server's answer to the upgrade: a `101` head carrying the case's answer header with the case's value
    /// (the name matched without case, the value exactly once trimmed). A host target that adopted the upgrade
    /// without writing a head (the plugin speaks frames at once) is accepted too, as core adopts it.
    fn upgrade(&mut self, upgrade: &Upgrade<'_>) -> Result<(), String> {
        if !self.fill(4)? {
            return Err("the server closed before answering the upgrade".to_owned());
        }
        if !self.buf.starts_with(b"HTTP") {
            return Ok(());
        }
        let end = loop {
            if let Some(at) = self.buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break at + 4;
            }
            if self.buf.len() > 64 * 1024 {
                return Err("the upgrade answer's head is over 64 KiB".to_owned());
            }
            let want = self.buf.len() + 1;
            if !self.fill(want)? {
                return Err("the server closed inside the upgrade answer".to_owned());
            }
        };
        let head = String::from_utf8_lossy(&self.buf[..end]).into_owned();
        self.buf.drain(..end);
        let status = head.lines().next().unwrap_or_default();
        if status.split_whitespace().nth(1) != Some("101") {
            return Err(format!("the upgrade was answered `{status}`, not 101"));
        }
        let want = upgrade.accept_header;
        let got = head.lines().find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case(want)
                .then(|| value.trim().to_owned())
        });
        match got.as_deref() {
            Some(value) if value == upgrade.accept => Ok(()),
            Some(other) => Err(format!(
                "the 101 answer's `{want}` header is `{other}`; the case gives `{}`",
                upgrade.accept
            )),
            None => Err(format!("the 101 answer has no `{want}` header")),
        }
    }

    fn send(&mut self, opcode: u8, payload: &[u8]) -> Result<(), String> {
        let mut frame = Vec::with_capacity(payload.len() + 14);
        frame.push(0x80 | opcode);
        match payload.len() {
            n if n < 126 => frame.push(0x80 | n as u8),
            n if n <= usize::from(u16::MAX) => {
                frame.push(0x80 | 126);
                frame.extend_from_slice(&(n as u16).to_be_bytes());
            }
            n => {
                frame.push(0x80 | 127);
                frame.extend_from_slice(&(n as u64).to_be_bytes());
            }
        }
        frame.extend_from_slice(&MASK);
        frame.extend(payload.iter().enumerate().map(|(i, b)| b ^ MASK[i % 4]));
        self.stream
            .write_all(&frame)
            .map_err(|e| format!("send a frame: {e}"))
    }

    /// The next frame: (fin, opcode, payload), or `None` at end of stream.
    fn frame(&mut self) -> Result<Option<(bool, u8, Vec<u8>)>, String> {
        if !self.fill(2)? {
            return Ok(None);
        }
        let (b0, b1) = (self.buf[0], self.buf[1]);
        let masked = b1 & 0x80 != 0;
        let mut at = 2;
        let len = match b1 & 0x7f {
            126 => {
                if !self.fill(4)? {
                    return Err("the stream ended inside a frame header".to_owned());
                }
                at = 4;
                usize::from(u16::from_be_bytes([self.buf[2], self.buf[3]]))
            }
            127 => {
                if !self.fill(10)? {
                    return Err("the stream ended inside a frame header".to_owned());
                }
                at = 10;
                let mut word = [0u8; 8];
                word.copy_from_slice(&self.buf[2..10]);
                usize::try_from(u64::from_be_bytes(word))
                    .map_err(|_| "a frame length does not fit this platform".to_owned())?
            }
            n => usize::from(n),
        };
        if len > 256 * 1024 * 1024 {
            return Err(format!("a {len}-byte frame is over the client's limit"));
        }
        let mask_at = at;
        if masked {
            at += 4;
        }
        if !self.fill(at + len)? {
            return Err("the stream ended inside a frame".to_owned());
        }
        let mut payload = self.buf[at..at + len].to_vec();
        if masked {
            let key = [
                self.buf[mask_at],
                self.buf[mask_at + 1],
                self.buf[mask_at + 2],
                self.buf[mask_at + 3],
            ];
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= key[i % 4];
            }
        }
        self.buf.drain(..at + len);
        Ok(Some((b0 & 0x80 != 0, b0 & 0x0f, payload)))
    }

    /// The next whole data message (control frames answered or skipped), or `None` at a close or end of stream.
    fn message(&mut self) -> Result<Option<Message>, String> {
        let mut started: Option<Message> = None;
        loop {
            let Some((fin, opcode, payload)) = self.frame()? else {
                return Ok(None);
            };
            match opcode {
                OP_PING => self.send(OP_PONG, &payload)?,
                OP_PONG => {}
                OP_CLOSE => return Ok(None),
                OP_TEXT | OP_BINARY => {
                    if started.is_some() {
                        return Err("a new message began inside a fragmented one".to_owned());
                    }
                    started = Some(Message {
                        binary: opcode == OP_BINARY,
                        bytes: payload,
                    });
                }
                OP_CONTINUATION => match started.as_mut() {
                    Some(message) => message.bytes.extend_from_slice(&payload),
                    None => return Err("a continuation frame with no message".to_owned()),
                },
                other => return Err(format!("opcode {other} is reserved")),
            }
            if fin && matches!(opcode, OP_TEXT | OP_BINARY | OP_CONTINUATION) {
                return Ok(started);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::mpsc;

    /// The case data the client's own tests state: header names no protocol defines, so a pass proves the client
    /// sends and checks only what the case gives.
    fn head() -> Vec<String> {
        vec![
            "Upgrade: probe".to_owned(),
            "Connection: Upgrade".to_owned(),
            "X-Probe-Key: k3y".to_owned(),
        ]
    }
    const ANSWER_HEADER: &str = "X-Probe-Answer";
    const ANSWER: &str = "4nsw3r";

    /// How the test server answers the upgrade.
    #[derive(Clone, Copy)]
    enum Answer {
        /// The case's header and value.
        Right,
        /// A `101` without the case's header.
        Missing,
    }

    /// A plain RFC 6455 echo server in a thread, for the client's own test: it sends the request head it read on
    /// the returned channel, answers the upgrade per `answer` and echoes each data frame unmasked (corrupting the
    /// first when `mutant`).
    fn server(answer: Answer, mutant: bool) -> (SocketAddr, mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (heads, received) = mpsc::channel();
        std::thread::spawn(move || {
            let (mut s, _) = listener.accept().expect("accept");
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                s.read_exact(&mut byte).expect("head");
                head.push(byte[0]);
            }
            let _ = heads.send(String::from_utf8(head).expect("utf-8 head"));
            let extra = match answer {
                Answer::Right => format!("{ANSWER_HEADER}: {ANSWER}\r\n"),
                Answer::Missing => String::new(),
            };
            s.write_all(
                format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: probe\r\nConnection: Upgrade\r\n{extra}\r\n")
                    .as_bytes(),
            )
            .expect("101");
            let mut first = true;
            loop {
                let mut h = [0u8; 2];
                if s.read_exact(&mut h).is_err() {
                    return;
                }
                let len = usize::from(h[1] & 0x7f);
                let mut key = [0u8; 4];
                s.read_exact(&mut key).expect("mask");
                let mut payload = vec![0u8; len];
                s.read_exact(&mut payload).expect("payload");
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= key[i % 4];
                }
                if h[0] & 0x0f == OP_CLOSE {
                    return;
                }
                if mutant && first && !payload.is_empty() {
                    payload[0] ^= 0xff;
                }
                first = false;
                let mut out = vec![h[0], u8::try_from(payload.len()).expect("short")];
                out.extend_from_slice(&payload);
                s.write_all(&out).expect("echo");
            }
        });
        (addr, received)
    }

    fn messages() -> Vec<Message> {
        vec![
            Message {
                binary: false,
                bytes: b"hello".to_vec(),
            },
            Message {
                binary: true,
                bytes: vec![0, 1, 2, 255],
            },
        ]
    }

    #[test]
    fn a_true_echo_passes_and_a_corrupted_one_is_caught() {
        let budget = Duration::from_secs(10);
        let head = head();
        let upgrade = Upgrade {
            head: &head,
            accept_header: ANSWER_HEADER,
            accept: ANSWER,
        };
        let (addr, _) = server(Answer::Right, false);
        assert!(matches!(
            exchange(addr, "/", &upgrade, &messages(), budget).expect("exchange"),
            Outcome::Echoed
        ));
        let (addr, _) = server(Answer::Right, true);
        assert!(matches!(
            exchange(addr, "/", &upgrade, &messages(), budget).expect("exchange"),
            Outcome::Mismatch { at: 0, .. }
        ));
    }

    #[test]
    fn the_client_sends_exactly_the_cases_head_and_refuses_an_answer_without_its_header() {
        let budget = Duration::from_secs(10);
        let head = head();
        let upgrade = Upgrade {
            head: &head,
            accept_header: ANSWER_HEADER,
            accept: ANSWER,
        };
        let (addr, received) = server(Answer::Right, false);
        exchange(addr, "/frames", &upgrade, &messages(), budget).expect("exchange");
        assert_eq!(
            received.recv().expect("the head the server read"),
            format!(
                "GET /frames HTTP/1.1\r\nHost: {addr}\r\nUpgrade: probe\r\nConnection: Upgrade\r\nX-Probe-Key: k3y\r\n\r\n"
            )
        );

        let (addr, _) = server(Answer::Missing, false);
        let refused = exchange(addr, "/", &upgrade, &messages(), budget)
            .err()
            .expect("an answer without the case's header is refused");
        assert_eq!(refused, "the 101 answer has no `X-Probe-Answer` header");

        let other = Upgrade {
            head: &head,
            accept_header: ANSWER_HEADER,
            accept: "another",
        };
        let (addr, _) = server(Answer::Right, false);
        let refused = exchange(addr, "/", &other, &messages(), budget)
            .err()
            .expect("an answer with another value is refused");
        assert_eq!(
            refused,
            "the 101 answer's `X-Probe-Answer` header is `4nsw3r`; the case gives `another`"
        );
    }
}
