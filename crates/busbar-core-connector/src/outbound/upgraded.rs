// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! AN UPGRADED UPSTREAM ON THE DIAL: one whose transport declares that it frames messages (`D_MESSAGES`).
//!
//! Nothing "upgrades" in the engine. The dial runs exactly as for any other (the guard, the proxy
//! tunnel, the target's TLS, the sealed head), and the transport in its client role does its own
//! HTTP/1.1 upgrade handshake on the dialled connection: its opening request is a head like any other
//! (control parts, with a sealed mark for each sealed header or query value), on the stream it opened.
//! Messages after the 101 are payload on that stream. Which protocol this is, core never asks: it reads
//! only what the transport declared.
//!
//! What is the engine's, and is here:
//!
//! * the lines the transport declares it writes itself (`D_OWNED_HEAD`) never come from a plane's
//!   head ([`drop_owned_lines`]);
//! * the exchange's states ([`Upstream`]): no message before the 101; an answer that is not 101
//!   is an ordinary answer (its status is classified, the walk may move on); after the 101 the
//!   connection carries this one session and is never kept or shared;
//! * a message's kind and end, to and from the transport's message flags ([`Message`]);
//! * the delivery verdict of the session: `whole` when the engine's close was accepted and
//!   flushed (the ledger's rule for any stream; nothing per message).

/// The status that opens an upgraded session (RFC 9110 section 15.2.2).
pub(crate) const SWITCHING_PROTOCOLS: u32 = 101;

/// Transport message flags (`MSG_*`), as the transport kind numbers them.
pub(crate) const MSG_TEXT: u32 = 1;
/// A binary message.
pub(crate) const MSG_BINARY: u32 = 2;
/// The piece ends its message.
pub(crate) const MSG_FIN: u32 = 4;

/// Remove the lines the transport declared it owns (`owned`, lowercase) from a head a plane stated, in
/// place (each value wiped), names compared without case. Every other line stays, written as handed. The
/// engine never sends an owned line in a head, so it is outside every signed set.
pub(crate) fn drop_owned_lines(owned: &[Box<str>], fields: &mut Vec<(String, Vec<u8>)>) {
    if owned.is_empty() {
        return;
    }
    fields.retain_mut(|(name, value)| {
        let own = owned.iter().any(|line| name.eq_ignore_ascii_case(line));
        if own {
            drop(busbar_contract::secure::SecureVec::from(std::mem::take(
                value,
            )));
        }
        !own
    });
}

/// What a message piece is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// UTF-8 text.
    Text,
    /// Bytes.
    Binary,
    /// More of the message the last piece began.
    Continuation,
}

/// One piece of a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Message {
    /// Text, binary, or more of the last.
    pub(crate) kind: Kind,
    /// The piece ends its message.
    pub(crate) fin: bool,
}

impl Message {
    /// From the flags of a `STREAM_BODY`. `None` = flags no message has (both kinds at once).
    #[cfg(test)]
    pub(crate) const fn of_flags(flags: u32) -> Option<Self> {
        let kind = match flags & (MSG_TEXT | MSG_BINARY) {
            MSG_TEXT => Kind::Text,
            MSG_BINARY => Kind::Binary,
            0 => Kind::Continuation,
            _ => return None,
        };
        Some(Self {
            kind,
            fin: flags & MSG_FIN != 0,
        })
    }

    /// The `arg` of `emit(stream, BODY)`.
    pub(crate) const fn flags(self) -> u32 {
        let kind = match self.kind {
            Kind::Text => MSG_TEXT,
            Kind::Binary => MSG_BINARY,
            Kind::Continuation => 0,
        };
        if self.fin {
            kind | MSG_FIN
        } else {
            kind
        }
    }
}

/// Where an upgraded upstream exchange is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Upstream {
    /// The handshake request is out (or going); the answer's head has not arrived.
    Handshaking,
    /// 101: the session is open; messages flow both ways.
    Open {
        /// The engine is inside a message it has not ended (the next piece is a continuation).
        sending: bool,
        /// The far end is inside a message it has not ended.
        receiving: bool,
    },
    /// The far end answered another status: an ordinary answer, read to its end. No message is
    /// ever sent.
    Refused(u32),
    /// The engine emitted the end (its close); the far end's close is awaited.
    Closing,
    /// Over.
    Closed,
}

/// What the exchange may not do. Each is the engine's own misuse or the transport's breach; the
/// text says which.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// A message before the 101, or after the close: the engine's caller is told, nothing is
    /// emitted.
    NotOpen,
    /// A first piece that says "continuation", or a new kind inside an unfinished message.
    Sequence,
    /// The transport handed up a message before a 101 head, or flags no message has: FAULT
    /// BadRecords.
    #[cfg(test)]
    Transport,
}

impl Upstream {
    /// A dialled upgraded exchange, its opening request emitted.
    pub(crate) const fn new() -> Self {
        Self::Handshaking
    }

    /// The answer's head arrived with `status`.
    pub(crate) fn answered(&mut self, status: u32) {
        if matches!(self, Self::Handshaking) {
            *self = if status == SWITCHING_PROTOCOLS {
                Self::Open {
                    sending: false,
                    receiving: false,
                }
            } else {
                Self::Refused(status)
            };
        }
    }

    /// The engine wants to send a piece: the flags to emit it with.
    ///
    /// # Errors
    /// [`Refusal::NotOpen`] or [`Refusal::Sequence`]; nothing is emitted.
    pub(crate) fn send(&mut self, message: Message) -> Result<u32, Refusal> {
        let Self::Open { sending, .. } = self else {
            return Err(Refusal::NotOpen);
        };
        match (message.kind, *sending) {
            (Kind::Continuation, false) | (Kind::Text | Kind::Binary, true) => {
                return Err(Refusal::Sequence)
            }
            _ => {}
        }
        *sending = !message.fin;
        Ok(message.flags())
    }

    /// The transport handed up a body piece with `flags`.
    ///
    /// # Errors
    /// [`Refusal::Transport`] for a message before the 101 or flags no message has. A body on a
    /// refused handshake is the refusal's own body and carries no message: `Ok(None)`.
    #[cfg(test)]
    pub(crate) fn received(&mut self, flags: u32) -> Result<Option<Message>, Refusal> {
        match self {
            Self::Refused(_) => Ok(None),
            Self::Open { receiving, .. } => {
                let message = Message::of_flags(flags).ok_or(Refusal::Transport)?;
                if matches!(message.kind, Kind::Continuation) != *receiving {
                    return Err(Refusal::Transport);
                }
                *receiving = !message.fin;
                Ok(Some(message))
            }
            // After the engine's close the far end may still finish what it was sending.
            Self::Closing => Message::of_flags(flags).map(Some).ok_or(Refusal::Transport),
            Self::Handshaking | Self::Closed => Err(Refusal::Transport),
        }
    }

    /// The engine emitted the end (its close frame goes out).
    pub(crate) fn closing(&mut self) {
        if matches!(self, Self::Open { .. }) {
            *self = Self::Closing;
        }
    }

    /// The stream ended (the far end's close, a reset, or the refused answer's end).
    pub(crate) fn ended(&mut self) {
        *self = Self::Closed;
    }

    /// The handshake request may still be sent again by the evidence rules: only while the
    /// answer's head has not arrived. After the 101 nothing is ever sent again.
    #[cfg(test)]
    pub(crate) const fn may_redial(&self) -> bool {
        matches!(self, Self::Handshaking)
    }

    /// An upgraded connection is never kept for another exchange and never shared.
    #[cfg(test)]
    pub(crate) const fn reusable(&self) -> bool {
        false
    }

    /// The status the walk classifies when the handshake was refused.
    #[cfg(test)]
    pub(crate) const fn refused_status(&self) -> Option<u32> {
        match self {
            Self::Refused(status) => Some(*status),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(fin: bool) -> Message {
        Message {
            kind: Kind::Text,
            fin,
        }
    }

    fn more(fin: bool) -> Message {
        Message {
            kind: Kind::Continuation,
            fin,
        }
    }

    #[test]
    fn the_declared_own_lines_never_come_from_a_plane() {
        let owned: Vec<Box<str>> = ["upgrade", "connection", "x-proto-key", "x-proto-version"]
            .into_iter()
            .map(Box::from)
            .collect();
        let mut fields = vec![
            ("Upgrade".to_owned(), b"x-proto".to_vec()),
            ("authorization".to_owned(), b"Bearer t".to_vec()),
            ("X-Proto-Key".to_owned(), b"AAAA".to_vec()),
            ("x-proto-protocol".to_owned(), b"realtime".to_vec()),
            ("connection".to_owned(), b"Upgrade".to_vec()),
            ("x-proto-version".to_owned(), b"13".to_vec()),
        ];
        drop_owned_lines(&owned, &mut fields);
        let names: Vec<&str> = fields.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["authorization", "x-proto-protocol"]);
        let mut whole = vec![("upgrade".to_owned(), b"x".to_vec())];
        drop_owned_lines(&[], &mut whole);
        assert_eq!(whole.len(), 1, "a transport that owns no line takes none");
    }

    /// IF §13 round 23, moved from egress `RE_DERIVED`: the message-upgrade transport declares its four
    /// handshake lines in `D_OWNED_HEAD`, so the head a plane hands the dial loses all four, compared ASCII
    /// case-insensitively, and the wire never carries two of one.
    #[test]
    fn the_message_upgrade_handshake_lines_never_go_upstream() {
        let owned: Vec<Box<str>> = [
            "upgrade",
            "connection",
            "sec-websocket-key",
            "sec-websocket-version",
        ]
        .into_iter()
        .map(Box::from)
        .collect();
        let mut fields = vec![
            (
                "Sec-WebSocket-Key".to_owned(),
                b"dGhlIHNhbXBsZSBub25jZQ==".to_vec(),
            ),
            ("sec-websocket-version".to_owned(), b"13".to_vec()),
            ("upgrade".to_owned(), b"websocket".to_vec()),
            ("connection".to_owned(), b"upgrade".to_vec()),
            ("sec-websocket-protocol".to_owned(), b"chat".to_vec()),
        ];
        drop_owned_lines(&owned, &mut fields);
        assert_eq!(
            fields,
            vec![("sec-websocket-protocol".to_owned(), b"chat".to_vec())]
        );
    }

    #[test]
    fn no_message_is_sent_before_the_101() {
        let mut upstream = Upstream::new();
        assert_eq!(upstream.send(text(true)), Err(Refusal::NotOpen));
        assert!(upstream.may_redial());
        upstream.answered(101);
        assert_eq!(upstream.send(text(true)), Ok(MSG_TEXT | MSG_FIN));
        assert!(
            !upstream.may_redial(),
            "after the 101 nothing is sent again"
        );
        assert!(!upstream.reusable());
    }

    #[test]
    fn another_status_is_an_ordinary_answer_the_walk_classifies() {
        let mut upstream = Upstream::new();
        upstream.answered(429);
        assert_eq!(upstream.refused_status(), Some(429));
        assert_eq!(upstream.send(text(true)), Err(Refusal::NotOpen));
        assert_eq!(upstream.received(0), Ok(None), "the refusal's own body");
        upstream.ended();
        assert_eq!(upstream, Upstream::Closed);
    }

    #[test]
    fn a_message_in_pieces_keeps_its_order_both_ways() {
        let mut upstream = Upstream::new();
        upstream.answered(101);
        assert_eq!(upstream.send(more(false)), Err(Refusal::Sequence));
        assert_eq!(upstream.send(text(false)), Ok(MSG_TEXT));
        assert_eq!(upstream.send(text(true)), Err(Refusal::Sequence));
        assert_eq!(upstream.send(more(false)), Ok(0));
        assert_eq!(upstream.send(more(true)), Ok(MSG_FIN));
        assert_eq!(upstream.send(text(true)), Ok(MSG_TEXT | MSG_FIN));

        assert_eq!(
            upstream.received(MSG_BINARY),
            Ok(Some(Message {
                kind: Kind::Binary,
                fin: false
            }))
        );
        assert_eq!(upstream.received(MSG_TEXT), Err(Refusal::Transport));
    }

    #[test]
    fn a_message_from_the_transport_before_the_101_is_its_breach() {
        let mut upstream = Upstream::new();
        assert_eq!(
            upstream.received(MSG_TEXT | MSG_FIN),
            Err(Refusal::Transport)
        );
        let mut open = Upstream::new();
        open.answered(101);
        assert_eq!(
            open.received(MSG_TEXT | MSG_BINARY),
            Err(Refusal::Transport)
        );
        assert_eq!(open.received(MSG_FIN), Err(Refusal::Transport));
    }

    #[test]
    fn after_the_engines_close_messages_still_arrive_until_the_far_end_closes() {
        let mut upstream = Upstream::new();
        upstream.answered(101);
        upstream.closing();
        assert_eq!(upstream.send(text(true)), Err(Refusal::NotOpen));
        assert!(upstream.received(MSG_TEXT | MSG_FIN).is_ok());
        upstream.ended();
        assert_eq!(upstream, Upstream::Closed);
    }

    #[test]
    fn the_flags_round_trip() {
        for flags in [
            0,
            MSG_TEXT,
            MSG_BINARY,
            MSG_FIN,
            MSG_TEXT | MSG_FIN,
            MSG_BINARY | MSG_FIN,
        ] {
            assert_eq!(Message::of_flags(flags).map(Message::flags), Some(flags));
        }
        assert_eq!(Message::of_flags(MSG_TEXT | MSG_BINARY), None);
    }
}
