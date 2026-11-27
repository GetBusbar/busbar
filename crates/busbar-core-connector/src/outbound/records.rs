// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE TRANSPORT 2.0 RECORDS THE OUTBOUND PARTS READ (the interface revision's section E.2: the one set of
//! output rules and the client role's statements).
//!
//! The records and their numbers are the sdk's own (`busbar_plugin_sdk::transport`): one alphabet, one codec.
//! This file names them for the parts, adds the parts' readings of them ([`SessionStated`],
//! [`ResetStated`], [`PartStated`], [`SealedStated`]) and keeps [`Out`]: no part names a number directly.

pub(crate) use busbar_plugin_sdk::transport::{
    SessionRec as Session, StreamReset, WireEnd, WirePart, WireSealed, END_FAILED, END_FLUSH,
    END_NO_BODY, END_SHUTDOWN, RESET_NOT_PROCESSED, S_MULTIPLEX, WIRE_CONTROL, WIRE_PAYLOAD,
};

/// `SESSION` as the parts read it.
pub(crate) trait SessionStated {
    /// From the port's decoded statement (`TransportOut::Session { multiplex, stream_window, conn_window }`).
    fn stated(multiplex: bool, stream_window: u32, conn_window: u32) -> Self;
    /// The session carries several lanes at once ([`S_MULTIPLEX`]).
    fn multiplexes(&self) -> bool;
}

impl SessionStated for Session {
    fn stated(multiplex: bool, stream_window: u32, conn_window: u32) -> Self {
        Session {
            flags: if multiplex { S_MULTIPLEX } else { 0 },
            stream_window,
            conn_window,
            _r: 0,
        }
    }

    fn multiplexes(&self) -> bool {
        self.flags & S_MULTIPLEX != 0
    }
}

/// `STREAM_RESET` as the parts read it.
pub(crate) trait ResetStated {
    /// From the port's decoded reset (`TransportOut::StreamReset { stream, code, not_processed }`).
    fn stated(stream: u64, code: u32, not_processed: bool) -> Self;
    /// The far end states it did not act on the stream ([`RESET_NOT_PROCESSED`]).
    fn not_processed(&self) -> bool;
}

impl ResetStated for StreamReset {
    fn stated(stream: u64, code: u32, not_processed: bool) -> Self {
        StreamReset {
            stream,
            code,
            flags: if not_processed {
                RESET_NOT_PROCESSED
            } else {
                0
            },
        }
    }

    fn not_processed(&self) -> bool {
        self.flags & RESET_NOT_PROCESSED != 0
    }
}

/// `WIRE_PART`'s fixed part as the parts build it.
pub(crate) trait PartStated {
    /// From the port's decoded part (`TransportOut::WirePart { stream, payload, .. }`).
    fn stated(stream: u64, payload: bool) -> Self;
}

impl PartStated for WirePart {
    fn stated(stream: u64, payload: bool) -> Self {
        WirePart {
            stream,
            class: if payload { WIRE_PAYLOAD } else { WIRE_CONTROL },
            _r: 0,
        }
    }
}

/// `WIRE_SEALED` as the parts build it.
pub(crate) trait SealedStated {
    /// From the port's decoded mark (`TransportOut::WireSealed { stream, slot, offset, len }`).
    fn stated(stream: u64, slot: u32, offset: u32, len: u32) -> Self;
}

impl SealedStated for WireSealed {
    fn stated(stream: u64, slot: u32, offset: u32, len: u32) -> Self {
        WireSealed {
            stream,
            slot,
            offset,
            len,
            _r: 0,
        }
    }
}

/// One item of a transport's answer as the outbound parts read it, in the answer's own order. The
/// session adapter decodes an answer into these; the parts never see a record tag.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Out {
    /// `SESSION`, in the answer to `begin`.
    Session(Session),
    /// `STREAM_OPENED`: the stream the transport opened for the head just emitted.
    Opened(u64),
    /// `STREAM_BUSY`: the head was not taken; no stream opened, nothing written, nothing kept.
    Busy,
    /// `NO_NEW_STREAMS`: the far end is closing; open lanes finish, none may open.
    NoNewLanes,
    /// `WIRE_PART` and the length of its tail.
    Part {
        /// The record's fixed part.
        part: WirePart,
        /// The length of the bytes that follow it.
        len: u32,
    },
    /// `WIRE_SEALED`.
    Sealed(WireSealed),
    /// `WIRE_END`.
    End(WireEnd),
    /// `STREAM_BODY`: inbound body bytes of a stream, by their count.
    Body {
        /// The stream.
        stream: u64,
        /// How many bytes.
        len: u32,
    },
    /// `STREAM_END`: the far end ended its side of the stream.
    Ended(u64),
    /// `STREAM_RESET`.
    Reset(StreamReset),
    /// `CLOSE`: the session is over once what precedes it is written.
    Close,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fixed_parts_have_the_sizes_the_revision_states() {
        assert_eq!(std::mem::size_of::<WirePart>(), 16);
        assert_eq!(std::mem::size_of::<WireSealed>(), 24);
        assert_eq!(std::mem::size_of::<WireEnd>(), 16);
        assert_eq!(std::mem::size_of::<Session>(), 16);
        assert_eq!(std::mem::size_of::<StreamReset>(), 16);
    }

    #[test]
    fn a_session_multiplexes_only_when_it_says_so() {
        assert!(!Session::stated(false, 0, 0).multiplexes());
        assert!(Session {
            flags: S_MULTIPLEX,
            ..Session::stated(false, 0, 0)
        }
        .multiplexes());
        assert_eq!(Session::stated(true, 64, 256).flags, S_MULTIPLEX);
    }

    #[test]
    fn a_reset_is_unprocessed_only_by_the_far_ends_own_flag() {
        let reset = |flags| StreamReset {
            stream: 3,
            code: 7,
            flags,
        };
        assert!(!reset(0).not_processed());
        assert!(reset(RESET_NOT_PROCESSED).not_processed());
    }
}
