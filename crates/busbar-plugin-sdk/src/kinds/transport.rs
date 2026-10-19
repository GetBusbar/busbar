// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Transport plugin kind (`Transport` trait, `transport` module, wire records, and host proxy).

#[cfg(feature = "host")]
macro_rules! transport_session_pair {
    ($name:ident, $deferred:ident, $bit:expr, ($($arg:ident: $ty:ty),*), |$self:ident, $lease:ident| $body:expr) => {
        pub fn $name<'o>(
            &mut $self,
            buf: &'o mut crate::host_side::out_bufs::HostOut,
            $($arg: $ty),*
        ) -> Result<crate::host_side::answer::Answer<'o>, crate::fail::CallError> {
            crate::host_side::proxy::sync(
                &$self.inst,
                crate::host_side::proxy::entry($bit),
                buf,
                |$lease| $body,
            )
        }
        pub fn $deferred<'o>(
            &mut $self,
            buf: &'o mut crate::host_side::out_bufs::HostOut,
            $($arg: $ty),*
        ) -> Result<crate::host_side::answer::DeferredAnswer<'o>, crate::fail::CallError> {
            crate::host_side::proxy::sync_deferred(
                &$self.inst,
                crate::host_side::proxy::entry($bit),
                buf,
                |$lease| $body,
            )
        }
    };
}

crate::kind! {
    /// Framing transport turning bytes or datagrams into streams and back; core owns sockets, TLS/DTLS, and listeners.
    pub trait Transport: kind = 7, abi = 1, session {
        views {
        /// Connection/datagram session parameters (`ROLE_SERVER`, `ROLE_CLIENT`, or `ROLE_DATAGRAM`).
        /// `local_fingerprint` carries the host DTLS cert fingerprint for `ROLE_DATAGRAM`; `head` carries upgrade or datagram-dial records.
        pub struct ConnInfo<'a> {
            pub role: u32,
            pub flags: u32,
            pub alpn: crate::types::Str<'a>,
            pub sni: crate::types::Str<'a>,
            pub peer: crate::types::Str<'a>,
            pub local: crate::types::Str<'a>,
            pub tls_peer_cert: crate::types::Bytes<'a>,
            pub leftover: crate::types::Bytes<'a>,
            pub head: crate::types::Bytes<'a>,
            pub local_fingerprint: crate::types::Str<'a>,
            pub mono_ns: u64,
        }
        }
        pods {
        pub struct CloseRec {
            pub how: u32,
            pub _r: u32,
        }
        pub struct WakeAt {
            pub mono_ns: u64,
        }
        /// Stream header record (tail = nested `H_*` + `PAIR*`; datagram streams state `kind`/`label` and `opening-pending`).
        pub struct StreamHead {
            pub stream: u64,
            pub flags: u32,
            pub _r: u32,
        }
        /// Stream body chunk (`flags` = 0 for byte streams, or `MSG_TEXT`/`MSG_BINARY` + `MSG_FIN` for message streams).
        pub struct StreamBody {
            pub stream: u64,
            pub flags: u32,
            pub _r: u32,
        }
        /// Stream reset (`RESET_NOT_PROCESSED` guarantees the far end did not act on the stream, permitting safe retry).
        pub struct StreamReset {
            pub stream: u64,
            pub code: u32,
            pub flags: u32,
        }
        /// Required first record after token in `begin`: declares `S_MULTIPLEX` and inbound flow-control windows (`emit(E_CONSUMED)`).
        pub struct SessionRec {
            pub flags: u32,
            pub stream_window: u32,
            pub conn_window: u32,
            pub _r: u32,
        }
        /// Per-stream outbound backpressure signal (`STREAM_FULL` / `STREAM_WRITABLE`).
        pub struct StreamFlow {
            pub stream: u64,
        }
        /// Wire output slice for `stream` (`WIRE_PAYLOAD` or `WIRE_CONTROL`; stream 0 is control-only).
        /// Non-empty tail; validated by `crate::wire::Wire` (rules L1-L3).
        pub struct WirePart {
            pub stream: u64,
            pub class: u32,
            pub _r: u32,
        }
        /// Placeholder instructing core to splice `offset..offset+len` of sealed head slot `slot` into control output (rule L9).
        /// Every sealed slot must be covered contiguously and in order before payload or `WIRE_END`.
        pub struct WireSealed {
            pub stream: u64,
            pub slot: u32,
            pub offset: u32,
            pub len: u32,
            pub _r: u32,
        }
        /// Marks the end of wire output for `stream` (`END_FLUSH`, `END_SHUTDOWN`, or `END_FAILED`; `arg` = `END_NO_BODY` or diagnostic).
        /// Enforces L4-L8: never emit a message-completing unit before core calls `emit(E_END)` / `emit(E_REFUSE)`.
        pub struct WireEnd {
            pub stream: u64,
            pub how: u32,
            pub arg: u32,
        }
        /// Outbound datagram on `path` (`DG_SECURED` seals through core's DTLS layer; tail = payload).
        pub struct SendTo {
            pub path: u32,
            pub flags: u32,
        }
        /// `EV_PATH` payload (`flags` = `PATH_*`; tail = remote `ip:port`).
        pub struct PathRec {
            pub path: u32,
            pub flags: u32,
        }
        /// `EV_KEYING` payload (tail = exported keying material, zeroized with the buffer by core).
        pub struct KeyingRec {
            pub path: u32,
            pub profile: u32,
        }
        /// Request DTLS on `path` (`DTLS_CLIENT`/`DTLS_SERVER`) pinned to the far cert digest (`FP_*`; empty digest faults).
        pub struct SecureRec {
            pub path: u32,
            pub role: u32,
            pub alg: u32,
            pub digest_len: u32,
        }
        /// Bind (`from = 0`) or rebind (`from` -> `path`) the session's active datagram path.
        pub struct PathReqRec {
            pub path: u32,
            pub from: u32,
        }
        /// `D_SCHEME` header: default port and `SCH_*` flags.
        pub struct SchemeRec {
            pub default_port: u32,
            pub flags: u32,
        }
        }
        tags {
            CLOSE = 0x0101;
            WAKE_AT = 0x0102;
            /// Protocol upgrade handoff (`UPGRADE` protocol text + `LEFTOVER` bytes; valid only on `emit(E_HEAD)` 101).
            UPGRADE = 0x0103;
            LEFTOVER = 0x0104;
            STREAM_HEAD = 0x0105;
            STREAM_BODY = 0x0106;
            STREAM_END = 0x0107;
            STREAM_RESET = 0x0108;
            STREAM_TRAILERS = 0x0109;
            STREAM_OPENED = 0x010A;
            /// Datagram output, DTLS pin request, and local rendezvous description.
            SEND_TO = 0x010D;
            SECURE = 0x010E;
            RENDEZVOUS = 0x010F;
            PATH_BIND = 0x0112;
            PATH_REBIND = 0x0113;
            /// `offer` ALPN protocol id (`1..=255B`, preference order; `ROLE_CLIENT` may follow with default `PAIR*`).
            ALPN = 0x0114;
            /// Outbound per-stream backpressure (`STREAM_FULL` pauses emits on that stream until `STREAM_WRITABLE` or stall reset).
            STREAM_FULL = 0x0115;
            STREAM_WRITABLE = 0x0116;
            /// `EV_PATH` argument record (`PathRec` + remote address).
            EVENT_PATH = 0x0117;
            /// `EV_KEYING` argument record (`KeyingRec` + keying material).
            EVENT_KEYING = 0x0118;
            /// Wire output records (`WirePart`, `WireEnd`, `WireSealed`).
            WIRE_PART = 0x0119;
            WIRE_END = 0x011A;
            WIRE_SEALED = 0x011B;
            /// `SessionRec` emitted first in `begin`.
            SESSION = 0x011C;
            /// Empty record from `emit(E_HEAD)` on stream 0: connection cannot open another stream; core retries elsewhere.
            STREAM_BUSY = 0x011D;
            /// Empty record indicating the far end is draining (no new streams; existing streams finish).
            NO_NEW_STREAMS = 0x011E;
            /// Datagram remote address (`ip:port`) submitted for egress-guard validation (max 64 live paths).
            PATH_TARGET = 0x011F;
            /// Return-routability proof claim on `path` (`PathReqRec`, `from = 0`); core accepts it only for a path it has both sent to and received on.
            PATH_PROVEN = 0x0120;
            /// Required `U32Rec` in every `ingest`/`timer` answer reporting bytes consumed (two consecutive `0`s on non-empty input fault).
            /// Unconsumed bytes on dialled connections close the session to prevent request desync.
            TAKEN = 0x0121;
            /// Upgrade target protocol name.
            D_PROTOCOL = 0x0181;
            /// Initial listener slot name (`1..=128B` ASCII alnum/`_`/`-`, max 64; requires `FB_SERVER`, forbids `FB_DATAGRAM`).
            D_LISTENER_SLOT = 0x0182;
            /// URL scheme served/dialed (`SchemeRec` + `[a-z][a-z0-9+.-]{0,31}`, max 8).
            D_SCHEME = 0x0183;
            /// HTTP upgrade token (`1..=64B`, max 4, case-insensitive).
            D_UPGRADE_WORD = 0x0184;
            /// Empty marker indicating message-framed (`MSG_*`) rather than byte-stream transport.
            D_MESSAGES = 0x0185;
            /// Lowercase upgrade header owned by this transport (max 16).
            D_OWNED_HEAD = 0x0186;
            /// Opt-in markers for `E_IDLE`, `E_FLUSH`, and `E_PACED`.
            D_IDLE = 0x0187;
            D_FLUSH = 0x0188;
            D_PACED = 0x0189;
        }
        consts {
            REQUIRED: u64 = 0b1;
            ROLE_SERVER: u32 = 1;
            ROLE_CLIENT: u32 = 2;
            ROLE_DATAGRAM: u32 = 3;
            CONN_ACCEPT: u32 = 1;
            CONN_DIAL: u32 = 2;
            CONN_UPGRADED: u32 = 4;
            CLOSE_GRACEFUL: u32 = 1;
            CLOSE_ABORT: u32 = 2;
            SH_END_STREAM: u32 = 1;
            MSG_TEXT: u32 = 1;
            MSG_BINARY: u32 = 2;
            MSG_FIN: u32 = 4;
            /// `emit` piece bitflags: subset of `E_TOGETHER` (`HEAD`/`BODY`/`TRAILERS`/`END`) in fixed order,
            /// or one standalone control piece (`RESET`/`REFUSE`/`CLOSE`/`CONSUMED`/`IDLE`/`FLUSH`); `E_PACED` pairs with `E_BODY`.
            E_HEAD: u32 = 1;
            E_BODY: u32 = 2;
            E_TRAILERS: u32 = 4;
            E_END: u32 = 8;
            E_RESET: u32 = 16;
            E_REFUSE: u32 = 32;
            E_CLOSE: u32 = 64;
            /// Flow-control credit (`S_MULTIPLEX` only): engine consumed `credit` inbound bytes on `stream`.
            E_CONSUMED: u32 = 128;
            /// Idle housekeeping notice (`D_IDLE` `ROLE_SERVER` only): release and wipe per-message buffers.
            E_IDLE: u32 = 256;
            /// Discard queued unsent media frames on `stream` (`D_FLUSH` datagram sessions only).
            E_FLUSH: u32 = 512;
            /// Pace this media frame by its media clock (`D_PACED` with `E_BODY` only).
            E_PACED: u32 = 1024;
            E_TOGETHER: u32 = 1 | 2 | 4 | 8;
            E_REFUSE_HEAD_SENT: u32 = 1 << 16;
            /// `SessionRec.flags`: connection multiplexes concurrent streams.
            S_MULTIPLEX: u32 = 1;
            /// `StreamReset.flags`: far end guarantees stream was not processed.
            RESET_NOT_PROCESSED: u32 = 1;
            /// `E_CLOSE` reasons (`1`, `3`, `6`, `7` retired) and core stall-reset code.
            CR_NORMAL: u32 = 0;
            CR_DRAIN: u32 = 2;
            CR_REVOKED: u32 = 4;
            CR_TIMEOUT: u32 = 5;
            RESET_STALLED: u32 = 0xFFFF_0001;
            FB_SERVER: u64 = 1;
            FB_CLIENT: u64 = 2;
            FB_DATAGRAM: u64 = 4;
            USES_HEAD: u64 = crate::vocab::head1::FP;
            FB_RETIRED: u64 = 8;
            WIRE_CONTROL: u32 = 1;
            WIRE_PAYLOAD: u32 = 2;
            END_FLUSH: u32 = 1;
            END_SHUTDOWN: u32 = 2;
            END_FAILED: u32 = 3;
            /// `WireEnd.arg`: protocol carries no body for this answer (e.g. HEAD, 204, 304).
            END_NO_BODY: u32 = 1;
            DG_SECURED: u32 = 1;
            EV_PATH: u32 = 1;
            EV_KEYING: u32 = 2;
            EV_RENDEZVOUS: u32 = 3;
            PATH_NEW: u32 = 1;
            PATH_GONE: u32 = 2;
            PATH_BOUND: u32 = 4;
            PATH_VERIFIED: u32 = 8;
            DTLS_CLIENT: u32 = 1;
            DTLS_SERVER: u32 = 2;
            /// `EV_PATH` flag: core refused a `PATH_PROVEN`, `PATH_BIND` or `SECURE` for the path, or gave its DTLS association up (fingerprint mismatch or timeout); the path itself stays.
            PATH_REJECTED: u32 = 16;
            /// Accepted certificate digest algorithms (`sha-1` is refused).
            FP_SHA256: u32 = 1;
            FP_SHA384: u32 = 2;
            FP_SHA512: u32 = 3;
            /// `EV_PATH` flag: `PATH_TARGET` address refused by egress guard.
            PATH_DENIED: u32 = 32;
            M_BEGIN: u64 = 1 << 0;
            M_INGEST: u64 = 1 << 1;
            M_EMIT: u64 = 1 << 2;
            M_TIMER: u64 = 1 << 3;
            M_DATAGRAM: u64 = 1 << 4;
            M_EVENT: u64 = 1 << 5;
            M_OFFER: u64 = 1 << 6;
            SCH_TLS: u32 = 1;
            SCH_DATAGRAM: u32 = 2;
        }
        retired { 0x0100, 0x010B, 0x010C, 0x0110, 0x0111, 0x0180 }
        added {
            tags {
                /// Opt-in describe flag (empty body): transport may emit core 2.3 `ANSWER_SLAB` (`0x0063`) answers.
                D_ANSWER_SLAB = 0x018A, since = 2, absent = not_stated;
            }
            consts {}
        }
        /// Open a connection or datagram session; emits `SESSION` first after token, plus optional preface/`RENDEZVOUS`.
        sync open fn begin(&self, h: &Host, conn: &ConnInfo<'_>, out: &mut Out<'_>) -> Result<Session, Fail>;
        /// Feed inbound bytes (empty = EOF); answer must include exactly one `TAKEN` record.
        sync fn ingest(&self, h: &Host, s: &mut Session, bytes: Bytes<'_>, out: &mut Out<'_>) -> Result<(), Fail> { let _ = (h, s, bytes, out); Err(crate::fail::Fail::unsupported()) }
        /// Emit outbound stream pieces (`pieces` bitset + `parts`) or control notices; `stream == 0` with `E_HEAD` opens a client stream.
        /// Client heads arrive signed: only derive deadline (`H_BUDGET_NS`), length (`H_BODY_LEN`), or RFC 6455 handshake headers.
        sync fn emit(&self, h: &Host, s: &mut Session, stream: u64, pieces: u32, arg: u32, credit: u64, parts: Slice<'_, Bytes<'_>>, out: &mut Out<'_>) -> Result<(), Fail> { let _ = (h, s, stream, pieces, arg, credit, parts, out); Err(crate::fail::Fail::unsupported()) }
        /// Handle a `WAKE_AT` deadline; answer must include `TAKEN(0)`.
        sync fn timer(&self, h: &Host, s: &mut Session, out: &mut Out<'_>) -> Result<(), Fail> { let _ = (h, s, out); Err(crate::fail::Fail::unsupported()) }
        /// Process an inbound datagram on `path` (`DG_SECURED` if opened by core's DTLS layer).
        sync fn datagram(&self, h: &Host, s: &mut Session, path: u32, flags: u32, bytes: Bytes<'_>, out: &mut Out<'_>) -> Result<(), Fail> { let _ = (h, s, path, flags, bytes, out); Err(crate::fail::Fail::unsupported()) }
        /// Process a core datagram event (`EV_PATH`, `EV_KEYING`, or `EV_RENDEZVOUS`).
        sync fn event(&self, h: &Host, s: &mut Session, ev: u32, arg: Bytes<'_>, out: &mut Out<'_>) -> Result<(), Fail> { let _ = (h, s, ev, arg, out); Err(crate::fail::Fail::unsupported()) }
        /// Purely declare preferred `ALPN*` ids for `role`, plus up to 8 static default `PAIR*` headers on `ROLE_CLIENT`.
        sync fn offer(&self, h: &Host, role: u32, out: &mut Out<'_>) -> Result<(), Fail> { let _ = (h, role, out); Err(crate::fail::Fail::unsupported()) }

        extras {
            /// Connection is carried over TLS (accepted TLS listener, TLS-upgraded connection, or
            /// TLS-dialled upstream). Optional additive `ConnInfo.flags` bit: hosts that set it
            /// distinguish TLS with empty ALPN from cleartext (including `h2c`); plugins that
            /// ignore unknown bits remain unaffected.
            pub const CONN_TLS: u32 = 8;

            /// Host-side typed proxy for a transport plugin instance.
            #[cfg(feature = "host")]
            pub struct Proxy {
                // Drop order invariant: drop `live` first so `inst` drops the final `Arc` under the close entry guard.
                live: std::sync::Arc<crate::ffi::host::Instance<Marker>>,
                inst: std::sync::Arc<crate::host_side::driver::Instance>,
            }

            #[cfg(feature = "host")]
            impl Proxy {
                /// Bind to a transport instance; returns `None` if `inst` is another kind.
                pub fn bind(inst: std::sync::Arc<crate::host_side::driver::Instance>) -> Option<Self> {
                    let live = inst.live::<Marker>()?;
                    Some(Proxy { inst, live })
                }

                pub fn instance(&self) -> &std::sync::Arc<crate::host_side::driver::Instance> {
                    &self.inst
                }

                fn open_call(&self, conn: &ConnInfo<'_>, lease: &mut crate::ffi::host::OutLease) -> (crate::types::Status, Option<crate::ffi::host::Session<Marker>>) {
                    pack::begin(crate::host_side::proxy::now(), conn, |call| self.live.open_session(slot::begin, call, lease))
                }

                fn wrap_session(&self, session: Option<crate::ffi::host::Session<Marker>>) -> Option<SessionHandle> {
                    session.map(|session| SessionHandle { inst: std::sync::Arc::clone(&self.inst), session })
                }

                pub fn begin<'o>(&self, buf: &'o mut crate::host_side::out_bufs::HostOut, conn: &ConnInfo<'_>) -> Result<(Option<SessionHandle>, crate::host_side::answer::Answer<'o>), crate::fail::CallError> {
                    let (s, a) = crate::host_side::proxy::opener::<Marker>(&self.inst, crate::host_side::proxy::entry(M_BEGIN), buf, |lease| self.open_call(conn, lease))?;
                    Ok((self.wrap_session(s), a))
                }

                /// Deferred-envelope counterpart of [`Self::begin`] for single-pass decoding
                /// via [`crate::host_side::codec::transport::decode_unwalked_batch`].
                pub fn begin_deferred<'o>(&self, buf: &'o mut crate::host_side::out_bufs::HostOut, conn: &ConnInfo<'_>) -> Result<(Option<SessionHandle>, crate::host_side::answer::DeferredAnswer<'o>), crate::fail::CallError> {
                    let (s, a) = crate::host_side::proxy::opener_deferred::<Marker>(&self.inst, crate::host_side::proxy::entry(M_BEGIN), buf, |lease| self.open_call(conn, lease))?;
                    Ok((self.wrap_session(s), a))
                }

                pub fn offer<'o>(&self, buf: &'o mut crate::host_side::out_bufs::HostOut, role: u32) -> Result<crate::host_side::answer::Answer<'o>, crate::fail::CallError> {
                    crate::host_side::proxy::sync(&self.inst, crate::host_side::proxy::entry(M_OFFER), buf, |lease| {
                        pack::offer(crate::host_side::proxy::now(), role, |call| self.live.call(slot::offer, call, lease))
                    })
                }
            }

            /// Live host-side transport session (`Send`, `!Sync`, `!Clone`); `Drop` cancels the session.
            /// Field order is drop order: `session` cancels while `inst` still holds the slot.
            #[cfg(feature = "host")]
            pub struct SessionHandle {
                session: crate::ffi::host::Session<Marker>,
                inst: std::sync::Arc<crate::host_side::driver::Instance>,
            }

            #[cfg(feature = "host")]
            impl SessionHandle {
                pub fn instance(&self) -> &std::sync::Arc<crate::host_side::driver::Instance> {
                    &self.inst
                }

                transport_session_pair!(ingest, ingest_deferred, M_INGEST, (bytes: &[u8]), |self, lease| {
                    pack::ingest(crate::host_side::proxy::now(), crate::types::Bytes::new(bytes), |call| self.session.call(slot::ingest, call, lease))
                });
                transport_session_pair!(emit, emit_deferred, M_EMIT, (stream: u64, pieces: u32, arg: u32, credit: u64, parts: &[crate::types::Bytes<'_>]), |self, lease| {
                    pack::emit(crate::host_side::proxy::now(), stream, pieces, arg, credit, crate::types::Slice::new(parts), |call| self.session.call(slot::emit, call, lease))
                });
                transport_session_pair!(timer, timer_deferred, M_TIMER, (), |self, lease| {
                    pack::timer(crate::host_side::proxy::now(), |call| self.session.call(slot::timer, call, lease))
                });
                transport_session_pair!(datagram, datagram_deferred, M_DATAGRAM, (path: u32, flags: u32, bytes: &[u8]), |self, lease| {
                    pack::datagram(crate::host_side::proxy::now(), path, flags, crate::types::Bytes::new(bytes), |call| self.session.call(slot::datagram, call, lease))
                });
                transport_session_pair!(event, event_deferred, M_EVENT, (ev: u32, arg: &[u8]), |self, lease| {
                    pack::event(crate::host_side::proxy::now(), ev, crate::types::Bytes::new(arg), |call| self.session.call(slot::event, call, lease))
                });
            }
        }
    }
}

/// The parts a `ConnInfo` puts in a call: its fields', in order (`kind!` lists them as `FIELD_PARTS`).
impl crate::call::Parts for transport::ConnInfo<'_> {
    const PARTS: &'static [crate::call::Part] = Self::FIELD_PARTS;
}

#[cfg(test)]
mod tests {
    use super::transport::{self as t, tag};
    use crate::records::{Pod, Records, Reply, Writer};
    use crate::types::{Bytes, KindCode, Str};

    #[test]
    fn the_output_model_has_its_numbers_and_retired_tags_stay_retired() {
        assert_eq!(
            (tag::WIRE_PART, tag::WIRE_END, tag::WIRE_SEALED),
            (0x0119, 0x011A, 0x011B)
        );
        assert_eq!(
            (tag::SESSION, tag::STREAM_BUSY, tag::NO_NEW_STREAMS),
            (0x011C, 0x011D, 0x011E)
        );
        assert_eq!(tag::D_PROTOCOL, 0x0181);
        assert_eq!(tag::D_LISTENER_SLOT, 0x0182);
        assert_eq!(
            t::RETIRED_TAGS,
            [0x0100, 0x010B, 0x010C, 0x0110, 0x0111, 0x0180]
        );
        for retired in t::RETIRED_TAGS {
            assert!(!tag::LIST.contains(retired));
        }
        assert_eq!(core::mem::size_of::<t::WirePart>(), 16);
        assert_eq!(core::mem::size_of::<t::WireSealed>(), 24);
        assert_eq!(core::mem::size_of::<t::WireEnd>(), 16);
        assert_eq!(core::mem::size_of::<t::SessionRec>(), 16);
        assert_eq!(
            t::E_TOGETHER,
            t::E_HEAD | t::E_BODY | t::E_TRAILERS | t::E_END
        );
    }

    #[test]
    fn taken_is_the_next_answer_number_and_no_retired_one() {
        assert_eq!(tag::TAKEN, 0x0121);
        assert_eq!(tag::PATH_PROVEN + 1, tag::TAKEN);
        assert!(tag::LIST.contains(&tag::TAKEN));
        assert!(!t::RETIRED_TAGS.contains(&tag::TAKEN));
    }

    /// `emit` crosses as the layout states: stream, pieces, arg and credit in `head`, one blob per piece.
    #[test]
    fn emit_packs_its_pieces_in_order() {
        let parts = [Bytes::new(b"head"), Bytes::new(b"body"), Bytes::EMPTY];
        t::pack::emit(
            11,
            7,
            t::E_HEAD | t::E_BODY | t::E_END,
            0,
            0,
            crate::types::Slice::new(&parts),
            |call| {
                assert_eq!(call.mono_ns(), 11);
                assert_eq!(call.head().len(), 24);
                assert_eq!(&call.head()[..8], &7u64.to_le_bytes());
                assert_eq!(
                    &call.head()[8..12],
                    &(t::E_HEAD | t::E_BODY | t::E_END).to_le_bytes()
                );
                assert_eq!(call.blobs().len(), 3);
                assert_eq!(call.blobs()[1].get(), b"body");
            },
        );
    }

    #[test]
    fn the_method_bits_follow_declaration_order() {
        let bits = [
            t::M_BEGIN,
            t::M_INGEST,
            t::M_EMIT,
            t::M_TIMER,
            t::M_DATAGRAM,
            t::M_EVENT,
            t::M_OFFER,
        ];
        assert_eq!(bits, [1, 2, 4, 8, 16, 32, 64]);
        assert_eq!(t::ALL, 0x7F);
        assert_eq!(t::KIND, KindCode::Transport);
        assert_eq!(t::ABI, crate::versions::TRANSPORT);
        assert_eq!(crate::versions::abi_of(t::KIND), t::ABI);
    }

    /// E_REFUSE's arg is a status in bits 0..=15 plus E_REFUSE_HEAD_SENT, so the flag never touches a status.
    #[test]
    fn the_refuse_flag_sits_above_the_status_bits() {
        assert_eq!(t::E_REFUSE_HEAD_SENT & 0xFFFF, 0);
        assert_eq!((599 | t::E_REFUSE_HEAD_SENT) & 0xFFFF, 599);
    }

    /// Verifies `ConnInfo` has no hidden padding bytes.
    #[test]
    fn conn_info_has_no_padding() {
        let strs = 5 * size_of::<Str<'_>>();
        let bytes = 3 * size_of::<Bytes<'_>>();
        assert_eq!(size_of::<t::ConnInfo<'_>>(), 2 * 4 + strs + bytes + 8);
    }

    fn round_trip<T: Pod>(v: T, size: usize) {
        assert_eq!(size_of::<T>(), size);
        let mut out = Reply::new();
        out.put_pod_tail(tag::SEND_TO, &v, b"tail")
            .expect("one record fits");
        let rec = Records::new(out.as_bytes())
            .next_rec()
            .expect("one record")
            .expect("well framed");
        let (back, tail) = rec.pod_tail::<T>().expect("the pod and its tail");
        assert_eq!(back.as_bytes(), v.as_bytes());
        assert_eq!(tail, b"tail");
    }

    #[test]
    fn every_pod_has_its_frozen_size_and_reads_back() {
        round_trip(
            t::CloseRec {
                how: t::CLOSE_ABORT,
                _r: 0,
            },
            8,
        );
        round_trip(t::WakeAt { mono_ns: u64::MAX }, 8);
        let head = t::StreamHead {
            stream: 1,
            flags: t::SH_END_STREAM,
            _r: 0,
        };
        round_trip(head, 16);
        let body = t::StreamBody {
            stream: 3,
            flags: t::MSG_TEXT | t::MSG_FIN,
            _r: 0,
        };
        round_trip(body, 16);
        let reset = t::StreamReset {
            stream: 5,
            code: t::RESET_STALLED,
            flags: 0,
        };
        round_trip(reset, 16);
        round_trip(t::StreamFlow { stream: 7 }, 8);
        round_trip(
            t::SendTo {
                path: 1,
                flags: t::DG_SECURED,
            },
            8,
        );
        let path = t::PathRec {
            path: 2,
            flags: t::PATH_NEW | t::PATH_VERIFIED,
        };
        round_trip(path, 8);
        round_trip(
            t::KeyingRec {
                path: 2,
                profile: 1,
            },
            8,
        );
        let secure = t::SecureRec {
            path: 2,
            role: t::DTLS_CLIENT,
            alg: t::FP_SHA256,
            digest_len: 32,
        };
        round_trip(secure, 16);
        round_trip(t::PathReqRec { path: 3, from: 2 }, 8);
    }
}
