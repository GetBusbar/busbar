// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The seven typed faces over the one crossing place: one function per method of each kind. A face builds
//! no call of its own: it hands its arguments to the sdk's packer of the method (`<kind>::pack::<method>`,
//! the host half the `kind!` declaration generates, the reciprocal of the plugin's generated reader) and the
//! call that packer builds to one of `call`'s five. The table index is the sdk's (`<kind>::slot`). One
//! alphabet, one codec: the loader restates no head record, no text or blob position, no slot number.

pub mod auth;
pub mod export;
pub mod hook;
pub mod plane;
pub mod secret;
pub mod store;
pub mod transport;

/// The shared body of every kind's `Proxy`: the bound instance, `bind` and `instance`.
macro_rules! proxy {
    ($Marker:ident) => {
        /// This kind's typed face over one live instance.
        #[derive(Clone)]
        pub struct Proxy {
            to: $crate::call::Bound<busbar_plugin_sdk::ffi::kind::$Marker>,
        }

        impl Proxy {
            /// None when `inst` is an instance of another kind.
            pub fn bind(
                inst: std::sync::Arc<busbar_plugin_sdk::host_side::driver::Instance>,
            ) -> Option<Self> {
                Some(Proxy {
                    to: $crate::call::Bound::bind(inst)?,
                })
            }

            pub fn instance(
                &self,
            ) -> &std::sync::Arc<busbar_plugin_sdk::host_side::driver::Instance> {
                self.to.instance()
            }
        }
    };
}
pub(crate) use proxy;

/// The faces' table indexes are the sdk's slots, and every row of the crossing witness's method table
/// (`call::layout`) is the call the sdk's packer builds (converted from the hand head-record and
/// face-against-packer tests: the heads and positions are the sdk's now, so the table is held to the sdk).
#[cfg(test)]
mod tests {
    use super::*;
    use crate::call::record::Seen;
    use crate::call::{layout, Call};
    use busbar_plugin_sdk::types::{Bytes, KindCode, Pair, Slice, Str};
    use busbar_plugin_sdk::{
        auth as a, export as x, hook as h, plane as p, secret as s, store as st, transport as t,
    };

    /// A live session's token (bit 63 set).
    const SESSION: u64 = (1 << 63) | 7;

    #[test]
    fn the_table_indexes_are_the_contracts_slots() {
        assert_eq!(
            [
                store::READ,
                store::SCAN,
                store::COMMIT,
                store::CLOCK,
                store::INFO
            ],
            [0, 1, 2, 3, 4]
        );
        assert_eq!(secret::RESOLVE, 0);
        assert_eq!(
            [
                auth::VERIFY,
                auth::LOGIN,
                auth::OUTBOUND,
                auth::REFRESH,
                auth::SERVE,
                auth::FRAME,
                auth::VERIFY_IO
            ],
            [0, 1, 2, 3, 4, 5, 6]
        );
        assert_eq!([hook::ON, hook::ON_IO], [0, 1]);
        assert_eq!(
            [export::DELIVER, export::RENDER, export::CONFIRM],
            [0, 1, 2]
        );
        assert_eq!(
            [
                plane::REQUEST,
                plane::UPSTREAM,
                plane::PIECE,
                plane::END,
                plane::REWRITE,
                plane::RENDER,
                plane::ADMIN,
                plane::PROBE,
                plane::DEMUX,
                plane::SELECT_RESOURCES,
                plane::CHANNEL
            ],
            [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10]
        );
        assert_eq!(
            [
                transport::BEGIN,
                transport::INGEST,
                transport::EMIT,
                transport::TIMER,
                transport::DATAGRAM,
                transport::EVENT,
                transport::OFFER
            ],
            [0, 1, 2, 3, 4, 5, 6]
        );
    }

    /// The method bit of a kind's D_METHODS is `1 << slot`: the index the watchdog names an entry by is
    /// the index the crossing place calls.
    #[test]
    fn a_method_bit_is_one_shifted_by_its_slot() {
        assert_eq!(1u64 << auth::SERVE, a::M_SERVE);
        assert_eq!(1u64 << auth::FRAME, a::M_FRAME);
        assert_eq!(1u64 << auth::VERIFY_IO, a::M_VERIFY_IO);
        assert_eq!(1u64 << plane::CHANNEL, p::M_CHANNEL);
        assert_eq!(1u64 << plane::DEMUX, p::M_DEMUX);
        assert_eq!(1u64 << transport::EMIT, t::M_EMIT);
        assert_eq!(1u64 << transport::OFFER, t::M_OFFER);
    }

    /// The loader's own table of the 36 methods, and the watchdog, name every slot as the contract does.
    #[test]
    fn the_method_table_names_each_slot_as_the_contract_does() {
        for (kind, names) in [
            (KindCode::Store, &st::METHODS[..]),
            (KindCode::Secret, &s::METHODS[..]),
            (KindCode::Auth, &a::METHODS[..]),
            (KindCode::Hook, &h::METHODS[..]),
            (KindCode::Export, &x::METHODS[..]),
            (KindCode::Plane, &p::METHODS[..]),
            (KindCode::Transport, &t::METHODS[..]),
        ] {
            for (slot, name) in names.iter().enumerate() {
                let row = layout::method(kind, slot as u8).expect("a row");
                assert_eq!(row.name, *name, "{} slot {slot}", kind.word());
                assert_eq!(crate::watchdog::entry_name(kind, slot as u8), *name);
            }
            assert!(layout::method(kind, names.len() as u8).is_none());
        }
    }

    /// The sdk's packer crossed exactly once, with the call `kind`'s row `slot` states (head bytes, texts,
    /// blobs, and a session exactly when the method runs on one). Answers the call's pair mask.
    fn crosses_as_its_row(
        kind: KindCode,
        slot: u8,
        pack: impl FnOnce(u64, &mut dyn FnMut(&Call<'_>)),
    ) -> u64 {
        let row = layout::method(kind, slot).expect("a row");
        let session = match row.role {
            layout::Role::OnSession | layout::Role::Ends => SESSION,
            _ => 0,
        };
        let mut crossed = 0;
        let mut mask = 0;
        pack(77, &mut |call: &Call<'_>| {
            crossed += 1;
            assert_eq!(call.mono_ns(), 77, "{} {}: mono_ns", kind.word(), row.name);
            assert_eq!(
                layout::check(kind, slot, &Seen::of(session, call, &[])),
                Ok(()),
                "{} {}",
                kind.word(),
                row.name
            );
            mask = call.pair_mask();
        });
        assert_eq!(
            crossed,
            1,
            "{} {}: the packer crossed once",
            kind.word(),
            row.name
        );
        mask
    }

    fn headers() -> [Pair<'static>; 2] {
        [
            Pair {
                name: Str::new("accept"),
                value: Bytes::new(b"*/*"),
            },
            Pair {
                name: Str::new("x-request"),
                value: Bytes::new(b"7"),
            },
        ]
    }

    fn plane_req<'a>(headers: &'a [Pair<'a>]) -> p::PlaneReq<'a> {
        p::PlaneReq {
            route: 3,
            flags: 1,
            auth: 2,
            _r: 0,
            method: Str::new("POST"),
            path: Str::new("/v1/messages"),
            query: Str::new(""),
            headers: Slice::new(headers),
            identity: Bytes::new(b"identity-records"),
            request_id: 0x0102_0304_0506_0708,
            carrier: 9,
            work: Str::new("work-1"),
            ticket_record: Bytes::new(b"ticket"),
        }
    }

    #[test]
    fn every_store_secret_hook_and_export_row_is_the_sdks_call() {
        let bytes = Bytes::new(b"records");
        let k = KindCode::Store;
        crosses_as_its_row(k, store::READ, |at, f| st::pack::read(at, bytes, |c| f(c)));
        crosses_as_its_row(k, store::SCAN, |at, f| st::pack::scan(at, bytes, |c| f(c)));
        crosses_as_its_row(k, store::COMMIT, |at, f| {
            st::pack::commit(at, bytes, |c| f(c))
        });
        crosses_as_its_row(k, store::CLOCK, |at, f| {
            st::pack::clock(at, bytes, |c| f(c))
        });
        crosses_as_its_row(k, store::INFO, |at, f| st::pack::info(at, |c| f(c)));
        crosses_as_its_row(KindCode::Secret, secret::RESOLVE, |at, f| {
            s::pack::resolve(at, bytes, |c| f(c))
        });
        let k = KindCode::Hook;
        crosses_as_its_row(k, hook::ON, |at, f| h::pack::on(at, 3, bytes, |c| f(c)));
        crosses_as_its_row(k, hook::ON_IO, |at, f| {
            h::pack::on_io(at, 3, bytes, |c| f(c))
        });
        let k = KindCode::Export;
        crosses_as_its_row(k, export::DELIVER, |at, f| {
            x::pack::deliver(at, 4, 0x1122_3344_5566_7788, 2, 9, bytes, |c| f(c))
        });
        crosses_as_its_row(k, export::RENDER, |at, f| {
            x::pack::render(at, 2, bytes, |c| f(c))
        });
        crosses_as_its_row(k, export::CONFIRM, |at, f| {
            x::pack::confirm(at, 8, |c| f(c))
        });
    }

    #[test]
    fn every_auth_row_is_the_sdks_call_and_verify_marks_its_headers() {
        let headers = headers();
        let req = a::AuthReq {
            flags: a::REQ_ISSUED_LOOKED_UP,
            _r: 0,
            method: Str::new("POST"),
            path: Str::new("/v1/chat"),
            query: Str::new("a=b"),
            authority: Str::new("gw.example"),
            headers: Slice::new(&headers),
            peer: Str::new("10.0.0.9:443"),
            tls_peer_cert: Bytes::new(b"cert"),
            body: Bytes::new(b"body"),
            issued: Bytes::new(b"issued"),
            now_s: 1_800_000_000,
        };
        let k = KindCode::Auth;
        let mask = crosses_as_its_row(k, auth::VERIFY, |at, f| a::pack::verify(at, &req, |c| f(c)));
        assert_eq!(mask, 0b1, "the headers (blob 0) are the one pair list");
        let bytes = Bytes::new(b"records");
        crosses_as_its_row(k, auth::LOGIN, |at, f| {
            a::pack::login(at, 2, bytes, |c| f(c))
        });
        crosses_as_its_row(k, auth::OUTBOUND, |at, f| {
            a::pack::outbound(at, bytes, |c| f(c))
        });
        crosses_as_its_row(k, auth::REFRESH, |at, f| a::pack::refresh(at, |c| f(c)));
        crosses_as_its_row(k, auth::SERVE, |at, f| a::pack::serve(at, bytes, |c| f(c)));
        crosses_as_its_row(k, auth::FRAME, |at, f| a::pack::frame(at, bytes, |c| f(c)));
        crosses_as_its_row(k, auth::VERIFY_IO, |at, f| {
            a::pack::verify_io(at, bytes, |c| f(c))
        });
    }

    #[test]
    fn every_plane_row_is_the_sdks_call_and_the_pair_lists_are_marked() {
        let headers = headers();
        let req = plane_req(&headers);
        let body = Bytes::new(b"{\"model\":\"m\"}");
        let target = p::Target {
            attempt: 2,
            flags: 1,
            protocol: Str::new("openai"),
            member: Str::new("m"),
            base_path: Str::new("/v1"),
            upstream: Str::new("primary"),
            provider: Str::new("mock"),
            params: Slice::new(&headers),
            admission: Bytes::new(b"admission"),
        };
        let k = KindCode::Plane;
        let mask = crosses_as_its_row(k, plane::REQUEST, |at, f| {
            p::pack::request(at, &req, body, |c| f(c))
        });
        assert_eq!(mask, 0b1, "the headers (blob 0) are the one pair list");
        crosses_as_its_row(k, plane::RENDER, |at, f| {
            p::pack::render(at, &req, 4, body, |c| f(c))
        });
        crosses_as_its_row(k, plane::SELECT_RESOURCES, |at, f| {
            p::pack::select_resources(at, 2, &req, body, |c| f(c))
        });
        for slot in [plane::UPSTREAM, plane::PROBE, plane::CHANNEL] {
            let mask = crosses_as_its_row(k, slot, |at, f| match slot {
                plane::UPSTREAM => p::pack::upstream(at, &target, |c| f(c)),
                plane::PROBE => p::pack::probe(at, &target, |c| f(c)),
                _ => p::pack::channel(at, &target, |c| f(c)),
            });
            assert_eq!(mask, 0b1, "the params (blob 0) are the one pair list");
        }
        crosses_as_its_row(k, plane::PIECE, |at, f| {
            p::pack::piece(at, 1, 2, 4, body, |c| f(c))
        });
        crosses_as_its_row(k, plane::END, |at, f| p::pack::end(at, |c| f(c)));
        crosses_as_its_row(k, plane::REWRITE, |at, f| {
            p::pack::rewrite(at, body, |c| f(c))
        });
        crosses_as_its_row(k, plane::ADMIN, |at, f| {
            p::pack::admin(at, 5, body, |c| f(c))
        });
        let mask = crosses_as_its_row(k, plane::DEMUX, |at, f| {
            p::pack::demux(at, Str::new("session-key"), body, |c| f(c))
        });
        assert_eq!(mask, 0, "a byte blob is never marked a pair list");
    }

    #[test]
    fn every_transport_row_is_the_sdks_call_and_emit_carries_one_blob_per_piece() {
        let conn = t::ConnInfo {
            role: t::ROLE_SERVER,
            flags: t::CONN_ACCEPT,
            alpn: Str::new("h2"),
            sni: Str::new("gw.example"),
            peer: Str::new("10.0.0.9:51000"),
            local: Str::new("10.0.0.1:443"),
            tls_peer_cert: Bytes::new(b"cert"),
            leftover: Bytes::new(b"PRI * HTTP/2.0"),
            head: Bytes::new(b""),
            local_fingerprint: Str::new("sha256:ab"),
            mono_ns: 77,
        };
        let k = KindCode::Transport;
        let bytes = Bytes::new(b"bytes");
        crosses_as_its_row(k, transport::BEGIN, |at, f| {
            t::pack::begin(at, &conn, |c| f(c))
        });
        crosses_as_its_row(k, transport::INGEST, |at, f| {
            t::pack::ingest(at, bytes, |c| f(c))
        });
        let lent = [
            Bytes::new(b"head"),
            Bytes::new(b"body"),
            Bytes::EMPTY,
            Bytes::EMPTY,
        ];
        for n in 0..=lent.len() {
            crosses_as_its_row(k, transport::EMIT, |at, f| {
                t::pack::emit(at, 5, t::E_HEAD, 0, 0, Slice::new(&lent[..n]), |c| f(c))
            });
        }
        crosses_as_its_row(k, transport::TIMER, |at, f| t::pack::timer(at, |c| f(c)));
        crosses_as_its_row(k, transport::DATAGRAM, |at, f| {
            t::pack::datagram(at, 6, 1, bytes, |c| f(c))
        });
        crosses_as_its_row(k, transport::EVENT, |at, f| {
            t::pack::event(at, 1, bytes, |c| f(c))
        });
        crosses_as_its_row(k, transport::OFFER, |at, f| t::pack::offer(at, 1, |c| f(c)));
    }
}
