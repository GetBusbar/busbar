// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A MIN-3 datagram-only transport fixture shaped like transport-webrtc's accept side: it declares no
//! M_INGEST, because core drives a ROLE_DATAGRAM session through `datagram`, `timer`, `event` and `emit`
//! and never `ingest`s it (busbar-core-connector datagram/session.rs). `begin` states the session and
//! waits for the far end's offer; `emit(E_CLOSE)` is the goodbye core sends. No `unsafe`: the glue is
//! `plugin!`'s output only.

use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::need::ChainBytes;
use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
use busbar_plugin_sdk::records::{Out, Writer};
use busbar_plugin_sdk::transport::{self as tp, ConnInfo};
use busbar_plugin_sdk::types::{Bytes, Slice};

use busbar_plugin_sdk::Transport;

use busbar_plugin_sdk::fail::{failed, refused};
use busbar_plugin_sdk::transport::tag;

/// The datagram framer: no settings.
pub struct Datagram;

/// One accepted datagram session, waiting for the offer.
pub struct DatagramSession;

impl Open for Datagram {
    async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
        Ok(Datagram)
    }

    fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        Ok(())
    }

    fn describe(d: &mut Describe<'_>) {
        d.methods(tp::M_BEGIN | tp::M_EMIT | tp::M_TIMER | tp::M_DATAGRAM | tp::M_EVENT)
            .facts(tp::FB_DATAGRAM)
            .schema(r#"{"type":"object"}"#);
    }
}

fn full<T>(_: T) -> Fail {
    Fail::failed(failed::F_LIMIT)
}

impl Transport for Datagram {
    type Session = DatagramSession;

    fn begin(
        &self,
        _h: &Host,
        conn: &ConnInfo<'_>,
        out: &mut Out<'_>,
    ) -> Result<DatagramSession, Fail> {
        if conn.role != tp::ROLE_DATAGRAM {
            return Err(Fail::refused_because(
                refused::R_UNSUPPORTED,
                "fixture: a datagram framer begins datagram sessions only",
            ));
        }
        out.put_pod(
            tag::SESSION,
            &tp::SessionRec {
                flags: 0,
                stream_window: 0,
                conn_window: 0,
                _r: 0,
            },
        )
        .map_err(full)?;
        Ok(DatagramSession)
    }

    fn emit(
        &self,
        _h: &Host,
        _s: &mut DatagramSession,
        _stream: u64,
        pieces: u32,
        _arg: u32,
        _credit: u64,
        _parts: Slice<'_, Bytes<'_>>,
        _out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        // Before the offer there is nothing to say goodbye on: a close writes nothing.
        if pieces & tp::E_CLOSE != 0 {
            return Ok(());
        }
        Err(Fail::refused_because(
            refused::R_INVALID,
            "fixture: no stream is open before the offer",
        ))
    }

    fn timer(&self, _h: &Host, _s: &mut DatagramSession, _out: &mut Out<'_>) -> Result<(), Fail> {
        Ok(())
    }

    fn datagram(
        &self,
        _h: &Host,
        _s: &mut DatagramSession,
        _path: u32,
        _flags: u32,
        _bytes: Bytes<'_>,
        _out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        Ok(())
    }

    fn event(
        &self,
        _h: &Host,
        _s: &mut DatagramSession,
        _ev: u32,
        _arg: Bytes<'_>,
        _out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        Ok(())
    }
}

busbar_plugin_sdk::plugin!(Transport, Datagram, name: "fixture-transport-datagram");
