// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The memio surface the plugin repositories link (the message transports drive these from their
//! own tests and engines): each name is pinned here with its signature, so a change to one fails this
//! build in the core before it breaks a plugin repository.

#![cfg(feature = "memio")]

use busbar_plugin_abi::memio::records::{self, Buf, RecordPut};
use busbar_plugin_abi::memio::reference::Checker;
use busbar_plugin_abi::memio::{MemIo, Output};

type RecordFn<W, Full> = fn(&mut W) -> Result<(), Full>;

fn records_written<W: RecordPut>() -> [RecordFn<W, W::Full>; 2] {
    [
        records::put_stream_busy::<W>,
        records::put_no_new_streams::<W>,
    ]
}

#[test]
fn the_plugin_facing_memio_surface_keeps_its_signatures() {
    let _: [RecordFn<Buf, <Buf as RecordPut>::Full>; 2] = records_written::<Buf>();
    let _: fn(&mut MemIo) = MemIo::retire_tasks;
    let _: fn(&mut Output, u64, bool) = Output::engine_end;
    let _: fn(&mut Output, u64) = Output::engine_reset;
    let _: fn(&mut Output) = Output::fail_open;
    let _: fn(&mut Output, &mut Buf) -> bool = Output::drain_ends::<Buf>;
    let _: fn(&mut Checker, u64, &[u32]) = Checker::emitted_head;
    let _: fn(&mut Checker, u64) = Checker::emitted_end;
    let _: fn(&mut Checker, u64) = Checker::emitted_refuse;
}
