// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Where this crate names the contract crate (with `memio`, for the wiping byte storage): every contract
//! writer is a record writer here.
//! When the transport contract moves to its own crate (`busbar-kind-transport`), this `use` is the line
//! that changes.

use crate::records::{Full, Writer};

use crate::memio::records::RecordPut;

impl<W: Writer> RecordPut for W {
    type Full = Full;
    fn put_parts(&mut self, tag: u16, parts: &[&[u8]]) -> Result<(), Full> {
        Writer::put_parts(self, tag, parts)
    }
    fn put_parts_plain(&mut self, tag: u16, parts: &[&[u8]]) -> Result<(), Full> {
        Writer::put_parts_plain(self, tag, parts)
    }
}
