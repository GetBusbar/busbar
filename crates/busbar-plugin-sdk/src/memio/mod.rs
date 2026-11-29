// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Feature `memio` (DESIGN-REFINE R8): the helper a transport image uses to run hyper and h2 inside the plugin
//! and to write their output as the transport kind's one output record set. Moved into the SDK from
//! the HTTP transport plugin (`busbar-kind-transport-hyper`) (fdf7e39617), so a plugin's busbar closure stays this
//! crate alone. Not part of any contract: it moves no fingerprint; off by default and out of `host`, and its
//! one third-party dependency (`hyper`) is enabled only by this feature.
//!
//! * [`exec`]: the in-plugin executor, timer and byte pipes ([`MemIo`]) and the label sink the serializer
//!   writes into ([`MemLabels`]). Nothing is reserved; nothing is kept per message.
//! * [`labels`]: the label queue and [`Shape`], the image's say on each record as it leaves.
//! * [`output`]: the output state of a session's streams ([`Output`]): the `Shape`, every end mark and the
//!   rules L2 to L6, shared by every image that runs hyper.
//! * [`records`]: the records of the output record set as plain encoders and decoders (WIRE_PART, WIRE_SEALED,
//!   WIRE_END, SESSION, STREAM_RESET with its flags, STREAM_BUSY, NO_NEW_STREAMS).
//! * [`reference`]: a transport and a host written from the specification alone, with the rules L1 to L9 as
//!   a checker, for the boundary tests.

mod abi;
pub mod exec;
pub mod labels;
pub mod output;
pub mod records;
pub mod reference;

pub use exec::{Flushed, MemExec, MemIo, MemLabels, MemStream, MemTimer, Ran, within};
pub use labels::{Ended, Shape};
pub use output::Output;
