// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! In-memory async I/O and record-framing helpers (`feature = "memio"`) for running `hyper`/`h2` inside transport plugins.
//!
//! * [`exec`]: in-plugin executor, timer, byte pipes ([`MemIo`]), and label sink ([`MemLabels`]).
//! * [`labels`]: label queue and [`Shape`] metadata for outgoing records.
//! * [`output`]: per-stream output state ([`Output`]) enforcing framing invariants.
//! * [`records`]: encoders and decoders for transport output records.
//! * [`reference`]: reference transport/host implementation and invariant checker for boundary tests.

mod abi;
pub mod exec;
pub mod labels;
pub mod output;
pub mod records;
pub mod reference;

pub use exec::{Flushed, MemExec, MemIo, MemLabels, MemStream, MemTimer, Ran, within};
pub use labels::{Ended, Shape};
pub use output::Output;
