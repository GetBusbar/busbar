// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The grammars the chain steps between (MIGRATE-ARCH-CHAIN, docs/design/migrate-chain.md).
//!
//! A grammar is what a config.yaml was written in: a stamped format (`config_version: N`; format 0
//! is 1.5.5, unstamped), or an unstamped shape older than format 0, named by the releases that wrote
//! it. Each step of the chain reads one grammar and writes the next, so steps compose: a shape older
//! than 1.5.5 reaches today's format through its own step to format 0, then format 0's step.

use std::fmt;

/// What a config.yaml was written in, and what a step reads or writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Grammar {
    /// An unstamped shape older than format 0, by its name (`"1.x"`: what 1.5.5's own boot refused
    /// as a 1.x config). Never stamped: a step from it writes format 0.
    Shape(&'static str),
    /// A config format: `config_version: N`, 0 when unstamped.
    Format(u64),
}

impl fmt::Display for Grammar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Shape(name) => write!(f, "the unstamped {name} shape"),
            Self::Format(format) => write!(f, "format {format}"),
        }
    }
}
