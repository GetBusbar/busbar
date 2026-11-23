// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The grammars the chain steps between (MIGRATE-ARCH-CHAIN, docs/design/migrate-chain.md).
//!
//! A grammar is what a config.yaml was written in: a stamped format (`config_version: N`; format 0
//! is 1.5.5, unstamped), or an unstamped shape older than format 0, named by the releases that wrote
//! it. Each step of the chain reads one grammar and writes the next, so steps compose: a shape older
//! than 1.5.5 reaches today's format through its own step to format 0, then format 0's step.

use std::fmt;

use busbar_contract::yaml::Value;

use crate::templates::Template;
use crate::{legacy_markers, Facts, Refusal};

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

/// An unstamped shape older than format 0 that this busbar recognises (MIGRATE-ARCH-CHAIN).
/// Registering a shape is detection only: a config of a shape no step reads is refused
/// UNSUPPORTED in its own words; a step from [`Grammar::Shape`] of its name carries it.
pub(crate) struct Shape {
    /// Its name, as [`Grammar::Shape`] holds it.
    pub(crate) name: &'static str,
    /// Its markers in the interpolated document, in the operator's words (a plugin they name is read
    /// from the boot's facts); empty: not this shape.
    pub(crate) detect: fn(&Value, &Facts) -> Vec<String>,
    /// The UNSUPPORTED text when no step reads it, from its markers.
    pub(crate) unsupported: fn(&[String]) -> String,
}

/// Every unstamped shape older than format 0, in the order they are tried: the first whose
/// markers are found names the document.
pub(crate) const SHAPES: &[Shape] = &[legacy_markers::SHAPE];

/// What [`detect`] found: the grammar the source was written in, and its markers.
pub(crate) struct Source {
    /// The grammar the chain starts from.
    pub(crate) grammar: Grammar,
    /// The markers that named an older shape (empty for a format).
    markers: Vec<String>,
}

/// Version detection, the one place (MIGRATE-ARCH-CHAIN): the grammar `text` was written in. A
/// stamped file is the format its stamp names (`stamped`, read by
/// `busbar_contract::upgrade::config_version`), and its shape is never read. An unstamped file is
/// format 0 (1.5.5) unless a registered [`Shape`] finds its markers in the interpolated document.
///
/// # Errors
/// The interpolation's refusal of an unstamped `text`.
pub(crate) fn detect(text: &str, stamped: u64, facts: &Facts) -> Result<Source, Refusal> {
    let format = Source {
        grammar: Grammar::Format(stamped),
        markers: Vec::new(),
    };
    if stamped != 0 {
        return Ok(format);
    }
    let template = Template::read(text, facts.env, "config.yaml")?;
    for shape in SHAPES {
        let markers = (shape.detect)(template.resolved(), facts);
        if !markers.is_empty() {
            return Ok(Source {
                grammar: Grammar::Shape(shape.name),
                markers,
            });
        }
    }
    Ok(format)
}

impl Source {
    /// The refusal when the chain holds no step from `at`: for the source's own older shape, the
    /// shape's UNSUPPORTED words with its markers; otherwise VERIFY naming the grammar.
    pub(crate) fn no_step(&self, at: Grammar) -> Refusal {
        let shape = match at {
            Grammar::Shape(name) if at == self.grammar => {
                SHAPES.iter().find(|shape| shape.name == name)
            }
            Grammar::Shape(_) | Grammar::Format(_) => None,
        };
        match shape {
            Some(shape) => Refusal::Unsupported((shape.unsupported)(&self.markers)),
            None => Refusal::Authored(format!(
                "this busbar holds no upgrade step from {at}; nothing was written"
            )),
        }
    }
}
