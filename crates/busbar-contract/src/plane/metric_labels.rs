// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE METRIC WORDS A PLANE STATES FOR CORE'S SERIES (D287, describe item `D_METRIC_LABEL`).
//!
//! Core emits the member-set, member and producer series, but the words they carry on the wire (the
//! label key a member set is published under, the label key of one member, the producer's drive name
//! and each family's help text) are the plane's, not core's. A plane states each as one
//! `(slot, word)` pair; core names only the slots below and reads the words off the fallback plane's
//! describe. The words keep the exposition byte-identical to the release that spelled them in core.
//!
//! PLUGIN INTERFACE: part of the seam a plugin builds against.

/// The label key core publishes a member set's name under (its queue depth, its phase timings, its
/// breaker trips). A Prometheus label name.
pub const MEMBER_SET_LABEL: &str = "member_set_label";
/// The label key core publishes one member's name under (its money series). A Prometheus label name.
pub const MEMBER_LABEL: &str = "member_label";
/// The name core gives the plane's producer drive in its timing series.
pub const PRODUCER_DRIVE: &str = "producer_drive";
/// The prefix of a help-text slot: `help.<family>` is the help text of metric family `<family>`.
pub const HELP_PREFIX: &str = "help.";

/// The longest slot, in bytes.
pub const MAX_SLOT: usize = 128;
/// The longest word, in bytes.
pub const MAX_WORD: usize = 1024;

/// The Prometheus metric name in a `help.<family>` slot within the [`MAX_SLOT`] byte limit.
pub fn help_family(slot: &str) -> Option<&str> {
    if slot.len() > MAX_SLOT {
        return None;
    }
    slot.strip_prefix(HELP_PREFIX)
        .filter(|family| metric_name(family))
}

/// Whether `name` is a Prometheus label name: `[a-zA-Z_][a-zA-Z0-9_]*`, not the reserved `__` prefix.
fn label_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let first_ok = bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_');
    first_ok && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_') && !name.starts_with("__")
}

/// Whether `family` is a Prometheus metric name: `[a-zA-Z_:][a-zA-Z0-9_:]*`.
fn metric_name(family: &str) -> bool {
    let mut bytes = family.bytes();
    let first_ok = bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_' || b == b':');
    first_ok && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b':')
}

/// Whether `(slot, word)` is one pair a plane may state: a slot core names (one of the constants
/// above, or [`HELP_PREFIX`] and a metric name), at most [`MAX_SLOT`] bytes, and a word of 1 to
/// [`MAX_WORD`] bytes with no control character. A label-key slot's word is a Prometheus label
/// name; the producer drive's word is one too, so it reads the same in every exposition.
pub fn pair_ok(slot: &str, word: &str) -> bool {
    if slot.len() > MAX_SLOT || word.is_empty() || word.len() > MAX_WORD {
        return false;
    }
    if word.chars().any(char::is_control) {
        return false;
    }
    match slot {
        MEMBER_SET_LABEL | MEMBER_LABEL | PRODUCER_DRIVE => label_name(word),
        _ => help_family(slot).is_some(),
    }
}
