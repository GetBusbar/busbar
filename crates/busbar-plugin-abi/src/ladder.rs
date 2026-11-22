// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MIGRATE-INTERFACE M3: the SDK's one migration ladder. A plugin's `open` brings its own settings bag to its
//! current format (IF §7.2); [`run`] is the loop every plugin would otherwise write: read the bag's marker, run
//! rung k, rung k+1 ... until current, and refuse with one wording for a bag newer than the plugin and for a bag
//! older than the oldest it converts from. A helper, not an interface item: it has no number and core never sees it.

use crate::fail::{Fail, failed, refused};

/// One rung: converts a bag of format `from` into a bag of format `from + 1`.
pub struct Rung {
    pub from: u32,
    pub step: fn(&[u8]) -> Result<Vec<u8>, Fail>,
}

/// Runs the rungs over `bag` and returns the converted bag, or `None` when the bag is already current (nothing
/// to write: the caller's `settled` writes nothing then).
///
/// `rungs` ascend by one from the oldest format the plugin converts from (`rungs[0].from`); the current format is
/// `rungs.last().from + 1`, or 0 for no rungs. `read_marker` reads the bag's own format marker (0 = the 1.5.x
/// shape, which carries none); an `Err` from it is the plugin's refusal of a bag it cannot read, passed through.
///
/// A marker above current refuses REFUSED R_VERSION, text starting `NEWER`; one below the oldest refuses
/// R_VERSION naming the oldest format and saying to install the plugin version that still reads it. A rung
/// whose answer does not read back as `from + 1` is a plugin bug: FAILED F_INTERNAL.
pub fn run(
    bag: &[u8],
    read_marker: impl Fn(&[u8]) -> Result<u32, Fail>,
    rungs: &[Rung],
) -> Result<Option<Vec<u8>>, Fail> {
    let oldest = rungs.first().map_or(0, |rung| rung.from);
    let current = rungs.last().map_or(0, |rung| rung.from + 1);
    let mut marker = read_marker(bag)?;
    if marker > current {
        return Err(Fail::refused_format(
            refused::R_VERSION,
            format_args!(
                "NEWER: the settings are format {marker}, newer than format {current}, the newest this plugin \
                 writes; install a plugin version that reads format {marker}"
            ),
        ));
    }
    if marker < oldest {
        return Err(Fail::refused_format(
            refused::R_VERSION,
            format_args!(
                "the settings are format {marker}, older than format {oldest}, the oldest this plugin converts \
                 from; install the plugin version that still reads format {marker}, let it convert, then upgrade"
            ),
        ));
    }
    if marker == current {
        return Ok(None);
    }
    let mut at = usize::try_from(marker - oldest).map_err(|_| Fail::failed(failed::F_INTERNAL))?;
    let mut held: Option<Vec<u8>> = None;
    while marker < current {
        let rung = rungs
            .get(at)
            .filter(|rung| rung.from == marker)
            .ok_or_else(|| {
                Fail::failed_because(failed::F_INTERNAL, "the migration ladder has a gap")
            })?;
        let next = (rung.step)(held.as_deref().unwrap_or(bag))?;
        marker = read_marker(&next)?;
        if marker != rung.from + 1 {
            return Err(Fail::failed_because(
                failed::F_INTERNAL,
                "a migration rung did not reach the next format",
            ));
        }
        held = Some(next);
        at += 1;
    }
    Ok(held)
}
