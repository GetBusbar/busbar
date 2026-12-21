// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Sequential settings-migration helper for plugin `open` implementations.

use crate::fail::{Fail, failed, refused};

/// One rung: converts a bag of format `from` into a bag of format `from + 1`.
pub struct Rung {
    pub from: u32,
    pub step: fn(&[u8]) -> Result<Vec<u8>, Fail>,
}

/// Applies ascending migration `rungs` to `bag` until current, returning `Ok(None)` if already current.
/// Refuses out-of-range markers with `R_VERSION`; returns `F_INTERNAL` if a rung fails to advance the marker.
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
