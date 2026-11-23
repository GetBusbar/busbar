// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A dated cell read back: its fee eras rebuilt from a durable row, and its segments folded per
//! lane for an operator usage view or a scrape; never per request.

use std::collections::BTreeMap;

use crate::cost::RawRateEra;
use crate::usage::FeeEras;

impl<E: Copy + Eq + std::hash::Hash + Into<RawRateEra> + From<u64>> FeeEras<E> {
    /// A split read back from its dated eras and counts; era zero, the remainder, is dropped, and
    /// an era read twice is one era.
    #[must_use]
    pub fn of(dated: impl IntoIterator<Item = (E, u64)>) -> Self {
        let mut eras = Self::default();
        for (era, n) in dated {
            eras.add(era, n);
        }
        eras
    }

    /// [`FeeEras::of`] over counts that may each be refused: the split, or the first refusal met
    /// in the order given. The split is built once, straight from the counts.
    pub fn try_of<X>(dated: impl IntoIterator<Item = Result<(E, u64), X>>) -> Result<Self, X> {
        let mut eras = Self::default();
        for row in dated {
            let (era, n) = row?;
            eras.add(era, n);
        }
        Ok(eras)
    }
}

/// A dated cell's segments folded back to ONE count map per lane, in first-seen order, with `add`
pub fn by_lane<'r, V: Copy>(
    segments: impl IntoIterator<Item = (&'r str, BTreeMap<String, V>), IntoIter: Clone>,
    add: impl Fn(V, V) -> V,
) -> Vec<(String, BTreeMap<String, V>)> {
    let mut out: Vec<(String, BTreeMap<String, V>)> = Vec::new();
    for (lane, counts) in segments {
        match out.iter_mut().find(|(name, _)| name == lane) {
            None => out.push((lane.to_string(), counts)),
            Some((_, into)) => {
                for (class, v) in counts {
                    let merged = into.get(&class).map_or(v, |have| add(*have, v));
                    into.insert(class, merged);
                }
            }
        }
    }
    out
}
