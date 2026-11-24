// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The MIN-3 plugin interface benches (ABI-MIN3-INTERFACE §6.5, §14, §16). Each named bench is one file under
//! `benches/` and registered in the manifest. B-SLOTS, B-OPEN and B-SYNC run measurements.
//! B-CHAIN, B-STORE-LANE and B-HOLD are registered placeholders.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

pub mod workers;

/// Upper median and 99th percentile of a nonempty sample, using the benchmark ranks
/// floor(0.5 * len) and floor(0.99 * len) without sorting or allocating another buffer.
pub fn percentiles(mut samples: Vec<u64>) -> (u64, u64) {
    let len = samples.len();
    assert!(len != 0, "percentiles require samples");
    let median_rank = len / 2;
    let p99_rank = len - len.div_ceil(100);
    let (_, median, upper) = samples.select_nth_unstable(median_rank);
    let median = *median;
    if p99_rank == median_rank {
        return (median, median);
    }
    let (_, p99, _) = upper.select_nth_unstable(p99_rank - median_rank - 1);
    (median, *p99)
}

#[cfg(test)]
mod tests {
    #[test]
    fn selected_percentiles_preserve_the_benchmark_ranks() {
        for count in 1..=201 {
            let samples: Vec<u64> = (0..count as u64).rev().map(|i| i % 37).collect();
            let mut sorted = samples.clone();
            sorted.sort_unstable();
            assert_eq!(
                super::percentiles(samples),
                (sorted[count / 2], sorted[count * 99 / 100])
            );
        }
    }
}
