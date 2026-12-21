// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Billable item and usage shapes produced by planes and priced by the kernel.

use crate::count::Count;

/// Token usage covering cache-aware accounting and per-modality input breakdowns.
///
/// `input` is normalized to uncached input; cache fields are additive across protocols.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TokenUsage {
    /// Exact class counts from a decimal reader; takes precedence over legacy integer fields when present.
    pub exact_counts: Option<std::collections::BTreeMap<String, Count>>,
    /// Measurements refused by the decimal reader (must never fall back to a floor).
    pub refused_counts: Vec<String>,
    /// Uncached input tokens (upstreams whose wire total includes cache subtract it).
    pub input: u64,
    pub output: u64,
    /// Additive cache read tokens.
    pub cache_read: Option<u64>,
    pub cache_creation: Option<u64>,
    /// Per-modality input breakdown; when present, partitions `input`.
    pub input_text: Option<u64>,
    pub input_audio: Option<u64>,
    pub input_image: Option<u64>,
    /// Open meter classes declared by the plane; zero counts are omitted.
    pub open_units: std::collections::BTreeMap<String, u64>,
    /// Provider-reported counts unmapped to any billing class. Never billed or persisted; zero counts omitted.
    pub residual_units: std::collections::BTreeMap<String, u64>,
}

/// Billable item produced for a response.
#[derive(Debug, Clone, PartialEq)]
pub enum Billing {
    /// Token-metered usage.
    Tokens(TokenUsage),
    /// Audio duration in seconds as an exact decimal (microsecond resolution via [`COUNT_SCALE`](crate::count::COUNT_SCALE))
    /// to avoid binary floating-point drift during rate multiplication and summation.
    Duration { seconds: Count },
    /// Character count derived from request input when the upstream reports no usage object.
    Characters { count: u64 },
    /// Per-item image count, optionally tiered by size and quality.
    Images {
        count: u32,
        size: Option<String>,
        quality: Option<String>,
    },
    /// Flat / un-metered operation.
    Flat,
    /// Counted non-token unit keyed by the plane's declared meter-class string.
    Counted { class: String, count: u64 },
}

/// Convert an exact duration [`Count`] to a wire `f64` with single rounding.
#[must_use]
pub fn duration_seconds_to_wire(seconds: Count) -> f64 {
    let micros = seconds.micros();
    if micros.unsigned_abs() <= 1 << 53 {
        return micros as f64 / 1_000_000.0;
    }
    // Above this range the cast can round before the division. Parse the exact duration
    // so the wire double is rounded once, as it is for a decimal from the provider.
    seconds
        .to_decimal_string()
        .parse()
        .expect("Count renders a finite decimal")
}

/// Neutral usage representation passed from planes to core, keyed opaquely by meter class.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Usage {
    /// Billable counts keyed by plane/operator meter-class names.
    pub usage_units: std::collections::BTreeMap<String, u64>,
}

/// Exact decimal usage quantities keyed by plane-declared meter-class names.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExactUsage {
    pub usage_units: std::collections::BTreeMap<String, Count>,
}

impl From<Usage> for ExactUsage {
    fn from(usage: Usage) -> Self {
        Self {
            usage_units: usage
                .usage_units
                .into_iter()
                .map(|(class, count)| (class, Count::from(count)))
                .collect(),
        }
    }
}

#[cfg(feature = "json")]
/// Read a nonnegative integer count. Plain integer tokens may use the whole `u64` range.
/// Floating-point and decimal/exponent spellings must denote an integer below 2⁵³.
#[must_use]
pub fn read_count_u64(v: &crate::json::Value) -> Option<u64> {
    use crate::json::JsonValueTrait as _;
    const EXACT_INTEGER_LIMIT: u64 = 1 << 53;
    if let Some(raw) = v.as_raw_number() {
        let text = raw.as_str();
        if let Ok(u) = text.parse::<u64>() {
            return Some(u);
        }
        let whole = Count::parse(text).ok()?.whole_u64().ok()?;
        return (whole < EXACT_INTEGER_LIMIT).then_some(whole);
    }
    if let Some(u) = v.as_u64() {
        return Some(u);
    }
    let f = v.as_f64()?;
    if (0.0..EXACT_INTEGER_LIMIT as f64).contains(&f) && f.fract() == 0.0 {
        Some(f as u64)
    } else {
        None
    }
}

#[cfg(test)]
#[cfg(feature = "json")]
#[path = "tests/billing_duration_tests.rs"]
mod billing_duration_tests;

#[cfg(test)]
#[cfg(feature = "json")]
#[path = "tests/billing_count_tests.rs"]
mod billing_count_tests;
