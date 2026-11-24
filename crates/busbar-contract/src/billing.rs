// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE BILLABLE-ITEM SHAPES a plane fills and the kernel prices (design ruling #83: contract = shapes).

use crate::Count;

/// Token usage — the SUPERSET of turn-based cache-aware accounting AND other operations' modality
/// breakdown.
///
/// Subsumes the former `ir::IrUsage`: `input` is UNCACHED input (readers normalize to this), the
/// cache fields stay ADDITIVE across protocols, and the optional per-modality fields carry
/// audio/text/image usage detail (as some transcription-style operations report) — without losing
/// the turn-based cache convention. So one `Tokens` variant is lossless for turn-based requests (cache) and other
/// modality-reporting operations alike.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TokenUsage {
    /// Complete exact class counts when supplied by a decimal reader. Legacy integer fields are
    /// compatibility projections only when this is present; money reads this map exclusively.
    pub exact_counts: Option<std::collections::BTreeMap<String, Count>>,
    /// Measurements explicitly refused by the decimal reader. They must never turn into a floor.
    pub refused_counts: Vec<String>,
    /// Uncached input tokens (normalized; an upstream whose wire total includes the cache subtracts it).
    pub input: u64,
    pub output: u64,
    /// Additive cache accounting (some upstreams report it natively as additive; others are
    /// normalized to additive by the reader).
    pub cache_read: Option<u64>,
    pub cache_creation: Option<u64>,
    /// Per-modality input breakdown (as some transcription-style operations report). When present,
    /// these partition `input`.
    pub input_text: Option<u64>,
    pub input_audio: Option<u64>,
    pub input_image: Option<u64>,
    /// Every OPEN class the reader counted beside the token split (a turn's billed searches), keyed
    /// by the class the plane declares and ledgered verbatim beside the reserved four (#71). A zero
    /// count is not carried.
    pub open_units: std::collections::BTreeMap<String, u64>,
    /// RESIDUALS: counts the provider reported that no billing class records (MONEY LAW, owner
    /// 2026-10-02), keyed by the provider's own count name (a policy-unit count, or
    /// `<identity>.stated_total_gap` for a stated total above its itemized sum). NEVER BILLED: no billed-usage builder reads this map, and no
    /// meter class is made from it. The reader WARNs where it fills it; no durable row is written
    /// for it. Sparse: a zero count is left off.
    pub residual_units: std::collections::BTreeMap<String, u64>,
}

impl TokenUsage {
    /// The four legacy integer fields, each with the class it projects, in
    /// [`crate::records::RESERVED_UNITS`] order (an absent cache field reads 0): the one place a
    /// count kept in these fields is given its class name, for a row that carries counts only by
    /// class.
    #[must_use]
    pub fn legacy_class_counts(&self) -> [(&'static str, u64); 4] {
        let [input, output, cache_read, cache_write] = crate::records::RESERVED_UNITS;
        [
            (input, self.input),
            (output, self.output),
            (cache_read, self.cache_read.unwrap_or(0)),
            (cache_write, self.cache_creation.unwrap_or(0)),
        ]
    }
}

/// The billable item produced for one response. Priced by the 1.3 engine via an exhaustive match.
#[derive(Debug, Clone, PartialEq)]
pub enum Billing {
    /// Token-metered (the common case: text generation, vector encoding, and most other token-based operations).
    Tokens(TokenUsage),
    /// Audio duration in seconds (an operation whose upstream usage reports elapsed audio time
    /// rather than a token count).
    ///
    /// AN EXACT DECIMAL, NOT A DOUBLE (#81, #77(8)). Seconds are a MEASUREMENT at a fixed scale in
    /// exactly the way tokens are, and `12.1` is no more representable in binary floating point than
    /// `27.1` is — a double holds it as `12.0999999999999996447…`. That is invisible until the
    /// quantity is multiplied or summed, and then it is not: sampled over 400,000 realistic
    /// `duration x rate` pairs, better than one in eight products already differs from the exact
    /// answer, and ten thousand calls of `0.1s` sum to `1000.0000000001588` rather than `1000`. A
    /// duration is not priced yet, so nothing has been mis-billed; carrying it exactly NOW is what
    /// makes sure nothing ever is, and doing it while the quantity is unpriced is the cheapest
    /// moment this change will ever have.
    ///
    /// [`COUNT_SCALE`](crate::COUNT_SCALE) is 6, so the resolution is one MICROSECOND —
    /// finer than any provider reports elapsed audio time.
    Duration { seconds: Count },
    /// Character count (an operation whose upstream carries no usage object in the body; the
    /// count is derived from the request input instead).
    /// Modelled by the IR but not yet constructed outside tests or priced; the shipped 1.5.0
    /// pricing path only prices `Billing::Tokens`.
    Characters { count: u64 },
    /// Per-item count, tiered by size/quality (an image-generation-style operation with no usage
    /// object in the body).
    Images {
        count: u32,
        size: Option<String>,
        quality: Option<String>,
    },
    /// Flat / no meter (an operation with no usage-based cost, e.g. content moderation).
    Flat,
    /// A COUNTED non-token unit the provider billed: a rerank's search units. The
    /// `class` is the plane's DATA — the meter-class string it declares and an operator prices under
    /// `rate_card.<member>.units` (#77(1)/(4)); this crate names no class. Ledgered verbatim as that
    /// open class (#71); a present rate card silent about it refuses (#42), an absent rate card reads 0.
    Counted { class: String, count: u64 },
}

/// RENDER AN EXACT DURATION BACK ONTO THE WIRE, AND THE ONLY PLACE A BILLABLE QUANTITY BECOMES A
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

/// The one neutral usage representation every plane hands core (the neutral-usage section of
/// `BUSBAR-1.6.0.md` THE DESIGN).
///
/// (1.6.0 M1b) `usage_units` is the SOLE representation: the reserved four
/// (`input`/`output`/`cache_read`/`cache_write`) are ordinary keys beside every open (non-reserved)
/// keyed count. Core iterates it opaquely and prices each key against the rate card. This crate
/// names no reserved literal — the map is pure DATA here.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Usage {
    /// OPAQUE billable counts, reserved four AND opens. Keys are plane/operator DATA.
    pub usage_units: std::collections::BTreeMap<String, u64>,
}

/// Exact measured usage on the live count path. Legacy callers convert whole values once.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExactUsage {
    /// Complete reported quantities, keyed by the plane's declared class names.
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

/// THE NEUTRAL TIER-RATE VIEW (1.6.0 config-seam S2a): one entry's four reserved-tier rates as EXACT
/// integer NANO-units per token (1e-9 abstract cost unit per token), in the CANONICAL reserved-four
/// order the engine already fixes ([`crate::records::RESERVED_UNITS`] = input, output, cache_read,
/// cache_write). The field names are the neutral reserved-unit spellings (`crate::records::UNIT_INPUT`
/// …), NOT any plane's config grammar (`rate_card:`'s `input_utok:` etc.).
///
/// NO FLOAT CROSSES THIS SEAM (#81, #77(8)). The configured decimal is converted ONCE, at the config
/// intake (`RateEntryCfg::raw_tier_rates`, through the ledger's `representable_nano_rate`), and
/// every hop after it — the rate-apply seam, the root's relay, the rate card — carries these integers
/// unchanged. `None` is a configured rate the rate card CANNOT hold (item 22: a positive rate that is not
/// a whole number of nano-units, or past a `u64`; never rounded, OWNER rule 21), which boot
/// validation refuses and the rate card records UNPRICED so a hit refuses (#42); it is never read as zero.
///
/// THE REUSABLE PATTERN: each evictable numeric config section (S3 `limits`, S4 member-caps) gets
/// its own neutral view of this shape — a small POD of the section's values in a canonical order —
/// that core reads through and the owning plane fills. The section's GRAMMAR (field spellings,
/// `deny_unknown_fields`, validation strings) stays with the plane; only these neutral numbers cross
/// into core.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawTierRates {
    /// Nano-units per token for the `input` reserved tier (`crate::records::UNIT_INPUT`).
    pub input: Option<u64>,
    /// Nano-units per token for the `output` reserved tier (`crate::records::UNIT_OUTPUT`).
    pub output: Option<u64>,
    /// Nano-units per token for the `cache_read` reserved tier (`crate::records::UNIT_CACHE_READ`).
    pub cache_read: Option<u64>,
    /// Nano-units per token for the `cache_write` reserved tier (`crate::records::UNIT_CACHE_WRITE`).
    pub cache_write: Option<u64>,
}

impl Default for RawTierRates {
    /// Every tier configured at zero — an omitted tier prices at 0 (1.5.5's `#[serde(default)]`).
    fn default() -> Self {
        RawTierRates {
            input: Some(0),
            output: Some(0),
            cache_read: Some(0),
            cache_write: Some(0),
        }
    }
}

impl RawTierRates {
    /// The four rates as the rate card takes every lane's rates: `(unit, nano-units per unit)` pairs,
    /// the legacy tiers named by their unit and nothing more (D3). The one place the 1.5.5 tier
    /// record becomes plain units; the rate card it builds knows no reserved unit.
    #[must_use]
    pub fn units(self) -> [(&'static str, Option<u64>); 4] {
        [
            (crate::records::UNIT_INPUT, self.input),
            (crate::records::UNIT_OUTPUT, self.output),
            (crate::records::UNIT_CACHE_READ, self.cache_read),
            (crate::records::UNIT_CACHE_WRITE, self.cache_write),
        ]
    }
}

/// THE GENERIC RATE-CARD PRICE VIEW: one entry's rates per declared unit class, as EXACT integer
/// NANO-units per unit (1e-9 abstract cost unit per unit), in declaration order. The class names
/// come from the declaration at run time; this type names none of them.
///
/// Each pair is `(class, rate)`:
/// - `Some(n)`: the class is priced at exactly `n` nano-units per unit (`Some(0)` is a real, free price);
/// - `None`: a rate WAS configured but the rate card cannot hold it (not a whole number of nano-units, or
///   past a `u64`; never rounded). It is recorded UNPRICED so a hit refuses; it is never read as zero;
/// - a class ABSENT from the list is unpriced: no rate was configured for it at all.
///
/// Same no-float rule as [`RawTierRates`]: the configured decimal is converted once at config intake
/// and only these integers cross the seam.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClassRates(Vec<(Box<str>, Option<u64>)>);

impl ClassRates {
    /// Build the view from `(class, rate)` pairs, keeping first-seen order.
    ///
    /// A class given more than once keeps one entry. If every rate given for it agrees, that rate
    /// stands; if they disagree, the entry becomes `None` (a price the rate card cannot hold) so a hit
    /// refuses instead of silently charging one of the two.
    #[must_use]
    pub fn from_pairs<I, K>(pairs: I) -> Self
    where
        I: IntoIterator<Item = (K, Option<u64>)>,
        K: Into<Box<str>>,
    {
        let mut out: Vec<(Box<str>, Option<u64>)> = Vec::new();
        for (class, rate) in pairs {
            let class: Box<str> = class.into();
            match out.iter_mut().find(|(seen, _)| *seen == class) {
                Some((_, seen_rate)) => {
                    if *seen_rate != rate {
                        *seen_rate = None;
                    }
                }
                None => out.push((class, rate)),
            }
        }
        ClassRates(out)
    }

    /// The rate for `class`: `None` when the class is absent (unpriced), `Some(None)` when a rate was
    /// configured that the rate card cannot hold, `Some(Some(n))` for exactly `n` nano-units per unit.
    #[must_use]
    pub fn get(&self, class: &str) -> Option<Option<u64>> {
        self.0
            .iter()
            .find(|(name, _)| &**name == class)
            .map(|(_, rate)| *rate)
    }

    /// Every `(class, rate)` pair, in first-seen order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, Option<u64>)> + '_ {
        self.0.iter().map(|(name, rate)| (&**name, *rate))
    }

    /// The number of classes with an entry (priced or unrepresentable).
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// True when no class has an entry (everything is unpriced).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl IntoIterator for ClassRates {
    type Item = (Box<str>, Option<u64>);
    type IntoIter = std::vec::IntoIter<(Box<str>, Option<u64>)>;

    /// Every `(class, rate)` pair, owned, in first-seen order.
    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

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
#[path = "tests/billing_duration_tests.rs"]
mod billing_duration_tests;

#[cfg(test)]
#[path = "tests/billing_count_tests.rs"]
mod billing_count_tests;

#[cfg(test)]
#[path = "tests/billing_class_rates_tests.rs"]
mod billing_class_rates_tests;
