// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The exact decimal quantity every usage count is measured in (DECISION #81).

use core::fmt;

use crate::count::json_span::{Resolved, resolve_pointer};

/// The ONE scale every count is held at: six decimal places, i.e. micro-units.
pub const COUNT_SCALE: u32 = 6;

/// `10^COUNT_SCALE`: how many mantissa steps make one whole unit.
const SCALE_FACTOR: i128 = 1_000_000;

/// The largest quantity a [`Count`] can hold: `170141183460469231731687303715884.105727`.
pub const MAX: Count = Count(i128::MAX);

/// The smallest quantity a [`Count`] can hold: `-170141183460469231731687303715884.105728`.
pub const MIN: Count = Count(i128::MIN);

/// The largest quantity whose mantissa still fits a signed 64-bit store column, about 9.2 trillion whole units.
pub const MAX_ACROSS_A_64_BIT_COLUMN: Count = Count(i64::MAX as i128);

/// The smallest quantity whose mantissa still fits a signed 64-bit store column.
pub const MIN_ACROSS_A_64_BIT_COLUMN: Count = Count(i64::MIN as i128);

/// The scale a record's SILENCE means: whole units, no fraction (#81a).
pub const SCALE_WHOLE_UNITS: u32 = 0;

/// The scale every row written from here on declares: micro-units, i.e. [`COUNT_SCALE`].
pub const SCALE_MICRO_UNITS: u32 = COUNT_SCALE;

/// An exact decimal quantity: an `i128` count of micro-units.
///
/// Two counts are equal when they are the same quantity, and ordered the way the quantities are
/// ordered, because there is exactly one mantissa per quantity. Construct one from decimal text
/// with [`Count::parse`], from a whole number with [`Count::from_integer`], or from a mantissa
/// already at the scale with [`Count::from_micros`].
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Count(i128);

impl From<u64> for Count {
    fn from(value: u64) -> Self {
        Self(i128::from(value) * SCALE_FACTOR)
    }
}

impl PartialEq<u64> for Count {
    fn eq(&self, other: &u64) -> bool {
        *self == Count::from(*other)
    }
}

impl PartialEq<Count> for u64 {
    fn eq(&self, other: &Count) -> bool {
        Count::from(*self) == *other
    }
}

impl PartialOrd<u64> for Count {
    fn partial_cmp(&self, other: &u64) -> Option<core::cmp::Ordering> {
        Some(self.cmp(&Count::from(*other)))
    }
}

/// The raw-number struct name of the facade's writer and readers (sonic-rs): a struct of this name
/// with one field of this name, holding the lexeme, is written as that lexeme verbatim.
const LEXEME_NUMBER: &str = "$sonic_rs::private::JsonNumber";

/// The raw-number struct name of the lexeme-keeping JSON library the old ABI still serializes
/// through until wave 3 of MIN-3 deletes it. Every other serializer is handed this one, as before.
const OLD_LEXEME_NUMBER: &str = "$serde_json::private::Number";

impl serde::Serialize for Count {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        // The name is a `&'static str` the writer matches by spelling: the facade's writer is
        // handed its own, every other serializer the old library's (its output is unchanged).
        let token = if core::any::type_name::<S>().contains("sonic_rs::") {
            LEXEME_NUMBER
        } else {
            OLD_LEXEME_NUMBER
        };
        let text = self.to_decimal_string();
        let mut number = serializer.serialize_struct(token, 1)?;
        number.serialize_field(token, text.as_str())?;
        number.end()
    }
}

impl<'de> serde::Deserialize<'de> for Count {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(CountVisitor)
    }
}

/// A JSON number, in any form a reader hands one: a lexeme-keeping reader's one-entry token map,
/// or a binary64 reader's `u64` / `i64` / `f64` (a float read through its shortest spelling).
struct CountVisitor;

impl CountVisitor {
    fn read<E: serde::de::Error>(text: &str) -> Result<Count, E> {
        Count::parse(text).map_err(E::custom)
    }
}

impl<'de> serde::de::Visitor<'de> for CountVisitor {
    type Value = Count;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a JSON number")
    }

    fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Count, E> {
        Count::from_integer(i128::from(value)).map_err(E::custom)
    }

    fn visit_i128<E: serde::de::Error>(self, value: i128) -> Result<Count, E> {
        Count::from_integer(value).map_err(E::custom)
    }

    fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Count, E> {
        Ok(Count::from(value))
    }

    fn visit_u128<E: serde::de::Error>(self, value: u128) -> Result<Count, E> {
        let value = i128::try_from(value).map_err(|_| E::custom(CountError::OutOfRange))?;
        Count::from_integer(value).map_err(E::custom)
    }

    fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<Count, E> {
        let number =
            sonic_rs::Number::from_f64(value).ok_or_else(|| E::custom("not a JSON number"))?;
        Self::read(&number.to_string())
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Count, A::Error> {
        let key = map.next_key::<NumberKey>()?.ok_or_else(|| {
            <A::Error as serde::de::Error>::invalid_type(serde::de::Unexpected::Map, &self)
        })?;
        let count = match key {
            NumberKey::Sonic => Self::read(&map.next_value::<String>()?)?,
            NumberKey::Legacy => map.next_value::<LegacyLexeme>()?.0,
        };
        if map.next_key::<serde::de::IgnoredAny>()?.is_some() {
            return Err(serde::de::Error::custom("expected a single number field"));
        }
        Ok(count)
    }
}

/// The old JSON reader supplies its synthetic map value through Serde's owned string
/// deserializer. At the wire, the RawValue protocol instead reports a physical value as
/// a map. Only the former may supply a legacy decimal lexeme.
struct LegacyLexeme(Count);

impl<'de> serde::Deserialize<'de> for LegacyLexeme {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        struct Legacy;
        #[allow(clippy::serde_api_misuse)] // visit_string without visit_str: see visit_string
        impl<'de> serde::de::Visitor<'de> for Legacy {
            type Value = LegacyLexeme;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a legacy number lexeme")
            }

            // Owned-only on purpose: the old JSON reader's synthetic map value arrives
            // through Serde's owned string deserializer; a borrowed str is not a legacy lexeme.
            fn visit_string<E: serde::de::Error>(self, text: String) -> Result<Self::Value, E> {
                CountVisitor::read(&text).map(LegacyLexeme)
            }

            fn visit_newtype_struct<D: serde::Deserializer<'de>>(
                self,
                de: D,
            ) -> Result<Self::Value, D::Error> {
                de.deserialize_newtype_struct(sonic_rs::NUMBER_TOKEN, Buffered)
            }
        }

        // Sonic recognizes its native number newtype at the wire. Its scalar callback
        // cannot take this branch. Serde's buffered replay forwards an ordinary newtype
        // to the underlying content. By then a physical map shaped exactly like the old
        // transport is indistinguishable from a real buffered serde_json number.
        struct Buffered;
        impl<'de> serde::de::Visitor<'de> for Buffered {
            type Value = LegacyLexeme;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a buffered legacy number lexeme")
            }

            fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Err(E::custom("expected a buffered legacy number lexeme"))
            }

            fn visit_newtype_struct<D: serde::Deserializer<'de>>(
                self,
                de: D,
            ) -> Result<Self::Value, D::Error> {
                let text = <String as serde::Deserialize>::deserialize(de)?;
                CountVisitor::read(&text).map(LegacyLexeme)
            }
        }

        de.deserialize_newtype_struct("$serde_json::private::RawValue", Legacy)
    }
}

enum NumberKey {
    Sonic,
    Legacy,
}

impl<'de> serde::Deserialize<'de> for NumberKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct KeyVisitor;

        impl serde::de::Visitor<'_> for KeyVisitor {
            type Value = NumberKey;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("a valid number field")
            }

            fn visit_str<E: serde::de::Error>(self, key: &str) -> Result<NumberKey, E> {
                if sonic_rs::is_number_token(key) {
                    Ok(NumberKey::Sonic)
                } else if key == OLD_LEXEME_NUMBER {
                    Ok(NumberKey::Legacy)
                } else {
                    Err(E::custom("expected field with custom name"))
                }
            }
        }

        deserializer.deserialize_identifier(KeyVisitor)
    }
}

impl Count {
    /// Nothing measured.
    pub const ZERO: Count = Count(0);
    /// The largest count (the module's [`MAX`]), for saturating sums.
    pub const MAX: Count = MAX;

    /// One whole unit.
    pub const ONE: Count = Count(SCALE_FACTOR);

    /// The smallest quantity the scale distinguishes: `0.000001`.
    pub const EPSILON: Count = Count(1);

    /// A count from a mantissa that is ALREADY at [`COUNT_SCALE`].
    #[must_use]
    pub const fn from_micros(micros: i128) -> Count {
        Count(micros)
    }

    /// The mantissa at [`COUNT_SCALE`] — the exact integer this count IS.
    #[must_use]
    pub const fn micros(self) -> i128 {
        self.0
    }

    /// Read an exactly integral nonnegative count without rounding.
    pub fn whole_u64(self) -> Result<u64, CountError> {
        if self.is_negative() {
            return Err(CountError::Negative);
        }
        if self.0 % SCALE_FACTOR != 0 {
            return Err(CountError::NotWhole);
        }
        u64::try_from(self.0 / SCALE_FACTOR).map_err(|_| CountError::OutOfRange)
    }

    /// A count of `n` whole units.
    pub const fn from_integer(n: i128) -> Result<Count, CountError> {
        match n.checked_mul(SCALE_FACTOR) {
            Some(m) => Ok(Count(m)),
            None => Err(CountError::OutOfRange),
        }
    }

    /// Whether this is exactly nothing.
    #[must_use]
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    /// Whether this quantity is below zero.
    #[must_use]
    pub const fn is_negative(self) -> bool {
        self.0 < 0
    }

    /// Whether this quantity's mantissa fits a signed 64-bit store column.
    #[must_use]
    pub const fn fits_a_64_bit_column(self) -> bool {
        self.0 >= MIN_ACROSS_A_64_BIT_COLUMN.0 && self.0 <= MAX_ACROSS_A_64_BIT_COLUMN.0
    }

    /// Read a count back out of a store, branching on the row's own scale discriminator (#81a).
    pub const fn from_stored(value: i128, scale: u32) -> Result<Count, CountError> {
        if scale == SCALE_WHOLE_UNITS {
            return Count::from_integer(value);
        }
        if scale == SCALE_MICRO_UNITS {
            return Ok(Count(value));
        }
        Err(CountError::UnknownScale)
    }

    /// `self + rhs`, exactly.
    pub const fn checked_add(self, rhs: Count) -> Result<Count, CountError> {
        match self.0.checked_add(rhs.0) {
            Some(m) => Ok(Count(m)),
            None => Err(CountError::Overflow),
        }
    }

    /// `self - rhs`, exactly.
    pub const fn checked_sub(self, rhs: Count) -> Result<Count, CountError> {
        match self.0.checked_sub(rhs.0) {
            Some(m) => Ok(Count(m)),
            None => Err(CountError::Overflow),
        }
    }

    /// `self * rate`, where the rate is itself an exact decimal at the same scale.
    ///
    /// Returns [`CountError::Inexact`] if the product needs more than [`COUNT_SCALE`]
    /// decimal places, or [`CountError::Overflow`] if the exact scaled mantissa is out of range.
    pub const fn checked_mul(self, rate: Count) -> Result<Count, CountError> {
        if let Some(wide) = self.0.checked_mul(rate.0) {
            if wide % SCALE_FACTOR != 0 {
                return Err(CountError::Inexact);
            }
            return Ok(Count(wide / SCALE_FACTOR));
        }

        // Cancel the common factors of the scale and the left mantissa. The bounded
        // remainder lets Euclid's algorithm use an absolute value even at i128::MIN.
        let mut common_factor = SCALE_FACTOR;
        let mut remainder = (self.0 % SCALE_FACTOR).abs();
        while remainder != 0 {
            let next = common_factor % remainder;
            common_factor = remainder;
            remainder = next;
        }

        // The remaining divisor must divide the right mantissa for the product to be exact.
        let rate_divisor = SCALE_FACTOR / common_factor;
        if rate.0 % rate_divisor != 0 {
            return Err(CountError::Inexact);
        }
        match (self.0 / common_factor).checked_mul(rate.0 / rate_divisor) {
            Some(m) => Ok(Count(m)),
            None => Err(CountError::Overflow),
        }
    }

    /// The total of a sequence, exactly.
    pub fn total<I: IntoIterator<Item = Count>>(counts: I) -> Result<Count, CountError> {
        // A later quantity may cancel an out-of-range prefix, so the sum is kept exactly as
        // `sum + carry * 2^128`: `sum` wraps, and each wrap moves `carry` one step in the
        // direction of the addend's sign (an i128 addition can only overflow that way). The
        // true total fits an i128 exactly when `carry` is zero. No bignum (Decision 224).
        let mut sum = 0i128;
        let mut carry = 0i128;
        for count in counts {
            let (next, wrapped) = sum.overflowing_add(count.0);
            if wrapped {
                let step = if count.0 > 0 { 1 } else { -1 };
                // Bounded by the item count; checked rather than left to wrap silently.
                carry = carry.checked_add(step).ok_or(CountError::Overflow)?;
            }
            sum = next;
        }
        if carry == 0 {
            Ok(Count(sum))
        } else {
            Err(CountError::Overflow)
        }
    }

    /// The canonical decimal spelling of this quantity.
    #[must_use]
    pub fn to_decimal_string(self) -> String {
        self.to_string()
    }

    /// Read decimal TEXT as an exact count.
    pub fn parse(text: &str) -> Result<Count, CountError> {
        Count::parse_bytes(text.as_bytes())
    }

    /// Read decimal text as an exact count, from bytes.
    pub fn parse_bytes(text: &[u8]) -> Result<Count, CountError> {
        let lexed = lex(text)?;
        let Some(first_nonzero) =
            (0..lexed.digits.len()).find(|&index| lexed.digits.at(index) != b'0')
        else {
            return Ok(Count::ZERO);
        };

        let shift = (COUNT_SCALE as i64)
            .checked_add(lexed.exponent)
            .and_then(|v| v.checked_sub(lexed.fraction_len))
            .ok_or(CountError::OutOfRange)?;
        mantissa(lexed.digits, first_nonzero, shift, lexed.negative)
    }

    /// Read a JSON number located by pointer, straight out of a body's bytes.
    pub fn read_at(body: &[u8], pointer: &str) -> Result<Option<Count>, CountError> {
        match resolve_pointer(body, pointer) {
            Resolved::Found(span) => {
                if pointer.is_empty()
                    && body[span.end..]
                        .iter()
                        .any(|byte| !matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
                {
                    return Err(CountError::Malformed);
                }
                let raw = span.of(body);
                let trimmed = trim_ascii_whitespace(raw);
                read_count_bytes(trimmed).map(Some)
            }
            Resolved::Missing => Ok(None),
            Resolved::NeedMore if pointer.is_empty() => {
                // The prefix scanner waits for a delimiter after a number. EOF also
                // terminates a complete root number for this whole-body API.
                match read_count_bytes(trim_ascii_whitespace(body)) {
                    Err(CountError::Empty | CountError::Malformed) => Err(CountError::Truncated),
                    result => result.map(Some),
                }
            }
            Resolved::NeedMore => Err(CountError::Truncated),
            Resolved::Malformed => Err(CountError::Malformed),
        }
    }
}

/// THE SEAM: read one reported usage count from its decimal text.
pub fn read_count(text: &str) -> Result<Count, CountError> {
    read_count_bytes(text.as_bytes())
}

/// THE SEAM, over bytes — see [`read_count`].
pub fn read_count_bytes(text: &[u8]) -> Result<Count, CountError> {
    let count = Count::parse_bytes(text)?;
    if count.is_negative() {
        return Err(CountError::Negative);
    }
    Ok(count)
}

/// Why a quantity was refused.
///
/// Every variant is a refusal to invent. None of them has a "near enough" sibling, on purpose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CountError {
    /// There was no text to read.
    Empty,
    /// The text is not a JSON number.
    Malformed,
    /// The bytes ran out before the value did; a later chunk may complete it.
    Truncated,
    /// The quantity is exact but finer than [`COUNT_SCALE`] — `0.0000001` has a seventh place and
    /// the scale has six. Rounding it away would be inventing the measurement.
    TooFine,
    /// The magnitude is past what the scale can hold.
    OutOfRange,
    /// An exact arithmetic result would leave the range.
    Overflow,
    /// A product needs more than [`COUNT_SCALE`] places to be stated exactly.
    Inexact,
    /// A measurement below zero, at the reading seam.
    Negative,
    /// The quantity has a fraction and the destination holds only whole units.
    NotWhole,
    /// A stored row declares a scale this build has no reading for.
    UnknownScale,
}

impl fmt::Display for CountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            CountError::Empty => "no digits to read a count from",
            CountError::Malformed => "not a decimal number",
            CountError::Truncated => "the bytes ran out before the number did",
            CountError::TooFine => "finer than the fixed scale can hold exactly",
            CountError::OutOfRange => "past what the fixed scale can hold",
            CountError::Overflow => "the arithmetic leaves the range",
            CountError::Inexact => "the product needs more places than the fixed scale has",
            CountError::Negative => "a measurement below zero is not a count",
            CountError::NotWhole => "a fraction cannot be written where only whole units fit",
            CountError::UnknownScale => "the stored row declares a scale this build cannot read",
        })
    }
}

impl std::error::Error for CountError {}

impl fmt::Display for Count {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let magnitude = self.0.unsigned_abs();
        let whole = magnitude / SCALE_FACTOR as u128;
        let mut fraction = magnitude % SCALE_FACTOR as u128;
        if self.is_negative() {
            f.write_str("-")?;
        }
        write!(f, "{whole}")?;
        if fraction != 0 {
            let mut width = COUNT_SCALE as usize;
            while fraction.is_multiple_of(10) {
                fraction /= 10;
                width -= 1;
            }
            write!(f, ".{fraction:0width$}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Count {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Count({self})")
    }
}

impl std::str::FromStr for Count {
    type Err = CountError;

    fn from_str(s: &str) -> Result<Count, CountError> {
        Count::parse(s)
    }
}

/// Parsed significand, fractional precision, sign, and decimal exponent.
struct Lexed<'a> {
    negative: bool,
    digits: DigitRun<'a>,
    fraction_len: i64,
    exponent: i64,
}

/// The digits of a number as two runs of the original bytes — the integer part and the fraction —
/// read left to right without being copied into a buffer.
#[derive(Clone, Copy)]
struct DigitRun<'a> {
    whole: &'a [u8],
    fraction: &'a [u8],
}

impl DigitRun<'_> {
    /// How many digits there are in total.
    fn len(&self) -> usize {
        self.whole.len() + self.fraction.len()
    }

    /// The digit at `i`, counting from the left across both runs.
    fn at(&self, i: usize) -> u8 {
        if i < self.whole.len() {
            self.whole[i]
        } else {
            self.fraction[i - self.whole.len()]
        }
    }
}

/// Saturation magnitude for an exponent too large to affect a nonzero representable count.
const ABSURD_EXPONENT: i64 = 1 << 40;

/// The byte at `i`, by value, or `None` past the end.
fn byte_at(text: &[u8], i: usize) -> Option<u8> {
    text.get(i).copied()
}

/// Read the JSON number grammar strictly, or refuse.
fn lex(text: &[u8]) -> Result<Lexed<'_>, CountError> {
    if text.is_empty() {
        return Err(CountError::Empty);
    }
    let mut i = 0usize;

    let negative = text[i] == b'-';
    if negative {
        i += 1;
    }

    let whole_start = i;
    match byte_at(text, i) {
        Some(b'0') => {
            i += 1;
            if byte_at(text, i).is_some_and(|d| d.is_ascii_digit()) {
                return Err(CountError::Malformed);
            }
        }
        Some(d) if d.is_ascii_digit() => {
            while byte_at(text, i).is_some_and(|d| d.is_ascii_digit()) {
                i += 1;
            }
        }
        _ => return Err(CountError::Malformed),
    }
    let whole = &text[whole_start..i];

    let mut fraction: &[u8] = &[];
    if byte_at(text, i) == Some(b'.') {
        i += 1;
        let start = i;
        while byte_at(text, i).is_some_and(|d| d.is_ascii_digit()) {
            i += 1;
        }
        if i == start {
            return Err(CountError::Malformed);
        }
        fraction = &text[start..i];
    }

    let mut exponent = 0i64;
    if matches!(byte_at(text, i), Some(b'e' | b'E')) {
        i += 1;
        let exponent_negative = match byte_at(text, i) {
            Some(b'-') => {
                i += 1;
                true
            }
            Some(b'+') => {
                i += 1;
                false
            }
            _ => false,
        };
        let start = i;
        let mut absurd = false;
        while let Some(d) = byte_at(text, i) {
            if !d.is_ascii_digit() {
                break;
            }

            exponent = match exponent
                .checked_mul(10)
                .and_then(|v| v.checked_add(i64::from(d - b'0')))
            {
                Some(v) if v <= ABSURD_EXPONENT => v,
                _ => {
                    absurd = true;
                    ABSURD_EXPONENT
                }
            };
            i += 1;
        }
        if i == start {
            return Err(CountError::Malformed);
        }
        if absurd {
            exponent = ABSURD_EXPONENT;
        }
        if exponent_negative {
            exponent = -exponent;
        }
    }

    if i != text.len() {
        return Err(CountError::Malformed);
    }

    let digits = DigitRun { whole, fraction };
    Ok(Lexed {
        negative,
        digits,
        fraction_len: fraction.len() as i64,
        exponent,
    })
}

/// Turn a digit run and a decimal shift into the mantissa at [`COUNT_SCALE`].
fn mantissa(
    digits: DigitRun<'_>,
    first_nonzero: usize,
    shift: i64,
    negative: bool,
) -> Result<Count, CountError> {
    let mut hi = digits.len();
    let mut shift = shift;

    while shift < 0 {
        if hi == first_nonzero || digits.at(hi - 1) != b'0' {
            return Err(CountError::TooFine);
        }
        hi -= 1;
        shift += 1;
    }

    let mut value: i128 = 0;
    for k in first_nonzero..hi {
        value = value
            .checked_mul(10)
            .and_then(|v| v.checked_sub(i128::from(digits.at(k) - b'0')))
            .ok_or(CountError::OutOfRange)?;
    }
    while shift > 0 {
        value = value.checked_mul(10).ok_or(CountError::OutOfRange)?;
        shift -= 1;
    }

    if negative {
        return Ok(Count(value));
    }

    Ok(Count(value.checked_neg().ok_or(CountError::OutOfRange)?))
}

/// The bytes with ASCII whitespace trimmed from both ends.
fn trim_ascii_whitespace(bytes: &[u8]) -> &[u8] {
    let mut start = 0usize;
    let mut end = bytes.len();
    while start < end && bytes[start].is_ascii_whitespace() {
        start += 1;
    }
    while end > start && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    &bytes[start..end]
}

#[cfg(test)]
#[path = "tests/count_tests.rs"]
mod tests;
