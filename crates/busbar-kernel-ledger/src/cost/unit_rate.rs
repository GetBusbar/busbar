// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! AN OPEN METER CLASS'S CONFIGURED RATE, in the rate card's own representation (#83a O1: the rate-card

use crate::cold::refusal;

/// **ONE METER UNIT'S CONFIGURED RATE, held the way the rate card holds it: an integer number
/// of NANO-units per unit**.
///
/// Every unit is a plane-declared one (D3): any unit string a plane declares with its meter, such as
/// `calls` or `stuff`, has its rate configured in micro-units per unit, never as a float: the configured
/// text is read EXACTLY, by integer arithmetic over its digits
/// ([`busbar_contract::Count`]), straight into the rate card's own representation. A rate finer than one
/// nano-unit, negative, or past a `u64` of nano-units is REFUSED at parse — a rate card that cannot hold
/// a configured rate must not claim to, and a refusal at the config boundary is the boot
/// refusal #77(5) asks for.
///
/// **THE WIRE FORM.** An integer (`calls: 2000` — 2000 micro-units per unit) or a decimal STRING
/// (`calls: "0.5"`). A bare YAML/JSON float (`0.5` unquoted) is refused: it has already
/// transited a binary double by the time it reaches this type, and a double cannot hold `0.1`. A
/// JSON number read by the exact-number reader arrives as its lexeme, which never transited a
/// double, and is read exactly like the string form. Serialization preserves the exact rate. Whole micro-unit rates
/// serialize as integers and fractional rates as decimal strings with trailing zeroes removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UnitRate(u64);

/// Nano-units per configured micro-unit: the one scale step between the config's unit and the rate card's
const NANOS_PER_MICRO_UNIT: u64 = super::NANOS_PER_MICRO as u64;

impl UnitRate {
    /// An exact already-resolved nano-unit rate; every `u64` is representable.
    pub const fn from_nanos(nanos_per_unit: u64) -> Self {
        Self(nanos_per_unit)
    }

    /// The rate in the rate card's representation: integer nano-units per unit.
    pub const fn nanos_per_unit(self) -> u64 {
        self.0
    }

    /// A whole number of micro-units per unit, exactly; `None` past the representable range.
    pub fn from_whole_micros(micros_per_unit: u64) -> Option<UnitRate> {
        micros_per_unit
            .checked_mul(NANOS_PER_MICRO_UNIT)
            .map(UnitRate)
    }

    /// Decimal text in micro-units per unit, read EXACTLY (no float), or the reason it cannot be.
    fn parse_micros(text: &str) -> Result<UnitRate, String> {
        let count = busbar_contract::count::read_count(text).map_err(|e| {
            refusal(format_args!(
                "`{text}` micro-units per unit is not an exact non-negative decimal rate ({e:?})"
            ))
        })?;

        let per_nano = i128::from(1_000_000 / NANOS_PER_MICRO_UNIT);
        if count.micros() % per_nano != 0 {
            return Err(refusal(format_args!(
                "`{text}` micro-units per unit is finer than one nano-unit, the finest rate the rate_card \
                 holds; round it to three decimal places"
            )));
        }
        u64::try_from(count.micros() / per_nano)
            .map(UnitRate)
            .map_err(|_| {
                refusal(format_args!(
                    "`{text}` micro-units per unit is past the largest rate the rate_card holds"
                ))
            })
    }
}

impl serde::Serialize for UnitRate {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let (whole, frac) = (self.0 / NANOS_PER_MICRO_UNIT, self.0 % NANOS_PER_MICRO_UNIT);
        if frac == 0 {
            s.serialize_u64(whole)
        } else {
            // At most 17 whole digits, the point and three decimals: always fits.
            let mut spelled = super::spelled::Spelled::<32>::new();
            let _ = std::fmt::Write::write_fmt(&mut spelled, format_args!("{whole}.{frac:03}"));
            s.serialize_str(spelled.as_str().trim_end_matches('0'))
        }
    }
}

/// The old lexeme-keeping JSON library's number struct name, until wave 3 of MIN-3 deletes it.
const OLD_NUMBER_TOKEN: &str = "$serde_json::private::Number";

/// Whether `key` is the token a lexeme-keeping JSON reader keys a number's lexeme under: the
/// facade's (sonic-rs) or the old library's, as `busbar_contract::Count` reads them.
fn is_number_token(key: &str) -> bool {
    key == busbar_contract::json::NUMBER_TOKEN || key == OLD_NUMBER_TOKEN
}

impl<'de> serde::Deserialize<'de> for UnitRate {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<UnitRate, D::Error> {
        struct Exact;
        impl<'de> serde::de::Visitor<'de> for Exact {
            type Value = UnitRate;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(
                    "a non-negative integer number of micro-units per unit, or an exact decimal \
                     STRING such as \"0.5\" (a bare float is refused: it is not exact)",
                )
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<UnitRate, E> {
                UnitRate::from_whole_micros(v).ok_or_else(|| {
                    E::custom(format_args!(
                        "{v} micro-units per unit is past the largest rate the rate card holds"
                    ))
                })
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<UnitRate, E> {
                let v = u64::try_from(v)
                    .map_err(|_| E::custom(format_args!("a rate cannot be negative (got {v})")))?;
                self.visit_u64(v)
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<UnitRate, E> {
                UnitRate::parse_micros(v).map_err(E::custom)
            }
            /// The exact-number reader's form of a JSON number (the facade's `parse` and
            /// `from_value`, the store's reader): a one-entry map from the number token to the
            /// number's lexeme. The lexeme never transited a double, so it is read exactly, as the
            /// string form is; a negative one is refused as a negative integer is.
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<UnitRate, A::Error> {
                let token = map.next_key::<String>()?;
                if !token.as_deref().is_some_and(is_number_token) {
                    return Err(serde::de::Error::invalid_type(
                        serde::de::Unexpected::Map,
                        &self,
                    ));
                }
                let lexeme = map.next_value::<String>()?;
                if map.next_key::<serde::de::IgnoredAny>()?.is_some() {
                    return Err(serde::de::Error::invalid_type(
                        serde::de::Unexpected::Map,
                        &self,
                    ));
                }
                if lexeme.starts_with('-') {
                    return Err(serde::de::Error::custom(format_args!(
                        "a rate cannot be negative (got {lexeme})"
                    )));
                }
                UnitRate::parse_micros(&lexeme).map_err(serde::de::Error::custom)
            }
        }
        d.deserialize_any(Exact)
    }
}
