// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Binary64 adapter over `serde_json::Deserializer` (`forbid(unsafe_code)`).
//!
//! With `serde_json/arbitrary_precision` unified across the workspace, `deserialize_any` emits
//! numbers as synthetic `$serde_json::private::Number` maps. [`Binary64Deserializer`] intercepts
//! those synthetic maps and dispatches `u64` / `i64` / finite `f64` to the inner visitor while
//! preserving physical JSON objects (even ones carrying a `$serde_json::private::Number` key).

#![forbid(unsafe_code)]

use std::fmt;
use std::marker::PhantomData;

use serde::de::{
    self, Deserialize, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess,
    VariantAccess, Visitor, value::StringDeserializer,
};

const NUMBER_TOKEN: &str = "$serde_json::private::Number";
const RAW_VALUE_TOKEN: &str = "$serde_json::private::RawValue";

/// Deserializer wrapper delivering binary64 numbers (`u64` / `i64` / finite `f64`) to
/// `deserialize_any` visitors under workspace-wide `serde_json/arbitrary_precision`.
pub(crate) struct Binary64Deserializer<D>(D);

impl<D> Binary64Deserializer<D> {
    pub(crate) fn new(inner: D) -> Self {
        Self(inner)
    }
}

macro_rules! forward_primitive {
    ($($method:ident),* $(,)?) => {
        $(
            fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
                self.0.$method(visitor)
            }
        )*
    };
}

impl<'de, D: Deserializer<'de>> Deserializer<'de> for Binary64Deserializer<D> {
    type Error = D::Error;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.0.deserialize_any(Binary64Visitor {
            visitor,
            probe_number: true,
        })
    }

    forward_primitive!(
        deserialize_bool,
        deserialize_i8,
        deserialize_i16,
        deserialize_i32,
        deserialize_i64,
        deserialize_i128,
        deserialize_u8,
        deserialize_u16,
        deserialize_u32,
        deserialize_u64,
        deserialize_u128,
        deserialize_f32,
        deserialize_f64,
        deserialize_char,
        deserialize_str,
        deserialize_string,
        deserialize_bytes,
        deserialize_byte_buf,
        deserialize_unit,
        deserialize_identifier,
        deserialize_ignored_any,
    );

    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.0.deserialize_unit_struct(name, visitor)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.0.deserialize_option(Binary64Visitor {
            visitor,
            probe_number: false,
        })
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        if name == RAW_VALUE_TOKEN {
            return self.0.deserialize_newtype_struct(name, visitor);
        }
        self.0.deserialize_newtype_struct(
            name,
            Binary64Visitor {
                visitor,
                probe_number: false,
            },
        )
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.0.deserialize_seq(Binary64Visitor {
            visitor,
            probe_number: false,
        })
    }

    fn deserialize_tuple<V: Visitor<'de>>(
        self,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.0.deserialize_tuple(
            len,
            Binary64Visitor {
                visitor,
                probe_number: false,
            },
        )
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.0.deserialize_tuple_struct(
            name,
            len,
            Binary64Visitor {
                visitor,
                probe_number: false,
            },
        )
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.0.deserialize_map(Binary64Visitor {
            visitor,
            probe_number: false,
        })
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.0.deserialize_struct(
            name,
            fields,
            Binary64Visitor {
                visitor,
                probe_number: false,
            },
        )
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.0.deserialize_enum(
            name,
            variants,
            Binary64Visitor {
                visitor,
                probe_number: false,
            },
        )
    }

    fn is_human_readable(&self) -> bool {
        self.0.is_human_readable()
    }
}

struct Binary64Visitor<V> {
    visitor: V,
    probe_number: bool,
}

macro_rules! forward_visit {
    ($($method:ident($ty:ty)),* $(,)?) => {
        $(
            fn $method<E: de::Error>(self, v: $ty) -> Result<Self::Value, E> {
                self.visitor.$method(v)
            }
        )*
    };
}

impl<'de, V: Visitor<'de>> Visitor<'de> for Binary64Visitor<V> {
    type Value = V::Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.visitor.expecting(f)
    }

    forward_visit!(
        visit_bool(bool),
        visit_i8(i8),
        visit_i16(i16),
        visit_i32(i32),
        visit_i64(i64),
        visit_i128(i128),
        visit_u8(u8),
        visit_u16(u16),
        visit_u32(u32),
        visit_u64(u64),
        visit_u128(u128),
        visit_f32(f32),
        visit_f64(f64),
        visit_char(char),
        visit_str(&str),
        visit_borrowed_str(&'de str),
        visit_string(String),
        visit_bytes(&[u8]),
        visit_borrowed_bytes(&'de [u8]),
        visit_byte_buf(Vec<u8>),
    );

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        self.visitor.visit_none()
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        self.visitor.visit_unit()
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        self.visitor.visit_some(Binary64Deserializer(deserializer))
    }

    fn visit_newtype_struct<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        self.visitor
            .visit_newtype_struct(Binary64Deserializer(deserializer))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
        self.visitor.visit_seq(Binary64SeqAccess(seq))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        if !self.probe_number {
            return self.visitor.visit_map(Binary64MapAccess(map));
        }
        let Some(first_key) = map.next_key::<String>()? else {
            return self
                .visitor
                .visit_map(EmptyMapAccess(PhantomData::<A::Error>));
        };
        if first_key == NUMBER_TOKEN {
            match map.next_value_seed(NumberOrRaw)? {
                ProbedValue::SyntheticNumber(lexeme) => {
                    if map.next_key::<de::IgnoredAny>()?.is_some() {
                        return Err(de::Error::custom("expected a single number field"));
                    }
                    return visit_binary64(&lexeme, self.visitor);
                }
                ProbedValue::PhysicalRaw(raw) => {
                    return self.visitor.visit_map(ReplayMapAccess {
                        first_key: Some(first_key),
                        first_raw: Some(raw),
                        rest: map,
                    });
                }
            }
        }
        self.visitor.visit_map(ReplayMapAccess {
            first_key: Some(first_key),
            first_raw: None,
            rest: map,
        })
    }

    fn visit_enum<A: EnumAccess<'de>>(self, data: A) -> Result<Self::Value, A::Error> {
        self.visitor.visit_enum(Binary64EnumAccess(data))
    }
}

struct Binary64Seed<S>(S);

impl<'de, S: DeserializeSeed<'de>> DeserializeSeed<'de> for Binary64Seed<S> {
    type Value = S::Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        self.0.deserialize(Binary64Deserializer(deserializer))
    }
}

struct Binary64SeqAccess<A>(A);

impl<'de, A: SeqAccess<'de>> SeqAccess<'de> for Binary64SeqAccess<A> {
    type Error = A::Error;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Self::Error> {
        self.0.next_element_seed(Binary64Seed(seed))
    }

    fn size_hint(&self) -> Option<usize> {
        self.0.size_hint()
    }
}

struct Binary64MapAccess<A>(A);

impl<'de, A: MapAccess<'de>> MapAccess<'de> for Binary64MapAccess<A> {
    type Error = A::Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Self::Error> {
        self.0.next_key_seed(Binary64Seed(seed))
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, Self::Error> {
        self.0.next_value_seed(Binary64Seed(seed))
    }

    fn size_hint(&self) -> Option<usize> {
        self.0.size_hint()
    }
}

struct EmptyMapAccess<E>(PhantomData<E>);

impl<'de, E: de::Error> MapAccess<'de> for EmptyMapAccess<E> {
    type Error = E;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        _seed: K,
    ) -> Result<Option<K::Value>, Self::Error> {
        Ok(None)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        _seed: V,
    ) -> Result<V::Value, Self::Error> {
        Err(E::custom("unexpected empty map value"))
    }
}

struct ReplayMapAccess<'de, A> {
    first_key: Option<String>,
    first_raw: Option<&'de str>,
    rest: A,
}

impl<'de, A: MapAccess<'de>> MapAccess<'de> for ReplayMapAccess<'de, A> {
    type Error = A::Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Self::Error> {
        if let Some(key) = self.first_key.take() {
            return seed
                .deserialize(StringDeserializer::<A::Error>::new(key))
                .map(Some);
        }
        self.rest.next_key_seed(Binary64Seed(seed))
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, Self::Error> {
        if let Some(raw) = self.first_raw.take() {
            let mut de = serde_json::Deserializer::from_str(raw);
            de.disable_recursion_limit();
            let value = seed
                .deserialize(Binary64Deserializer::new(&mut de))
                .map_err(de::Error::custom)?;
            de.end().map_err(de::Error::custom)?;
            return Ok(value);
        }
        self.rest.next_value_seed(Binary64Seed(seed))
    }
}

struct Binary64EnumAccess<A>(A);

impl<'de, A: EnumAccess<'de>> EnumAccess<'de> for Binary64EnumAccess<A> {
    type Error = A::Error;
    type Variant = Binary64VariantAccess<A::Variant>;

    fn variant_seed<V: DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> Result<(V::Value, Self::Variant), Self::Error> {
        let (value, variant) = self.0.variant_seed(Binary64Seed(seed))?;
        Ok((value, Binary64VariantAccess(variant)))
    }
}

struct Binary64VariantAccess<A>(A);

impl<'de, A: VariantAccess<'de>> VariantAccess<'de> for Binary64VariantAccess<A> {
    type Error = A::Error;

    fn unit_variant(self) -> Result<(), Self::Error> {
        self.0.unit_variant()
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(
        self,
        seed: T,
    ) -> Result<T::Value, Self::Error> {
        self.0.newtype_variant_seed(Binary64Seed(seed))
    }

    fn tuple_variant<V: Visitor<'de>>(
        self,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.0.tuple_variant(
            len,
            Binary64Visitor {
                visitor,
                probe_number: false,
            },
        )
    }

    fn struct_variant<V: Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.0.struct_variant(
            fields,
            Binary64Visitor {
                visitor,
                probe_number: false,
            },
        )
    }
}

enum ProbedValue<'de> {
    SyntheticNumber(String),
    PhysicalRaw(&'de str),
}

struct BorrowedRawStr<'de>(&'de str);

impl<'de> Deserialize<'de> for BorrowedRawStr<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StrVisitor;
        impl<'de> Visitor<'de> for StrVisitor {
            type Value = BorrowedRawStr<'de>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a borrowed raw JSON slice")
            }
            fn visit_borrowed_str<E: de::Error>(self, v: &'de str) -> Result<Self::Value, E> {
                Ok(BorrowedRawStr(v))
            }
        }
        deserializer.deserialize_str(StrVisitor)
    }
}

struct NumberOrRaw;

impl<'de> DeserializeSeed<'de> for NumberOrRaw {
    type Value = ProbedValue<'de>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        struct Probe;

        #[allow(clippy::serde_api_misuse)]
        impl<'de> Visitor<'de> for Probe {
            type Value = ProbedValue<'de>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON number or value")
            }

            // `serde_json::NumberDeserializer` delivers the lexeme through an owned
            // `StringDeserializer`, which forwards `deserialize_newtype_struct` to `visit_string`.
            fn visit_string<E: de::Error>(self, lexeme: String) -> Result<Self::Value, E> {
                Ok(ProbedValue::SyntheticNumber(lexeme))
            }

            // A physical JSON object's value hits `serde_json::Deserializer::deserialize_raw_value`,
            // which delivers a 1-entry map carrying the borrowed raw JSON slice.
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let key = map.next_key::<String>()?;
                if key.as_deref() != Some(RAW_VALUE_TOKEN) {
                    return Err(de::Error::custom("invalid raw JSON value"));
                }
                let BorrowedRawStr(raw) = map.next_value::<BorrowedRawStr<'de>>()?;
                if map.next_key::<de::IgnoredAny>()?.is_some() {
                    return Err(de::Error::custom("invalid raw JSON value"));
                }
                Ok(ProbedValue::PhysicalRaw(raw))
            }
        }

        deserializer.deserialize_newtype_struct(RAW_VALUE_TOKEN, Probe)
    }
}

enum ParsedNum {
    U(u64),
    I(i64),
    F(f64),
}

fn parse_binary64(lexeme: &str) -> Option<ParsedNum> {
    if let Ok(unsigned) = lexeme.parse::<u64>() {
        return Some(ParsedNum::U(unsigned));
    }
    if lexeme != "-0"
        && let Ok(signed) = lexeme.parse::<i64>()
    {
        return Some(ParsedNum::I(signed));
    }
    lexeme
        .parse::<f64>()
        .ok()
        .filter(|value| value.is_finite())
        .map(ParsedNum::F)
}

fn visit_binary64<'de, V: Visitor<'de>, E: de::Error>(
    lexeme: &str,
    visitor: V,
) -> Result<V::Value, E> {
    match parse_binary64(lexeme) {
        Some(ParsedNum::U(unsigned)) => visitor.visit_u64(unsigned),
        Some(ParsedNum::I(signed)) => visitor.visit_i64(signed),
        Some(ParsedNum::F(float)) => visitor.visit_f64(float),
        None => Err(E::custom("JSON number out of range")),
    }
}
