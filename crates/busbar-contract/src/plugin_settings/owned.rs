// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Internal normalization keeps every unconsumed key and value guarded even when a
//! reference visitor refuses early. No owner settings decoder is exposed to callers.
use super::{Tree, RAW_JSON_TOKEN};
use crate::secure::SecureString;
use serde::de::{self, DeserializeSeed, IntoDeserializer, MapAccess, SeqAccess, Visitor};
use serde::Deserializer;
use serde_json::Value;

type Error = de::value::Error;

impl<'de> IntoDeserializer<'de, Error> for Tree {
    type Deserializer = Self;
    fn into_deserializer(self) -> Self {
        self
    }
}

impl<'de> Deserializer<'de> for Tree {
    type Error = Error;
    fn deserialize_any<V: Visitor<'de>>(mut self, visitor: V) -> Result<V::Value, Error> {
        match &mut self.0 {
            Value::Null => visitor.visit_unit(),
            Value::Bool(value) => visitor.visit_bool(*value),
            Value::Number(value) => (&*value)
                .deserialize_any(visitor)
                .map_err(de::Error::custom),
            Value::String(value) => visitor.visit_str(value),
            Value::Array(values) => {
                let held: Vec<Tree> = std::mem::take(values).into_iter().map(Tree).collect();
                visitor.visit_seq(Sequence(held.into_iter()))
            }
            Value::Object(values) => {
                let held: Vec<_> = std::mem::take(values)
                    .into_iter()
                    .map(|(key, value)| (SecureString::from(key), Tree(value)))
                    .collect();
                visitor.visit_map(Object {
                    entries: held.into_iter(),
                    pending: None,
                })
            }
        }
    }
    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        if self.0.is_null() {
            visitor.visit_none()
        } else {
            visitor.visit_some(self)
        }
    }
    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Error> {
        if name == RAW_JSON_TOKEN {
            // Normalization must use the same physical-token distinction as JSON input.
            // Encode in guarded storage and lend it without extending the local lifetime.
            let bytes = self.encode().map_err(de::Error::custom)?;
            let text = std::str::from_utf8(&bytes.0).map_err(de::Error::custom)?;
            return visitor.visit_map(RawDocument(Some(text)));
        }
        visitor.visit_newtype_struct(self)
    }
    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 char str string bytes byte_buf
        unit unit_struct seq tuple tuple_struct map struct enum identifier ignored_any
    }
}

struct RawDocument<'a>(Option<&'a str>);
impl<'de> MapAccess<'de> for RawDocument<'_> {
    type Error = Error;
    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Error> {
        self.0
            .map(|_| seed.deserialize(de::value::BorrowedStrDeserializer::new(RAW_JSON_TOKEN)))
            .transpose()
    }
    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Error> {
        let text = self
            .0
            .take()
            .ok_or_else(|| de::Error::custom("missing raw settings"))?;
        seed.deserialize(de::value::StrDeserializer::new(text))
    }
}

struct Sequence(std::vec::IntoIter<Tree>);
impl<'de> SeqAccess<'de> for Sequence {
    type Error = Error;
    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Error> {
        self.0
            .next()
            .map(|value| seed.deserialize(value))
            .transpose()
    }
    fn size_hint(&self) -> Option<usize> {
        Some(self.0.len())
    }
}

struct Object {
    entries: std::vec::IntoIter<(SecureString, Tree)>,
    pending: Option<Tree>,
}
impl<'de> MapAccess<'de> for Object {
    type Error = Error;
    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Error> {
        let Some((key, value)) = self.entries.next() else {
            return Ok(None);
        };
        self.pending = Some(value);
        seed.deserialize(Tree(Value::String(key.into_string())))
            .map(Some)
    }
    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Error> {
        let value = self
            .pending
            .take()
            .ok_or_else(|| de::Error::custom("missing reference value"))?;
        seed.deserialize(value)
    }
    fn size_hint(&self) -> Option<usize> {
        Some(self.entries.len())
    }
}
