// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A node of the operator's bag, read as serde input straight from its custody tree: the binder's reference
//! parser (`secret_ref::context`) reads a D_SECRET_PATH / D_REF_PATH node through it. No reader, no copy and no
//! scratch: every string and key is handed borrowed from the tree's wiping arena, so a reference holds no
//! operator text anywhere the binder does not wipe (Q24). Numbers are handed as the kernel's reader handed them
//! (binary64: `u64`, else `i64`, else `f64`). A refusal carries no text (it may have been formatted from input).

use std::fmt;

use busbar_contract::secure::{JsonKind, SecretText, SecureJsonView};
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::forward_to_deserialize_any;

/// A node that does not read as the type asked for. No text: the reason may quote input.
#[derive(Debug)]
pub(super) struct Refused;

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the node does not read as asked")
    }
}

impl std::error::Error for Refused {}

impl de::Error for Refused {
    fn custom<T: fmt::Display>(_: T) -> Self {
        Refused
    }
}

/// Whether a number lexeme (a valid JSON number) is written as an integer.
pub(super) fn is_integer(lexeme: &str) -> bool {
    !lexeme.bytes().any(|b| matches!(b, b'.' | b'e' | b'E'))
}

/// One node of a [`busbar_contract::secure::SecureJson`] as a serde `Deserializer`.
#[derive(Clone, Copy)]
pub(super) struct Node<'de>(pub(super) SecureJsonView<'de>);

impl<'de> de::Deserializer<'de> for Node<'de> {
    type Error = Refused;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Refused> {
        let node = self.0;
        match node.kind() {
            JsonKind::Null => visitor.visit_unit(),
            JsonKind::Bool => visitor.visit_bool(node.as_bool().ok_or(Refused)?),
            JsonKind::Number => number(node.number_text().ok_or(Refused)?.expose(), visitor),
            JsonKind::String => visitor.visit_borrowed_str(node.as_text().ok_or(Refused)?.expose()),
            JsonKind::Array => visitor.visit_seq(Items(node.items())),
            JsonKind::Object => visitor.visit_map(Members {
                members: node.members(),
                value: None,
            }),
        }
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Refused> {
        if self.0.is_null() {
            visitor.visit_none()
        } else {
            visitor.visit_some(self)
        }
    }

    // A newtype (the reference position, a settings tree) reads the node itself.
    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Refused> {
        visitor.visit_newtype_struct(self)
    }

    forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf unit
        unit_struct seq tuple tuple_struct map struct enum identifier ignored_any
    }
}

/// A number lexeme as binary64 reads it: an integer that fits `u64`, else one that fits `i64`, else `f64`.
fn number<'de, V: Visitor<'de>>(lexeme: &str, visitor: V) -> Result<V::Value, Refused> {
    if is_integer(lexeme) {
        if let Ok(n) = lexeme.parse::<u64>() {
            return visitor.visit_u64(n);
        }
        if let Ok(n) = lexeme.parse::<i64>() {
            return visitor.visit_i64(n);
        }
    }
    match lexeme.parse::<f64>() {
        Ok(f) if f.is_finite() => visitor.visit_f64(f),
        _ => Err(Refused),
    }
}

struct Items<I>(I);

impl<'de, I: Iterator<Item = SecureJsonView<'de>>> SeqAccess<'de> for Items<I> {
    type Error = Refused;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Refused> {
        match self.0.next() {
            Some(item) => seed.deserialize(Node(item)).map(Some),
            None => Ok(None),
        }
    }
}

struct Members<'de, I> {
    members: I,
    value: Option<SecureJsonView<'de>>,
}

impl<'de, I: Iterator<Item = (SecretText<'de>, SecureJsonView<'de>)>> MapAccess<'de>
    for Members<'de, I>
{
    type Error = Refused;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Refused> {
        let Some((key, value)) = self.members.next() else {
            return Ok(None);
        };
        self.value = Some(value);
        seed.deserialize(de::value::BorrowedStrDeserializer::<Refused>::new(
            key.expose(),
        ))
        .map(Some)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Refused> {
        let value = self.value.take().ok_or(Refused)?;
        seed.deserialize(Node(value))
    }
}
