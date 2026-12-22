// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Explicit owner metadata carried through serde's existing field boundaries.

use serde::de::{
    self, DeserializeSeed, EnumAccess, IntoDeserializer, MapAccess, SeqAccess, VariantAccess,
    Visitor,
};
use serde::{Deserialize, Deserializer};
use std::fmt;

use super::Sugars;

pub(super) const REFERENCE: &str = "busbar.secret-reference";

/// Deserialize a document using only the source shorthand its admitted owners declared.
/// Ordinary maps are untouched: shorthand expansion happens only at a `SecretRef` field.
pub fn deserialize<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    deserializer: D,
    sugars: &Sugars,
) -> Result<T, D::Error> {
    T::deserialize(Context {
        inner: deserializer,
        ctx: Ctx { sugars, used: None },
    })
}

/// [`deserialize`], recording into `used` every word the document uses (SECRET-SHORTHAND-BOOT
/// §3.8): the one-entry key of each reference position, declared or not, the fill role of each
/// template, and every one-entry key of a plugin settings bag outside `{literal: …}` and canonical
/// `{module, settings}` subtrees (the positions settings resolution reads shorthand at).
pub fn deserialize_recording<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    deserializer: D,
    sugars: &Sugars,
    used: &UsedWords,
) -> Result<T, D::Error> {
    T::deserialize(Context {
        inner: deserializer,
        ctx: Ctx {
            sugars,
            used: Some(used),
        },
    })
}

/// What one read's parse used of the secret grammar: the shorthand words and the core grammar
/// roles. Filled by [`deserialize_recording`]; positions the parse does not read as a reference or
/// a settings bag (core's own TLS source grammar, `plugins.fetch`) record nothing.
#[derive(Debug, Default)]
pub struct UsedWords {
    words: std::cell::RefCell<std::collections::BTreeSet<String>>,
    roles: std::cell::RefCell<std::collections::BTreeSet<String>>,
}

impl UsedWords {
    fn word(&self, word: &str) {
        self.words.borrow_mut().insert(word.to_owned());
    }

    fn role(&self, role: &str) {
        self.roles.borrow_mut().insert(role.to_owned());
    }

    /// The words and roles recorded, in order.
    #[must_use]
    pub fn into_parts(
        self,
    ) -> (
        std::collections::BTreeSet<String>,
        std::collections::BTreeSet<String>,
    ) {
        (self.words.into_inner(), self.roles.into_inner())
    }

    /// Record the words of a settings bag read outside a recording parse (a stored definition
    /// typed later): the same positions [`deserialize_recording`] records.
    pub fn bag(&self, tree: &serde_json::Value) {
        record_bag(tree, self);
    }
}

/// Every one-entry key of a settings tree outside `{literal: …}` and canonical `{module,
/// settings}` subtrees: the positions `plugin_settings::canonicalize` reads shorthand at.
fn record_bag(tree: &serde_json::Value, used: &UsedWords) {
    match tree {
        serde_json::Value::Object(object) => {
            if object.len() == 1 && object.contains_key(crate::secret_fields::LITERAL_KEY) {
                return;
            }
            if object.contains_key("module")
                && object
                    .keys()
                    .all(|key| key == "module" || key == "settings")
            {
                return;
            }
            if object.len() == 1 {
                if let Some(word) = object.keys().next() {
                    used.word(word);
                }
            }
            for child in object.values() {
                record_bag(child, used);
            }
        }
        serde_json::Value::Array(items) => {
            for child in items {
                record_bag(child, used);
            }
        }
        _ => {}
    }
}

#[derive(Clone, Copy)]
struct Ctx<'a> {
    sugars: &'a Sugars,
    used: Option<&'a UsedWords>,
}

struct Context<'a, D> {
    inner: D,
    ctx: Ctx<'a>,
}
struct Wrapped<'a, V> {
    inner: V,
    ctx: Ctx<'a>,
}

macro_rules! delegate {
    ($($method:ident),* $(,)?) => {$(
        fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
            self.inner.$method(Wrapped { inner: visitor, ctx: self.ctx })
        }
    )*};
}
impl<'de, D: Deserializer<'de>> Deserializer<'de> for Context<'_, D> {
    type Error = D::Error;
    delegate!(
        deserialize_any,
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
        deserialize_option,
        deserialize_unit,
        deserialize_seq,
        deserialize_map,
        deserialize_identifier,
        deserialize_ignored_any
    );
    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_unit_struct(
            name,
            Wrapped {
                inner: visitor,
                ctx: self.ctx,
            },
        )
    }
    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        if name == REFERENCE {
            // Asked through the inner reader's own reference position, so a context nested inside
            // another (a type that reads itself under the installed owners, read by a caller that
            // named its owners) defers to the enclosing one: the context nearest the input governs.
            self.inner.deserialize_newtype_struct(
                REFERENCE,
                Reference {
                    inner: visitor,
                    ctx: self.ctx,
                },
            )
        } else if name == crate::plugin_settings::BAG {
            // A plugin settings bag: its shorthand is read at resolution, so the read records the
            // words it may hold here, where the bag is parsed.
            self.inner.deserialize_newtype_struct(
                crate::plugin_settings::BAG,
                Bag {
                    inner: visitor,
                    ctx: self.ctx,
                },
            )
        } else {
            self.inner.deserialize_newtype_struct(
                name,
                Wrapped {
                    inner: visitor,
                    ctx: self.ctx,
                },
            )
        }
    }
    fn deserialize_tuple<V: Visitor<'de>>(
        self,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_tuple(
            len,
            Wrapped {
                inner: visitor,
                ctx: self.ctx,
            },
        )
    }
    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_tuple_struct(
            name,
            len,
            Wrapped {
                inner: visitor,
                ctx: self.ctx,
            },
        )
    }
    fn deserialize_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_struct(
            name,
            fields,
            Wrapped {
                inner: visitor,
                ctx: self.ctx,
            },
        )
    }
    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_enum(
            name,
            variants,
            Wrapped {
                inner: visitor,
                ctx: self.ctx,
            },
        )
    }
    fn is_human_readable(&self) -> bool {
        self.inner.is_human_readable()
    }
}

macro_rules! visit_scalar {
    ($($method:ident($ty:ty)),* $(,)?) => {$(
        fn $method<E: de::Error>(self, value: $ty) -> Result<Self::Value, E> { self.inner.$method(value) }
    )*};
}
impl<'de, V: Visitor<'de>> Visitor<'de> for Wrapped<'_, V> {
    type Value = V::Value;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.inner.expecting(f)
    }
    visit_scalar!(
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
        visit_byte_buf(Vec<u8>)
    );
    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        self.inner.visit_unit()
    }
    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        self.inner.visit_none()
    }
    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        self.inner.visit_some(Context {
            inner: deserializer,
            ctx: self.ctx,
        })
    }
    fn visit_newtype_struct<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        self.inner.visit_newtype_struct(Context {
            inner: deserializer,
            ctx: self.ctx,
        })
    }
    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
        self.inner.visit_seq(Wrapped {
            inner: seq,
            ctx: self.ctx,
        })
    }
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        self.inner.visit_map(Wrapped {
            inner: map,
            ctx: self.ctx,
        })
    }
    fn visit_enum<A: EnumAccess<'de>>(self, data: A) -> Result<Self::Value, A::Error> {
        self.inner.visit_enum(Wrapped {
            inner: data,
            ctx: self.ctx,
        })
    }
}
impl<'de, S: DeserializeSeed<'de>> DeserializeSeed<'de> for Wrapped<'_, S> {
    type Value = S::Value;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        self.inner.deserialize(Context {
            inner: deserializer,
            ctx: self.ctx,
        })
    }
}
impl<'de, A: SeqAccess<'de>> SeqAccess<'de> for Wrapped<'_, A> {
    type Error = A::Error;
    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, A::Error> {
        self.inner.next_element_seed(Wrapped {
            inner: seed,
            ctx: self.ctx,
        })
    }
    fn size_hint(&self) -> Option<usize> {
        self.inner.size_hint()
    }
}
impl<'de, A: MapAccess<'de>> MapAccess<'de> for Wrapped<'_, A> {
    type Error = A::Error;
    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, A::Error> {
        self.inner.next_key_seed(Wrapped {
            inner: seed,
            ctx: self.ctx,
        })
    }
    fn next_value_seed<T: DeserializeSeed<'de>>(&mut self, seed: T) -> Result<T::Value, A::Error> {
        self.inner.next_value_seed(Wrapped {
            inner: seed,
            ctx: self.ctx,
        })
    }
    fn size_hint(&self) -> Option<usize> {
        self.inner.size_hint()
    }
}
impl<'de, 'a, A: EnumAccess<'de>> EnumAccess<'de> for Wrapped<'a, A> {
    type Error = A::Error;
    type Variant = Wrapped<'a, A::Variant>;
    fn variant_seed<V: DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> Result<(V::Value, Self::Variant), A::Error> {
        let (value, variant) = self.inner.variant_seed(Wrapped {
            inner: seed,
            ctx: self.ctx,
        })?;
        Ok((
            value,
            Wrapped {
                inner: variant,
                ctx: self.ctx,
            },
        ))
    }
}
impl<'de, A: VariantAccess<'de>> VariantAccess<'de> for Wrapped<'_, A> {
    type Error = A::Error;
    fn unit_variant(self) -> Result<(), A::Error> {
        self.inner.unit_variant()
    }
    fn newtype_variant_seed<T: DeserializeSeed<'de>>(self, seed: T) -> Result<T::Value, A::Error> {
        self.inner.newtype_variant_seed(Wrapped {
            inner: seed,
            ctx: self.ctx,
        })
    }
    fn tuple_variant<V: Visitor<'de>>(self, len: usize, visitor: V) -> Result<V::Value, A::Error> {
        self.inner.tuple_variant(
            len,
            Wrapped {
                inner: visitor,
                ctx: self.ctx,
            },
        )
    }
    fn struct_variant<V: Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, A::Error> {
        self.inner.struct_variant(
            fields,
            Wrapped {
                inner: visitor,
                ctx: self.ctx,
            },
        )
    }
}

/// serde_json's exact-number transport key (`arbitrary_precision`).
pub(super) const JSON_NUMBER_TOKEN: &str = "$serde_json::private::Number";

/// The fixed class marker an undeclared-shorthand refusal starts with (BUSBAR-3121). The operator's
/// word is echoed escaped and with this marker removed, so no key in a document can forge the class.
pub const UNDECLARED_MARKER: &str = "BUSBAR-3121\u{b7}undeclared:";

/// The longest echo of an undeclared word, in characters, after escaping.
const ECHOED_WORD_CHARS: usize = 64;

/// The refusal for a one-entry reference map whose key no admitted secret module declares. A
/// shorthand is a secret module's word, never core's: the text names the word, says it is a secret
/// shorthand and what must be installed and admitted for it, and names no plugin.
fn undeclared(word: &str) -> String {
    let mut shown = word.escape_debug().to_string();
    while shown.contains(UNDECLARED_MARKER) {
        shown = shown.replace(UNDECLARED_MARKER, "");
    }
    let shown: String = shown.chars().take(ECHOED_WORD_CHARS).collect();
    format!(
        "{UNDECLARED_MARKER} `{{{shown}: \u{2026}}}` is a secret shorthand, and no admitted secret \
         module declares `{shown}`. Install a signed `kind: secret` module that declares `{shown}` \
         into plugins.dir and admit it (plugins.enabled, plugins.trust), or write the canonical \
         `{{ module: <secret module>, settings: {{ \u{2026} }} }}` reference. `busbar \
         --list-plugins` shows what was admitted."
    )
}

/// The refusal for a one-entry reference map whose key no admitted secret module declares and whose
/// value is not text. That map is not a shorthand use (`{word: text}`), so its key is no shorthand
/// word: it is often the secret itself, pasted where its reference belongs (`{sk-live-…}` reads as a
/// key with no value). The key is never echoed; the class marker is the undeclared one.
const UNDECLARED_KEY_REFUSAL: &str = "BUSBAR-3121\u{b7}undeclared: a one-entry reference map is a \
     secret shorthand `{<word>: <text>}`, and this one holds no text value under a key no admitted \
     secret module declares (key not echoed: it may be the secret itself). Write a declared \
     shorthand with its text value, or the canonical `{ module: <secret module>, settings: { \u{2026} \
     } }` reference. `busbar --list-plugins` shows what was admitted.";

struct Reference<'a, V> {
    inner: V,
    ctx: Ctx<'a>,
}
impl<'de, V: Visitor<'de>> Visitor<'de> for Reference<'_, V> {
    type Value = V::Value;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            "a canonical secret reference or a shorthand declared by an admitted source owner",
        )
    }
    fn visit_newtype_struct<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(self)
    }
    fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
        self.inner.visit_newtype_struct(value.into_deserializer())
    }
    // Every other scalar is an inline literal. serde's default refusal quotes the value
    // (`invalid type: integer `483920175534``), so each is refused here without echoing it.
    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
        Err(E::custom(super::INLINE_LITERAL_REFUSAL))
    }
    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
        Err(E::custom(super::INLINE_LITERAL_REFUSAL))
    }
    fn visit_i128<E: de::Error>(self, _: i128) -> Result<Self::Value, E> {
        Err(E::custom(super::INLINE_LITERAL_REFUSAL))
    }
    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
        Err(E::custom(super::INLINE_LITERAL_REFUSAL))
    }
    fn visit_u128<E: de::Error>(self, _: u128) -> Result<Self::Value, E> {
        Err(E::custom(super::INLINE_LITERAL_REFUSAL))
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
        Err(E::custom(super::INLINE_LITERAL_REFUSAL))
    }
    fn visit_char<E: de::Error>(self, _: char) -> Result<Self::Value, E> {
        Err(E::custom(super::INLINE_LITERAL_REFUSAL))
    }
    fn visit_bytes<E: de::Error>(self, _: &[u8]) -> Result<Self::Value, E> {
        Err(E::custom(super::INLINE_LITERAL_REFUSAL))
    }
    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Err(E::custom(super::INLINE_LITERAL_REFUSAL))
    }
    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        Err(E::custom(super::INLINE_LITERAL_REFUSAL))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        use crate::plugin_settings::Tree;
        use crate::secure::SecureString;
        let mut held = Tree::default();
        while let Some(key) = map.next_key::<SecureString>()? {
            // serde_json (arbitrary_precision) carries a number as this synthetic one-entry map;
            // its value is the literal's text, so it is refused before that value is read.
            if key.as_str() == JSON_NUMBER_TOKEN {
                return Err(de::Error::custom(super::INLINE_LITERAL_REFUSAL));
            }
            let mut value: Tree = map.next_value()?;
            let object = held.0.as_object_mut().expect("reference map");
            if object.contains_key(key.as_str()) {
                return Err(de::Error::custom(
                    "duplicate secret-reference member (value not echoed)",
                ));
            }
            object.insert(key.into_string(), std::mem::take(&mut value.0));
        }
        let object = held.0.as_object().expect("reference map");
        if !object.contains_key("module") && !object.contains_key("template") && object.len() == 1 {
            let (word, value) = object.iter().next().expect("one entry");
            if let Some(used) = self.ctx.used {
                used.word(word);
            }
            let text = value.as_str().filter(|s| !s.trim().is_empty());
            let Some(sugar) = self.ctx.sugars.get(word) else {
                return Err(match text {
                    Some(_) => de::Error::custom(undeclared(word)),
                    None => de::Error::custom(UNDECLARED_KEY_REFUSAL),
                });
            };
            let value = text.ok_or_else(||
                de::Error::custom("a declared secret shorthand requires a non-empty text value (value not echoed)"))?;
            let reference = sugar.checked_reference(value).map_err(de::Error::custom)?;
            held = Tree(serde_json::to_value(reference.writing()).map_err(de::Error::custom)?);
        }
        if held
            .0
            .as_object()
            .expect("reference map")
            .contains_key("template")
        {
            if let Some(used) = self.ctx.used {
                used.role(crate::plugin_settings::sugar_words::SUGAR_ROLE_FILL);
            }
            let reference: super::SecretRef = serde::Deserialize::deserialize(held.clone())
                .map_err(|_| de::Error::custom("malformed core template (value not echoed)"))?;
            reference
                .admitted_template(self.ctx.sugars)
                .map_err(de::Error::custom)?;
        }
        self.inner
            .visit_newtype_struct(held.into_deserializer())
            .map_err(de::Error::custom)
    }
}

/// A plugin settings bag read inside a context: read whole, its shorthand positions recorded, then
/// handed on as read. Any other shape reaches the settings reader unchanged, which refuses it
/// without echoing it.
struct Bag<'a, V> {
    inner: V,
    ctx: Ctx<'a>,
}
impl<'de, V: Visitor<'de>> Visitor<'de> for Bag<'_, V> {
    type Value = V::Value;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.inner.expecting(f)
    }
    fn visit_newtype_struct<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        let tree = crate::plugin_settings::Tree::deserialize(deserializer)?;
        if let Some(used) = self.ctx.used {
            record_bag(&tree.0, used);
        }
        self.inner
            .visit_newtype_struct(tree.into_deserializer())
            .map_err(de::Error::custom)
    }
    visit_scalar!(
        visit_bool(bool),
        visit_i64(i64),
        visit_i128(i128),
        visit_u64(u64),
        visit_u128(u128),
        visit_f64(f64),
        visit_char(char),
        visit_str(&str),
        visit_string(String),
        visit_bytes(&[u8])
    );
    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        self.inner.visit_unit()
    }
    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        self.inner.visit_none()
    }
    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
        self.inner.visit_seq(seq)
    }
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        self.inner.visit_map(map)
    }
}
