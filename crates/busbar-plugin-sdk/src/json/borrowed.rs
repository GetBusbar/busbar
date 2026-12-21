// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Zero-copy borrowed RFC 8259 JSON deserializer into a caller-owned wiping arena (`forbid(unsafe_code)`).
//!
//! Unescaped strings and [`BorrowedRaw`] tokens borrow straight from `input`; escaped strings decode
//! strictly into the caller-supplied `decoded: &mut [u8]` slice with zero heap allocation. Every
//! [`BorrowedError`] carries only a fixed static reason and input position, never input bytes or
//! visitor-supplied text.

#![forbid(unsafe_code)]

use std::fmt;

use serde::de::{
    self, Deserialize, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess,
    VariantAccess, Visitor,
};

use super::{Category, JsonType};

/// The exact-number map key emitted by [`from_slice_borrowed`] / [`from_slice_borrowed_native`]
/// during `deserialize_any`. Its address (checked via [`is_number_token`]) distinguishes a parser
/// number from any physical JSON object key with the same spelling.
pub static NUMBER_TOKEN: &str = "$serde_json::private::Number";

/// Internal newtype tag for [`BorrowedRaw`].
const BORROWED_RAW_TOKEN: &str = "$busbar::BorrowedRaw";

/// `serde_json` raw-value newtype tag (refused on physical JSON values in borrowed mode so a
/// physical object cannot spoof a synthetic `serde_json` number lexeme).
const RAW_VALUE_TOKEN: &str = "$serde_json::private::RawValue";

/// Maximum container nesting depth admitted by the borrowed reader.
const MAX_BORROWED_DEPTH: usize = 254;

/// Whether `s` is [`NUMBER_TOKEN`] itself (same data pointer and length), not merely equal text.
#[must_use]
pub fn is_number_token(s: &str) -> bool {
    std::ptr::eq(s.as_ptr(), NUMBER_TOKEN.as_ptr()) && s.len() == NUMBER_TOKEN.len()
}

/// A position and fixed classification; never owns an input excerpt or visitor message.
#[derive(Clone, Copy, Debug)]
pub struct BorrowedError {
    category: Category,
    reason: &'static str,
    offset: usize,
    line: usize,
    column: usize,
}

impl BorrowedError {
    pub(crate) fn data(reason: &'static str) -> Self {
        Self {
            category: Category::Data,
            reason,
            offset: 0,
            line: 1,
            column: 1,
        }
    }

    #[cold]
    fn at(bytes: &[u8], offset: usize, category: Category, reason: &'static str) -> Self {
        let clamped = offset.min(bytes.len());
        let mut line = 1usize;
        let mut column = 1usize;
        for &b in &bytes[..clamped] {
            if b == b'\n' {
                line += 1;
                column = 1;
            } else {
                column += 1;
            }
        }
        Self {
            category,
            reason,
            offset: clamped,
            line,
            column,
        }
    }

    /// Error classification without input text.
    #[must_use]
    pub fn classify(&self) -> Category {
        self.category
    }

    /// Fixed reason text, without input or visitor-supplied text.
    #[must_use]
    pub fn reason(&self) -> &'static str {
        self.reason
    }

    /// Byte offset in the original input.
    #[must_use]
    pub fn offset(&self) -> usize {
        self.offset
    }

    /// One-based line in the original input.
    #[must_use]
    pub fn line(&self) -> usize {
        self.line
    }

    /// One-based column in the original input.
    #[must_use]
    pub fn column(&self) -> usize {
        self.column
    }
}

impl fmt::Display for BorrowedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} at line {} column {}",
            self.reason, self.line, self.column
        )
    }
}

impl std::error::Error for BorrowedError {}

impl de::Error for BorrowedError {
    fn custom<T: fmt::Display>(_: T) -> Self {
        Self::data("invalid JSON value")
    }

    fn invalid_type(_: de::Unexpected<'_>, _: &dyn de::Expected) -> Self {
        Self::data("JSON type mismatch")
    }

    fn invalid_value(_: de::Unexpected<'_>, _: &dyn de::Expected) -> Self {
        Self::data("invalid JSON value")
    }

    fn invalid_length(_: usize, _: &dyn de::Expected) -> Self {
        Self::data("invalid JSON length")
    }

    fn unknown_variant(_: &str, _: &'static [&'static str]) -> Self {
        Self::data("unknown JSON variant")
    }

    fn unknown_field(_: &str, _: &'static [&'static str]) -> Self {
        Self::data("unknown JSON field")
    }

    fn missing_field(_: &'static str) -> Self {
        Self::data("missing JSON field")
    }

    fn duplicate_field(_: &'static str) -> Self {
        Self::data("duplicate JSON field")
    }
}

/// A validated original JSON token slice, including quotes and escapes.
#[derive(Clone, Copy)]
pub struct BorrowedRaw<'de> {
    raw: &'de str,
}

impl<'de> BorrowedRaw<'de> {
    /// The exact original JSON token, not decoded string contents.
    #[must_use]
    pub fn as_json(&self) -> &'de str {
        self.raw
    }

    /// Token kind without decoding or materializing it.
    #[must_use]
    pub fn kind(&self) -> JsonType {
        match self.raw.as_bytes().first().copied() {
            Some(b'"') => JsonType::String,
            Some(b'{') => JsonType::Object,
            Some(b'[') => JsonType::Array,
            Some(b'n') => JsonType::Null,
            Some(b't' | b'f') => JsonType::Boolean,
            _ => JsonType::Number,
        }
    }
}

impl fmt::Debug for BorrowedRaw<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BorrowedRaw")
            .field("kind", &self.kind())
            .finish_non_exhaustive()
    }
}

struct BorrowedRawVisitor;

impl<'de> Visitor<'de> for BorrowedRawVisitor {
    type Value = BorrowedRaw<'de>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a borrowed raw JSON token")
    }

    fn visit_borrowed_str<E: de::Error>(self, raw: &'de str) -> Result<Self::Value, E> {
        Ok(BorrowedRaw { raw })
    }
}

impl<'de: 'a, 'a> Deserialize<'de> for BorrowedRaw<'a> {
    fn deserialize<D: Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        decoder
            .deserialize_newtype_struct(BORROWED_RAW_TOKEN, BorrowedRawVisitor)
            .map(|value| Self { raw: value.raw })
    }
}

/// Deserialize with stable borrowed strings, including escaped strings decoded into `decoded`.
///
/// `decoded` must be at least as long as `input` and remain alive for the returned result's
/// lifetime. Callers handling credentials should keep both in wiping buffers.
pub fn from_slice_borrowed<'de, T: Deserialize<'de>>(
    input: &'de [u8],
    decoded: &'de mut [u8],
) -> Result<T, BorrowedError> {
    let src = validate_buffers(input, decoded)?;
    let mut de = BorrowedDeserializer {
        src,
        pos: 0,
        arena: decoded,
        depth: 0,
    };
    let value = T::deserialize(&mut de)?;
    de.end()?;
    Ok(value)
}

/// Validate the complete document (strict UTF-8, RFC 8259 grammar, bounded nesting, no trailing
/// bytes) before borrowing `T` via [`from_slice_borrowed`].
pub fn from_slice_borrowed_native<'de, T: Deserialize<'de>>(
    input: &'de [u8],
    decoded: &'de mut [u8],
) -> Result<T, BorrowedError> {
    let src = validate_buffers(input, decoded)?;
    let mut validator = BorrowedDeserializer {
        src,
        pos: 0,
        arena: &mut [],
        depth: 0,
    };
    let _ = validator.skip_value()?;
    validator.end()?;
    let mut de = BorrowedDeserializer {
        src,
        pos: 0,
        arena: decoded,
        depth: 0,
    };
    let value = T::deserialize(&mut de)?;
    de.end()?;
    Ok(value)
}

fn validate_buffers<'de>(input: &'de [u8], decoded: &[u8]) -> Result<&'de str, BorrowedError> {
    if decoded.len() < input.len() {
        return Err(BorrowedError::data("insufficient decode scratch"));
    }
    if input.len() > u32::MAX as usize {
        return Err(BorrowedError::data("JSON input too large"));
    }
    std::str::from_utf8(input).map_err(|err| {
        BorrowedError::at(
            input,
            err.valid_up_to(),
            Category::Syntax,
            "invalid UTF-8 in JSON",
        )
    })
}

struct BorrowedDeserializer<'de> {
    src: &'de str,
    pos: usize,
    arena: &'de mut [u8],
    depth: usize,
}

impl<'de> BorrowedDeserializer<'de> {
    fn bytes(&self) -> &'de [u8] {
        self.src.as_bytes()
    }

    fn err(&self, category: Category, reason: &'static str) -> BorrowedError {
        BorrowedError::at(self.bytes(), self.pos, category, reason)
    }

    fn err_at(&self, offset: usize, category: Category, reason: &'static str) -> BorrowedError {
        BorrowedError::at(self.bytes(), offset, category, reason)
    }

    fn peek(&self) -> Option<u8> {
        self.bytes().get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        let bytes = self.bytes();
        while let Some(&b) = bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek_ws(&mut self) -> Result<u8, BorrowedError> {
        self.skip_ws();
        self.peek()
            .ok_or_else(|| self.err(Category::Eof, "unexpected end of JSON"))
    }

    fn end(&mut self) -> Result<(), BorrowedError> {
        self.skip_ws();
        if self.pos != self.src.len() {
            return Err(self.err(Category::Syntax, "invalid JSON syntax"));
        }
        Ok(())
    }

    fn consume_literal(&mut self, literal: &[u8]) -> Result<(), BorrowedError> {
        let end = self.pos.saturating_add(literal.len());
        if end > self.src.len() {
            return Err(self.err(Category::Eof, "unexpected end of JSON"));
        }
        if &self.bytes()[self.pos..end] != literal {
            return Err(self.err(Category::Syntax, "invalid JSON syntax"));
        }
        self.pos = end;
        Ok(())
    }

    fn parse_hex4(&mut self) -> Result<u16, BorrowedError> {
        let end = self.pos.saturating_add(4);
        if end > self.src.len() {
            return Err(self.err(Category::Eof, "unexpected end of JSON"));
        }
        let mut value = 0u16;
        for &b in &self.bytes()[self.pos..end] {
            let nibble = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => return Err(self.err(Category::Syntax, "invalid JSON syntax")),
            };
            value = (value << 4) | nibble;
        }
        self.pos = end;
        Ok(value)
    }

    fn parse_unicode_escape(&mut self) -> Result<char, BorrowedError> {
        let code = self.parse_hex4()?;
        if (0xD800..=0xDBFF).contains(&code) {
            if self.bytes().get(self.pos..self.pos + 2) != Some(b"\\u") {
                return Err(self.err(Category::Syntax, "invalid JSON syntax"));
            }
            self.pos += 2;
            let low = self.parse_hex4()?;
            if !(0xDC00..=0xDFFF).contains(&low) {
                return Err(self.err(Category::Syntax, "invalid JSON syntax"));
            }
            let scalar = 0x1_0000 + ((u32::from(code) - 0xD800) << 10) + (u32::from(low) - 0xDC00);
            char::from_u32(scalar).ok_or_else(|| self.err(Category::Syntax, "invalid JSON syntax"))
        } else if (0xDC00..=0xDFFF).contains(&code) {
            Err(self.err(Category::Syntax, "invalid JSON syntax"))
        } else {
            char::from_u32(u32::from(code))
                .ok_or_else(|| self.err(Category::Syntax, "invalid JSON syntax"))
        }
    }

    fn parse_str(&mut self) -> Result<&'de str, BorrowedError> {
        if self.peek_ws()? != b'"' {
            return Err(self.err(Category::Data, "JSON type mismatch"));
        }
        self.pos += 1;
        let body_start = self.pos;
        let bytes = self.bytes();
        while let Some(&b) = bytes.get(self.pos) {
            match b {
                b'"' => {
                    let s = &self.src[body_start..self.pos];
                    self.pos += 1;
                    return Ok(s);
                }
                b'\\' => break,
                0x00..=0x1F => return Err(self.err(Category::Syntax, "invalid JSON syntax")),
                _ => self.pos += 1,
            }
        }
        if self.pos >= bytes.len() {
            return Err(self.err(Category::Eof, "unexpected end of JSON"));
        }
        let prefix = &bytes[body_start..self.pos];
        if prefix.len() > self.arena.len() {
            return Err(BorrowedError::data("insufficient decode scratch"));
        }
        self.arena[..prefix.len()].copy_from_slice(prefix);
        let mut written = prefix.len();
        loop {
            let b = self
                .peek()
                .ok_or_else(|| self.err(Category::Eof, "unexpected end of JSON"))?;
            match b {
                b'"' => {
                    self.pos += 1;
                    let tail = std::mem::take(&mut self.arena);
                    let (head, rest) = tail.split_at_mut(written);
                    self.arena = rest;
                    let head: &'de [u8] = head;
                    return std::str::from_utf8(head)
                        .map_err(|_| BorrowedError::data("invalid UTF-8 in JSON"));
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self
                        .peek()
                        .ok_or_else(|| self.err(Category::Eof, "unexpected end of JSON"))?;
                    self.pos += 1;
                    match esc {
                        b'"' | b'\\' | b'/' => {
                            if written >= self.arena.len() {
                                return Err(BorrowedError::data("insufficient decode scratch"));
                            }
                            self.arena[written] = esc;
                            written += 1;
                        }
                        b'b' => {
                            if written >= self.arena.len() {
                                return Err(BorrowedError::data("insufficient decode scratch"));
                            }
                            self.arena[written] = 0x08;
                            written += 1;
                        }
                        b'f' => {
                            if written >= self.arena.len() {
                                return Err(BorrowedError::data("insufficient decode scratch"));
                            }
                            self.arena[written] = 0x0C;
                            written += 1;
                        }
                        b'n' => {
                            if written >= self.arena.len() {
                                return Err(BorrowedError::data("insufficient decode scratch"));
                            }
                            self.arena[written] = b'\n';
                            written += 1;
                        }
                        b'r' => {
                            if written >= self.arena.len() {
                                return Err(BorrowedError::data("insufficient decode scratch"));
                            }
                            self.arena[written] = b'\r';
                            written += 1;
                        }
                        b't' => {
                            if written >= self.arena.len() {
                                return Err(BorrowedError::data("insufficient decode scratch"));
                            }
                            self.arena[written] = b'\t';
                            written += 1;
                        }
                        b'u' => {
                            let c = self.parse_unicode_escape()?;
                            let need = c.len_utf8();
                            if written + need > self.arena.len() {
                                return Err(BorrowedError::data("insufficient decode scratch"));
                            }
                            c.encode_utf8(&mut self.arena[written..written + need]);
                            written += need;
                        }
                        _ => return Err(self.err(Category::Syntax, "invalid JSON syntax")),
                    }
                }
                0x00..=0x1F => return Err(self.err(Category::Syntax, "invalid JSON syntax")),
                _ => {
                    if written >= self.arena.len() {
                        return Err(BorrowedError::data("insufficient decode scratch"));
                    }
                    self.arena[written] = b;
                    written += 1;
                    self.pos += 1;
                }
            }
        }
    }

    fn skip_string(&mut self) -> Result<(), BorrowedError> {
        if self.peek() != Some(b'"') {
            return Err(self.err(Category::Syntax, "invalid JSON syntax"));
        }
        self.pos += 1;
        while let Some(b) = self.peek() {
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(());
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self
                        .peek()
                        .ok_or_else(|| self.err(Category::Eof, "unexpected end of JSON"))?;
                    self.pos += 1;
                    match esc {
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {}
                        b'u' => {
                            let _ = self.parse_unicode_escape()?;
                        }
                        _ => return Err(self.err(Category::Syntax, "invalid JSON syntax")),
                    }
                }
                0x00..=0x1F => return Err(self.err(Category::Syntax, "invalid JSON syntax")),
                _ => self.pos += 1,
            }
        }
        Err(self.err(Category::Eof, "unexpected end of JSON"))
    }

    fn parse_number_lexeme(&mut self) -> Result<&'de str, BorrowedError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if self.peek().is_some_and(|b| b.is_ascii_digit()) {
                    return Err(self.err(Category::Syntax, "invalid JSON syntax"));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                    self.pos += 1;
                }
            }
            None => return Err(self.err(Category::Eof, "unexpected end of JSON")),
            Some(_) => return Err(self.err(Category::Syntax, "invalid JSON syntax")),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            let frac_start = self.pos;
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return Err(if self.peek().is_none() {
                    self.err(Category::Eof, "unexpected end of JSON")
                } else {
                    self.err(Category::Syntax, "invalid JSON syntax")
                });
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return Err(if self.peek().is_none() {
                    self.err(Category::Eof, "unexpected end of JSON")
                } else {
                    self.err(Category::Syntax, "invalid JSON syntax")
                });
            }
        }
        Ok(&self.src[start..self.pos])
    }

    fn skip_value(&mut self) -> Result<&'de str, BorrowedError> {
        let first = self.peek_ws()?;
        let start = self.pos;
        match first {
            b'n' => self.consume_literal(b"null")?,
            b't' => self.consume_literal(b"true")?,
            b'f' => self.consume_literal(b"false")?,
            b'"' => self.skip_string()?,
            b'-' | b'0'..=b'9' => {
                let _ = self.parse_number_lexeme()?;
            }
            b'[' => {
                self.enter_container()?;
                self.pos += 1;
                if self.peek_ws()? == b']' {
                    self.pos += 1;
                    self.depth -= 1;
                } else {
                    loop {
                        let _ = self.skip_value()?;
                        match self.peek_ws()? {
                            b',' => {
                                self.pos += 1;
                            }
                            b']' => {
                                self.pos += 1;
                                self.depth -= 1;
                                break;
                            }
                            _ => return Err(self.err(Category::Syntax, "invalid JSON syntax")),
                        }
                    }
                }
            }
            b'{' => {
                self.enter_container()?;
                self.pos += 1;
                if self.peek_ws()? == b'}' {
                    self.pos += 1;
                    self.depth -= 1;
                } else {
                    loop {
                        if self.peek_ws()? != b'"' {
                            return Err(self.err(Category::Syntax, "invalid JSON syntax"));
                        }
                        self.skip_string()?;
                        if self.peek_ws()? != b':' {
                            return Err(self.err(Category::Syntax, "invalid JSON syntax"));
                        }
                        self.pos += 1;
                        let _ = self.skip_value()?;
                        match self.peek_ws()? {
                            b',' => {
                                self.pos += 1;
                            }
                            b'}' => {
                                self.pos += 1;
                                self.depth -= 1;
                                break;
                            }
                            _ => return Err(self.err(Category::Syntax, "invalid JSON syntax")),
                        }
                    }
                }
            }
            _ => return Err(self.err(Category::Syntax, "invalid JSON syntax")),
        }
        Ok(&self.src[start..self.pos])
    }

    fn enter_container(&mut self) -> Result<(), BorrowedError> {
        if self.depth >= MAX_BORROWED_DEPTH {
            return Err(self.err(Category::Syntax, "JSON nesting exceeds maximum depth"));
        }
        self.depth += 1;
        Ok(())
    }

    fn parse_bool(&mut self) -> Result<bool, BorrowedError> {
        match self.peek_ws()? {
            b't' => {
                self.consume_literal(b"true")?;
                Ok(true)
            }
            b'f' => {
                self.consume_literal(b"false")?;
                Ok(false)
            }
            _ => Err(self.err(Category::Data, "JSON type mismatch")),
        }
    }

    fn parse_signed<I: std::str::FromStr>(&mut self) -> Result<I, BorrowedError> {
        let first = self.peek_ws()?;
        if !matches!(first, b'-' | b'0'..=b'9') {
            return Err(self.err(Category::Data, "JSON type mismatch"));
        }
        let start = self.pos;
        let lex = self.parse_number_lexeme()?;
        if lex == "-0" || lex.contains(['.', 'e', 'E']) {
            return Err(self.err_at(start, Category::Data, "invalid JSON value"));
        }
        lex.parse::<I>()
            .map_err(|_| self.err_at(start, Category::Data, "invalid JSON value"))
    }

    fn parse_unsigned<U: std::str::FromStr>(&mut self) -> Result<U, BorrowedError> {
        let first = self.peek_ws()?;
        if !matches!(first, b'-' | b'0'..=b'9') {
            return Err(self.err(Category::Data, "JSON type mismatch"));
        }
        let start = self.pos;
        let lex = self.parse_number_lexeme()?;
        if lex.starts_with('-') || lex.contains(['.', 'e', 'E']) {
            return Err(self.err_at(start, Category::Data, "invalid JSON value"));
        }
        lex.parse::<U>()
            .map_err(|_| self.err_at(start, Category::Data, "invalid JSON value"))
    }
}

impl<'de> Deserializer<'de> for &mut BorrowedDeserializer<'de> {
    type Error = BorrowedError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self.peek_ws()? {
            b'n' => {
                self.consume_literal(b"null")?;
                visitor.visit_unit()
            }
            b't' => {
                self.consume_literal(b"true")?;
                visitor.visit_bool(true)
            }
            b'f' => {
                self.consume_literal(b"false")?;
                visitor.visit_bool(false)
            }
            b'"' => {
                let s = self.parse_str()?;
                visitor.visit_borrowed_str(s)
            }
            b'-' | b'0'..=b'9' => {
                let lex = self.parse_number_lexeme()?;
                visitor.visit_map(NumberTokenMap { lexeme: Some(lex) })
            }
            b'[' => self.deserialize_seq(visitor),
            b'{' => self.deserialize_map(visitor),
            _ => Err(self.err(Category::Syntax, "invalid JSON syntax")),
        }
    }

    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_bool(self.parse_bool()?)
    }

    fn deserialize_i8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_i8(self.parse_signed()?)
    }

    fn deserialize_i16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_i16(self.parse_signed()?)
    }

    fn deserialize_i32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_i32(self.parse_signed()?)
    }

    fn deserialize_i64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_i64(self.parse_signed()?)
    }

    fn deserialize_i128<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_i128(self.parse_signed()?)
    }

    fn deserialize_u8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_u8(self.parse_unsigned()?)
    }

    fn deserialize_u16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_u16(self.parse_unsigned()?)
    }

    fn deserialize_u32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_u32(self.parse_unsigned()?)
    }

    fn deserialize_u64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_u64(self.parse_unsigned()?)
    }

    fn deserialize_u128<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_u128(self.parse_unsigned()?)
    }

    fn deserialize_f32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        let first = self.peek_ws()?;
        if !matches!(first, b'-' | b'0'..=b'9') {
            return Err(self.err(Category::Data, "JSON type mismatch"));
        }
        let start = self.pos;
        let lex = self.parse_number_lexeme()?;
        let val = lex
            .parse::<f32>()
            .ok()
            .filter(|v| v.is_finite())
            .ok_or_else(|| self.err_at(start, Category::Data, "invalid JSON value"))?;
        visitor.visit_f32(val)
    }

    fn deserialize_f64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        let first = self.peek_ws()?;
        if !matches!(first, b'-' | b'0'..=b'9') {
            return Err(self.err(Category::Data, "JSON type mismatch"));
        }
        let start = self.pos;
        let lex = self.parse_number_lexeme()?;
        let val = lex
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite())
            .ok_or_else(|| self.err_at(start, Category::Data, "invalid JSON value"))?;
        visitor.visit_f64(val)
    }

    fn deserialize_char<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        let s = self.parse_str()?;
        let mut chars = s.chars();
        match (chars.next(), chars.next()) {
            (Some(c), None) => visitor.visit_char(c),
            _ => Err(BorrowedError::data("invalid JSON value")),
        }
    }

    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_borrowed_str(self.parse_str()?)
    }

    fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_borrowed_str(self.parse_str()?)
    }

    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self.peek_ws()? {
            b'"' => visitor.visit_borrowed_bytes(self.parse_str()?.as_bytes()),
            b'[' => self.deserialize_seq(visitor),
            _ => Err(self.err(Category::Data, "JSON type mismatch")),
        }
    }

    fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_bytes(visitor)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        if self.peek_ws()? == b'n' {
            self.consume_literal(b"null")?;
            visitor.visit_none()
        } else {
            visitor.visit_some(self)
        }
    }

    fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        if self.peek_ws()? != b'n' {
            return Err(self.err(Category::Data, "JSON type mismatch"));
        }
        self.consume_literal(b"null")?;
        visitor.visit_unit()
    }

    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_unit(visitor)
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        if name == BORROWED_RAW_TOKEN {
            let raw = self.skip_value()?;
            return visitor.visit_borrowed_str(raw);
        }
        if name == RAW_VALUE_TOKEN {
            return Err(BorrowedError::data("unsupported native JSON type"));
        }
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        if self.peek_ws()? != b'[' {
            return Err(self.err(Category::Data, "JSON type mismatch"));
        }
        self.enter_container()?;
        self.pos += 1;
        let value = visitor.visit_seq(BorrowedSeqAccess {
            de: self,
            first: true,
        })?;
        if self.peek_ws()? != b']' {
            return Err(self.err(Category::Syntax, "invalid JSON syntax"));
        }
        self.pos += 1;
        self.depth -= 1;
        Ok(value)
    }

    fn deserialize_tuple<V: Visitor<'de>>(
        self,
        _len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_seq(visitor)
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_seq(visitor)
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        if self.peek_ws()? != b'{' {
            return Err(self.err(Category::Data, "JSON type mismatch"));
        }
        self.enter_container()?;
        self.pos += 1;
        let value = visitor.visit_map(BorrowedMapAccess {
            de: self,
            first: true,
        })?;
        if self.peek_ws()? != b'}' {
            return Err(self.err(Category::Syntax, "invalid JSON syntax"));
        }
        self.pos += 1;
        self.depth -= 1;
        Ok(value)
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_map(visitor)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        match self.peek_ws()? {
            b'"' => {
                let variant = self.parse_str()?;
                visitor.visit_enum(UnitEnumAccess(variant))
            }
            b'{' => {
                self.enter_container()?;
                self.pos += 1;
                let value = visitor.visit_enum(MapEnumAccess { de: self })?;
                if self.peek_ws()? != b'}' {
                    return Err(self.err(Category::Syntax, "invalid JSON syntax"));
                }
                self.pos += 1;
                self.depth -= 1;
                Ok(value)
            }
            _ => Err(self.err(Category::Data, "JSON type mismatch")),
        }
    }

    fn deserialize_identifier<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_str(visitor)
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        let _ = self.skip_value()?;
        visitor.visit_unit()
    }
}

struct BorrowedSeqAccess<'a, 'de> {
    de: &'a mut BorrowedDeserializer<'de>,
    first: bool,
}

impl<'de> SeqAccess<'de> for BorrowedSeqAccess<'_, 'de> {
    type Error = BorrowedError;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Self::Error> {
        let next = self.de.peek_ws()?;
        if next == b']' {
            return Ok(None);
        }
        if !self.first {
            if next != b',' {
                return Err(self.de.err(Category::Syntax, "invalid JSON syntax"));
            }
            self.de.pos += 1;
            if self.de.peek_ws()? == b']' {
                return Err(self.de.err(Category::Syntax, "invalid JSON syntax"));
            }
        }
        self.first = false;
        seed.deserialize(&mut *self.de).map(Some)
    }
}

struct BorrowedMapAccess<'a, 'de> {
    de: &'a mut BorrowedDeserializer<'de>,
    first: bool,
}

impl<'de> MapAccess<'de> for BorrowedMapAccess<'_, 'de> {
    type Error = BorrowedError;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Self::Error> {
        let next = self.de.peek_ws()?;
        if next == b'}' {
            return Ok(None);
        }
        if !self.first {
            if next != b',' {
                return Err(self.de.err(Category::Syntax, "invalid JSON syntax"));
            }
            self.de.pos += 1;
            if self.de.peek_ws()? == b'}' {
                return Err(self.de.err(Category::Syntax, "invalid JSON syntax"));
            }
        }
        self.first = false;
        if self.de.peek_ws()? != b'"' {
            return Err(self.de.err(Category::Syntax, "invalid JSON syntax"));
        }
        seed.deserialize(&mut *self.de).map(Some)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, Self::Error> {
        if self.de.peek_ws()? != b':' {
            return Err(self.de.err(Category::Syntax, "invalid JSON syntax"));
        }
        self.de.pos += 1;
        seed.deserialize(&mut *self.de)
    }
}

struct UnitEnumAccess<'de>(&'de str);

impl<'de> EnumAccess<'de> for UnitEnumAccess<'de> {
    type Error = BorrowedError;
    type Variant = UnitVariantAccess;

    fn variant_seed<V: DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> Result<(V::Value, Self::Variant), Self::Error> {
        let val = seed.deserialize(BorrowedStrDe(self.0))?;
        Ok((val, UnitVariantAccess))
    }
}

struct UnitVariantAccess;

impl<'de> VariantAccess<'de> for UnitVariantAccess {
    type Error = BorrowedError;

    fn unit_variant(self) -> Result<(), Self::Error> {
        Ok(())
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(
        self,
        _seed: T,
    ) -> Result<T::Value, Self::Error> {
        Err(BorrowedError::data("JSON type mismatch"))
    }

    fn tuple_variant<V: Visitor<'de>>(
        self,
        _len: usize,
        _visitor: V,
    ) -> Result<V::Value, Self::Error> {
        Err(BorrowedError::data("JSON type mismatch"))
    }

    fn struct_variant<V: Visitor<'de>>(
        self,
        _fields: &'static [&'static str],
        _visitor: V,
    ) -> Result<V::Value, Self::Error> {
        Err(BorrowedError::data("JSON type mismatch"))
    }
}

struct MapEnumAccess<'a, 'de> {
    de: &'a mut BorrowedDeserializer<'de>,
}

impl<'a, 'de> EnumAccess<'de> for MapEnumAccess<'a, 'de> {
    type Error = BorrowedError;
    type Variant = MapVariantAccess<'a, 'de>;

    fn variant_seed<V: DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> Result<(V::Value, Self::Variant), Self::Error> {
        if self.de.peek_ws()? != b'"' {
            return Err(self.de.err(Category::Syntax, "invalid JSON syntax"));
        }
        let val = seed.deserialize(&mut *self.de)?;
        if self.de.peek_ws()? != b':' {
            return Err(self.de.err(Category::Syntax, "invalid JSON syntax"));
        }
        self.de.pos += 1;
        Ok((val, MapVariantAccess { de: self.de }))
    }
}

struct MapVariantAccess<'a, 'de> {
    de: &'a mut BorrowedDeserializer<'de>,
}

impl<'de> VariantAccess<'de> for MapVariantAccess<'_, 'de> {
    type Error = BorrowedError;

    fn unit_variant(self) -> Result<(), Self::Error> {
        de::Deserialize::deserialize(&mut *self.de)
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(
        self,
        seed: T,
    ) -> Result<T::Value, Self::Error> {
        seed.deserialize(&mut *self.de)
    }

    fn tuple_variant<V: Visitor<'de>>(
        self,
        _len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.de.deserialize_seq(visitor)
    }

    fn struct_variant<V: Visitor<'de>>(
        self,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.de.deserialize_map(visitor)
    }
}

struct BorrowedStrDe<'de>(&'de str);

impl<'de> Deserializer<'de> for BorrowedStrDe<'de> {
    type Error = BorrowedError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_borrowed_str(self.0)
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf option unit unit_struct newtype_struct seq tuple
        tuple_struct map struct enum identifier ignored_any
    }
}

struct NumberTokenMap<'de> {
    lexeme: Option<&'de str>,
}

impl<'de> MapAccess<'de> for NumberTokenMap<'de> {
    type Error = BorrowedError;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Self::Error> {
        if self.lexeme.is_none() {
            return Ok(None);
        }
        seed.deserialize(BorrowedStrDe(NUMBER_TOKEN)).map(Some)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, Self::Error> {
        let lex = self
            .lexeme
            .take()
            .ok_or_else(|| BorrowedError::data("invalid JSON value"))?;
        seed.deserialize(NumberLexemeDe(lex))
    }
}

struct NumberLexemeDe<'de>(&'de str);

impl<'de> Deserializer<'de> for NumberLexemeDe<'de> {
    type Error = BorrowedError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_borrowed_str(self.0)
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        if name == RAW_VALUE_TOKEN {
            return visitor.visit_string(self.0.to_owned());
        }
        visitor.visit_newtype_struct(self)
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf option unit unit_struct seq tuple tuple_struct map
        struct enum identifier ignored_any
    }
}
