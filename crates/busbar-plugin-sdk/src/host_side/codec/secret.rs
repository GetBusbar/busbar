// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The host's half of the secret kind's records (see [`super`]): the `resolve` request writer, the describe
//! readers (D_SUGAR, D_RESOLVES_OFFLINE) and the OK answer reader (IF §8.2, §8.8).

use zerocopy::FromBytes as _;

use crate::records::{FactRec, Full, RecErr, Records, Writer, tag};
use crate::secret;
use crate::secure::SecureVec;

/// At most this many D_SUGAR items per plugin (IF §8.2).
pub const SUGARS_MAX: usize = 4;
/// A shorthand word is `[a-z][a-z0-9_-]{0,31}` (IF §8.2).
pub const WORD_MAX: usize = 32;

/// One D_SUGAR item as the describe bytes state it. The declaring plugin's identity is not in the bytes; core
/// tags it with the verified stamp name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SugarItem {
    pub role: u32,
    pub alias: bool,
    pub word: Box<str>,
    pub key: Box<str>,
    pub shown: Box<str>,
    pub names: Box<str>,
}

/// The OK answer of `resolve` as the bytes state it: the secret value and the lease it declared, if any.
pub struct SecretValue {
    pub value: SecureVec,
    pub lease_s: Option<u64>,
}

/// The `resolve` request: the reference's `settings` object, verbatim, as the one CONFIG record (IF §8.2).
pub fn encode_reference(w: &mut impl Writer, settings_json: &[u8]) -> Result<(), Full> {
    w.put(tag::CONFIG, settings_json)
}

/// Round 6: every D_SUGAR item of one describe answer (validated: word grammar, four TEXT, known role).
///
/// Every other describe item is skipped. Errors: more than four items, a short or odd body, an unknown role or a
/// bad word or a wrong TEXT count is `Size`; an unknown flag bit is `Reserved`; a non-TEXT record in the tail is
/// `Unknown(tag)`; bad UTF-8 is `Utf8`.
pub fn decode_sugars(describe: Records<'_>) -> Result<Vec<SugarItem>, RecErr> {
    let mut out = Vec::new();
    for rec in describe {
        let rec = rec?;
        if rec.tag != secret::tag::D_SUGAR {
            continue;
        }
        if out.len() == SUGARS_MAX {
            return Err(RecErr::Size);
        }
        out.push(decode_one(rec.body)?);
    }
    Ok(out)
}

fn decode_one(body: &[u8]) -> Result<SugarItem, RecErr> {
    let (secret::SugarRec { role, flags }, tail) =
        secret::SugarRec::read_from_prefix(body).map_err(|_| RecErr::Size)?;
    if role > secret::SUGAR_ROLE_PATH {
        return Err(RecErr::Size);
    }
    if flags & !secret::SUGAR_ALIAS != 0 {
        return Err(RecErr::Reserved);
    }
    let mut texts = [""; 4];
    let mut n = 0;
    for rec in Records::new(tail) {
        let rec = rec?;
        if rec.tag != tag::TEXT {
            return Err(RecErr::Unknown(rec.tag));
        }
        *texts.get_mut(n).ok_or(RecErr::Size)? = rec.text()?;
        n += 1;
    }
    if n != texts.len() {
        return Err(RecErr::Size);
    }
    let [word, key, shown, names] = texts;
    if !word_ok(word) {
        return Err(RecErr::Size);
    }
    Ok(SugarItem {
        role,
        alias: flags & secret::SUGAR_ALIAS != 0,
        word: word.into(),
        key: key.into(),
        shown: shown.into(),
        names: names.into(),
    })
}

/// Whether the describe states D_RESOLVES_OFFLINE: an empty-body item, at most one. A second item or a body
/// is `Size`.
pub fn decode_resolves_offline(describe: Records<'_>) -> Result<bool, RecErr> {
    let mut stated = false;
    for rec in describe {
        let rec = rec?;
        if rec.tag != secret::tag::D_RESOLVES_OFFLINE {
            continue;
        }
        if stated || !rec.body.is_empty() {
            return Err(RecErr::Size);
        }
        stated = true;
    }
    Ok(stated)
}

fn word_ok(word: &str) -> bool {
    let b = word.as_bytes();
    b.len() <= WORD_MAX
        && b.first().is_some_and(u8::is_ascii_lowercase)
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-'))
}

/// The OK answer of `resolve`: exactly one VALUE and at most one FACT(F_LEASE_S) (IF §8.2). Anything else is a
/// contract break (`Unknown` for a foreign tag, `Size` for a missing or repeated record or another fact).
pub fn answer_value(recs: Records<'_>) -> Result<SecretValue, RecErr> {
    let mut value = None;
    let mut lease_s = None;
    for rec in recs {
        let rec = rec?;
        match rec.tag {
            tag::METRIC | tag::LEDGER | tag::LEDGER_UNREAD => {}
            secret::tag::VALUE if value.is_none() => {
                let mut v = SecureVec::new();
                v.extend_from_slice(rec.body);
                value = Some(v);
            }
            tag::FACT if lease_s.is_none() => {
                let f = rec.pod::<FactRec>()?;
                if f._r != 0 {
                    return Err(RecErr::Reserved);
                }
                if f.key != secret::F_LEASE_S {
                    return Err(RecErr::Size);
                }
                lease_s = Some(f.value);
            }
            secret::tag::VALUE | tag::FACT => return Err(RecErr::Size),
            other => return Err(RecErr::Unknown(other)),
        }
    }
    Ok(SecretValue {
        value: value.ok_or(RecErr::Size)?,
        lease_s,
    })
}

#[cfg(test)]
#[path = "secret_tests.rs"]
mod tests;
