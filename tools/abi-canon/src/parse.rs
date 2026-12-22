// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Reads the contract's macro blocks out of the sdk's source files: every `mechanism! { .. }` (the generic
//! part), every `vocab! { .. }` (a shared vocabulary, named by its enclosing module) and every top-level
//! `kind! { .. }` (one kind part each). Test modules (`#[cfg(test)]`), `macro_rules!` bodies and a kind's
//! `extras { .. }` are not contract and are skipped.

use crate::lex::{Lit, Tok};

/// A type as the contract needs it: its layout and its neutral spelling. Rust-only spelling (lifetimes,
/// `unsafe`, `extern "C"`, `for<..>`, module paths, mutability) is dropped here.
#[derive(Clone, Debug, PartialEq)]
pub enum Ty {
    /// `u8` .. `u64`, `i8` .. `i64`, `usize`, `isize`, `f32`, `f64`, `bool`.
    Prim(String),
    Array(Box<Ty>, u64),
    /// A pointer or reference; the pointee for the spelling (`None`: void).
    Ptr(Option<Box<Ty>>),
    /// A function pointer; `nullable` when it is an `Option<fn ..>`.
    Fn {
        nullable: bool,
        args: Vec<Ty>,
        ret: Option<Box<Ty>>,
    },
    /// A named type (the last path segment) and its type arguments.
    Named(String, Vec<Ty>),
    /// `PhantomData<..>`: no bytes.
    Phantom,
    Tuple(Vec<Ty>),
    /// `[T]` behind a reference.
    Slice(Box<Ty>),
    /// `str` behind a reference.
    Str,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Repr {
    C,
    Transparent,
    Int,
    Rust,
}

#[derive(Clone, Debug)]
pub struct Field {
    pub name: String,
    pub ty: Ty,
}

#[derive(Clone, Debug)]
pub struct Struct {
    pub name: String,
    pub repr: Repr,
    pub align: Option<u64>,
    pub fields: Vec<Field>,
}

#[derive(Clone, Debug)]
pub struct Const {
    /// The enclosing module path inside the block (`["alg"]`), outermost first.
    pub scope: Vec<String>,
    pub name: String,
    pub ty: Ty,
    pub expr: Vec<Tok>,
    /// An ADDED item's revision (row 24 A).
    pub since: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct Enum {
    pub name: String,
    pub repr: String,
    pub variants: Vec<(String, Vec<Tok>)>,
}

/// One block's items.
#[derive(Clone, Debug, Default)]
pub struct Items {
    pub structs: Vec<Struct>,
    pub consts: Vec<Const>,
    pub enums: Vec<Enum>,
    pub aliases: Vec<(String, Ty)>,
    /// `pub use` paths, as `a::b::*`.
    pub uses: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct Tag {
    pub name: String,
    pub value: Vec<Tok>,
    /// ADDED: `since` and `absent`.
    pub added: Option<(u64, String)>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Role {
    /// A sync method, no session.
    Call,
    /// A sync method that opens a session.
    Open,
    /// A sync method on a live session.
    On,
    /// The sync method that ends a session.
    End,
    /// An async method: a chain.
    Chain,
}

#[derive(Clone, Debug)]
pub struct Method {
    pub name: String,
    pub role: Role,
    /// The wire arguments in order (host, session and out removed).
    pub args: Vec<Ty>,
}

#[derive(Clone, Debug)]
pub struct Kind {
    pub number: u64,
    pub abi: u64,
    pub session: bool,
    pub views: Vec<Struct>,
    pub pods: Vec<Struct>,
    pub tags: Vec<Tag>,
    pub consts: Vec<Const>,
    pub retired: Vec<Vec<Tok>>,
    pub added_tags: Vec<Tag>,
    pub added_consts: Vec<Const>,
    pub methods: Vec<Method>,
}

/// Everything found in a set of source files.
#[derive(Debug, Default)]
pub struct Found {
    /// The mechanism blocks, in the order found.
    pub generic: Vec<Items>,
    /// (vocabulary name, items).
    pub vocabs: Vec<(String, Items)>,
    pub kinds: Vec<Kind>,
}

fn is_punct(t: Option<&Tok>, p: &str) -> bool {
    matches!(t, Some(Tok::Punct(x)) if x == p)
}
fn is_ident(t: Option<&Tok>, i: &str) -> bool {
    matches!(t, Some(Tok::Ident(x)) if x == i)
}
fn ident(t: Option<&Tok>) -> Option<&str> {
    match t {
        Some(Tok::Ident(x)) => Some(x),
        _ => None,
    }
}

/// Scans one file's tokens and adds its blocks to `found`.
pub fn scan(toks: &[Tok], found: &mut Found) -> Result<(), String> {
    scan_in(toks, None, found)
}

fn scan_in(toks: &[Tok], module: Option<&str>, found: &mut Found) -> Result<(), String> {
    let mut i = 0;
    while i < toks.len() {
        // `#[cfg(test)]`: skip the item it gates.
        if is_punct(toks.get(i), "#") {
            if let Some(Tok::Group('[', attr)) = toks.get(i + 1) {
                let is_test = is_ident(attr.first(), "cfg")
                    && matches!(attr.get(1), Some(Tok::Group('(', a)) if a.len() == 1 && is_ident(a.first(), "test"));
                i += 2;
                if is_test {
                    while i < toks.len() {
                        let end =
                            matches!(toks[i], Tok::Group('{', _)) || is_punct(toks.get(i), ";");
                        i += 1;
                        if end {
                            break;
                        }
                    }
                }
                continue;
            }
        }
        if is_ident(toks.get(i), "macro_rules") {
            // macro_rules ! name { .. }
            i += 4;
            continue;
        }
        if is_ident(toks.get(i), "mod") {
            if let (Some(name), Some(Tok::Group('{', body))) =
                (ident(toks.get(i + 1)), toks.get(i + 2))
            {
                scan_in(body, Some(name), found)?;
                i += 3;
                continue;
            }
        }
        if let (Some(name), true, Some(Tok::Group('{', body))) = (
            ident(toks.get(i)),
            is_punct(toks.get(i + 1), "!"),
            toks.get(i + 2),
        ) {
            match name {
                "mechanism" => found.generic.push(items(body, &[])?),
                "vocab" => {
                    let module = module.ok_or("a vocab! block outside a module")?;
                    found.vocabs.push((module.to_string(), items(body, &[])?));
                }
                // Only a block starting with the trait line is a kind; `@`-prefixed internal calls are not.
                "kind"
                    if (module.is_none() || module == Some("kinds"))
                        && !is_punct(body.first(), "@") =>
                {
                    found.kinds.push(kind(body)?);
                }
                _ => {}
            }
            i += 3;
            continue;
        }
        i += 1;
    }
    Ok(())
}

/// Splits at top-level commas (angle brackets counted; groups are single tokens).
pub fn split_commas(toks: &[Tok]) -> Vec<Vec<Tok>> {
    let mut out = vec![Vec::new()];
    let mut depth: i64 = 0;
    for t in toks {
        match t {
            Tok::Punct(p) if p == "<" => depth += 1,
            Tok::Punct(p) if p == ">" => depth -= 1,
            Tok::Punct(p) if p == ">>" => depth -= 2,
            Tok::Punct(p) if p == "<<" => depth += 2,
            Tok::Punct(p) if p == "," && depth == 0 => {
                out.push(Vec::new());
                continue;
            }
            _ => {}
        }
        out.last_mut().expect("never empty").push(t.clone());
    }
    if out.last().is_some_and(Vec::is_empty) {
        out.pop();
    }
    out
}

/// Splits a list of value expressions at top-level commas. `<<` and `>>` are shifts here, never brackets;
/// groups are single tokens.
fn split_values(toks: &[Tok]) -> Vec<Vec<Tok>> {
    let mut out: Vec<Vec<Tok>> = toks
        .split(|t| is_punct(Some(t), ","))
        .map(<[Tok]>::to_vec)
        .collect();
    if out.last().is_some_and(Vec::is_empty) {
        out.pop();
    }
    out
}

/// What a run of attributes says of an item's layout: (repr, align, integer repr).
type Attrs = (Repr, Option<u64>, Option<String>);

/// Attributes at `i`: moves `i` past them. A `repr` whose shape the layouts below lack (`packed`) is refused.
fn attrs(toks: &[Tok], i: &mut usize) -> Result<Attrs, String> {
    let mut repr = Repr::Rust;
    let mut align = None;
    let mut int = None;
    while is_punct(toks.get(*i), "#") {
        if let Some(Tok::Group('[', attr)) = toks.get(*i + 1) {
            if is_ident(attr.first(), "repr") {
                if let Some(Tok::Group('(', args)) = attr.get(1) {
                    for part in split_commas(args) {
                        match part.first() {
                            Some(Tok::Ident(x)) if x == "C" => repr = Repr::C,
                            Some(Tok::Ident(x)) if x == "transparent" => repr = Repr::Transparent,
                            Some(Tok::Ident(x)) if x == "align" => {
                                if let Some(Tok::Group('(', n)) = part.get(1) {
                                    if let Some(Tok::Lit(Lit::Int(v))) = n.first() {
                                        align = int_lit(v);
                                    }
                                }
                            }
                            Some(Tok::Ident(x)) if x.starts_with('u') || x.starts_with('i') => {
                                repr = Repr::Int;
                                int = Some(x.clone());
                            }
                            other => {
                                return Err(format!(
                                    "unsupported repr {other:?} in a contract block"
                                ))
                            }
                        }
                    }
                }
            }
            *i += 2;
        } else {
            break;
        }
    }
    Ok((repr, align, int))
}

fn skip_vis(toks: &[Tok], i: &mut usize) {
    if is_ident(toks.get(*i), "pub") {
        *i += 1;
        if let Some(Tok::Group('(', _)) = toks.get(*i) {
            *i += 1;
        }
    }
}

/// Skips `<..>` generics at `i`, if any.
fn skip_generics(toks: &[Tok], i: &mut usize) {
    if !is_punct(toks.get(*i), "<") {
        return;
    }
    let mut depth = 0i64;
    while *i < toks.len() {
        match &toks[*i] {
            Tok::Punct(p) if p == "<" => depth += 1,
            Tok::Punct(p) if p == ">" => depth -= 1,
            Tok::Punct(p) if p == ">>" => depth -= 2,
            _ => {}
        }
        *i += 1;
        if depth <= 0 {
            return;
        }
    }
}

/// Parses an integer literal (`0x0100`, `1_000u32`, `0b11`).
pub fn int_lit(text: &str) -> Option<u64> {
    let t = text.replace('_', "");
    let (radix, digits) = if let Some(r) = t.strip_prefix("0x") {
        (16, r)
    } else if let Some(r) = t.strip_prefix("0b") {
        (2, r)
    } else if let Some(r) = t.strip_prefix("0o") {
        (8, r)
    } else {
        (10, t.as_str())
    };
    let end = digits
        .find(|c: char| !c.is_digit(radix))
        .unwrap_or(digits.len());
    u64::from_str_radix(&digits[..end], radix).ok()
}

/// The items of a block (a mechanism or vocab body, or a nested module).
fn items(toks: &[Tok], scope: &[String]) -> Result<Items, String> {
    let mut out = Items::default();
    items_into(toks, scope, &mut out)?;
    Ok(out)
}

fn items_into(toks: &[Tok], scope: &[String], out: &mut Items) -> Result<(), String> {
    let mut i = 0;
    while i < toks.len() {
        let start = i;
        let (repr, align, int) = attrs(toks, &mut i)?;
        // A feature- or target-gated item (`#[cfg(..)]`) and an anonymous const (`const _: () = assert!(..)`,
        // a compile-time check) are not contract: skipped whole.
        let gated = toks[start..i]
            .iter()
            .any(|t| matches!(t, Tok::Group('[', a) if is_ident(a.first(), "cfg")));
        skip_vis(toks, &mut i);
        let anonymous = is_ident(toks.get(i), "const") && is_ident(toks.get(i + 1), "_");
        if gated || anonymous {
            while i < toks.len() {
                let end = matches!(toks[i], Tok::Group('{', _)) || is_punct(toks.get(i), ";");
                i += 1;
                if end {
                    break;
                }
            }
            continue;
        }
        match ident(toks.get(i)) {
            Some("struct") => {
                let name = ident(toks.get(i + 1))
                    .ok_or("struct without a name")?
                    .to_string();
                i += 2;
                skip_generics(toks, &mut i);
                let fields = match toks.get(i) {
                    Some(Tok::Group('{', body)) => {
                        i += 1;
                        named_fields(body)?
                    }
                    Some(Tok::Group('(', body)) => {
                        i += 2; // the group and its `;`
                        split_commas(body)
                            .iter()
                            .enumerate()
                            .map(|(n, f)| {
                                let mut at = 0;
                                attrs(f, &mut at)?;
                                skip_vis(f, &mut at);
                                Ok(Field {
                                    name: n.to_string(),
                                    ty: ty(&f[at..])?,
                                })
                            })
                            .collect::<Result<_, String>>()?
                    }
                    _ => {
                        i += 1;
                        Vec::new()
                    }
                };
                out.structs.push(Struct {
                    name,
                    repr,
                    align,
                    fields,
                });
            }
            Some("enum") => {
                let name = ident(toks.get(i + 1))
                    .ok_or("enum without a name")?
                    .to_string();
                let Some(Tok::Group('{', body)) = toks.get(i + 2) else {
                    return Err(format!("enum {name} without a body"));
                };
                let mut variants = Vec::new();
                for v in split_values(body) {
                    let mut at = 0;
                    attrs(&v, &mut at)?;
                    let vname = ident(v.get(at))
                        .ok_or("enum variant without a name")?
                        .to_string();
                    let value = if is_punct(v.get(at + 1), "=") {
                        v[at + 2..].to_vec()
                    } else {
                        Vec::new()
                    };
                    variants.push((vname, value));
                }
                let repr = match (repr, int) {
                    (Repr::Int, Some(int)) => int,
                    _ => return Err(format!("enum {name} has no integer repr")),
                };
                out.enums.push(Enum {
                    name,
                    repr,
                    variants,
                });
                i += 3;
            }
            Some("const") if is_ident(toks.get(i + 1), "fn") => {
                while i < toks.len() && !matches!(toks[i], Tok::Group('{', _)) {
                    i += 1;
                }
                i += 1;
            }
            Some("const") => {
                let name = ident(toks.get(i + 1))
                    .ok_or("const without a name")?
                    .to_string();
                if !is_punct(toks.get(i + 2), ":") {
                    return Err(format!("const {name} without a type"));
                }
                let start = i + 3;
                let eq = (start..toks.len())
                    .find(|&k| is_punct(toks.get(k), "="))
                    .ok_or_else(|| format!("const {name} without a value"))?;
                let semi = (eq..toks.len())
                    .find(|&k| is_punct(toks.get(k), ";"))
                    .ok_or_else(|| format!("const {name} without a `;`"))?;
                out.consts.push(Const {
                    scope: scope.to_vec(),
                    name,
                    ty: ty(&toks[start..eq])?,
                    expr: toks[eq + 1..semi].to_vec(),
                    since: None,
                });
                i = semi + 1;
            }
            Some("type") => {
                let name = ident(toks.get(i + 1))
                    .ok_or("type without a name")?
                    .to_string();
                i += 2;
                skip_generics(toks, &mut i);
                if !is_punct(toks.get(i), "=") {
                    return Err(format!("type {name} without `=`"));
                }
                let semi = (i..toks.len())
                    .find(|&k| is_punct(toks.get(k), ";"))
                    .ok_or_else(|| format!("type {name} without a `;`"))?;
                out.aliases.push((name, ty(&toks[i + 1..semi])?));
                i = semi + 1;
            }
            Some("mod") => {
                let name = ident(toks.get(i + 1))
                    .ok_or("mod without a name")?
                    .to_string();
                let Some(Tok::Group('{', body)) = toks.get(i + 2) else {
                    return Err(format!("mod {name} without a body"));
                };
                let mut inner = scope.to_vec();
                inner.push(name);
                items_into(body, &inner, out)?;
                i += 3;
            }
            Some("use") => {
                let semi = (i..toks.len())
                    .find(|&k| is_punct(toks.get(k), ";"))
                    .ok_or("use without a `;`")?;
                let path = path_text(&toks[i + 1..semi]);
                let mut full = scope.join("::");
                if !full.is_empty() {
                    full.push_str(": ");
                }
                full.push_str(&path);
                out.uses.push(full);
                i = semi + 1;
            }
            Some("impl") | Some("fn") => {
                // Not contract: skip to the end of the item.
                while i < toks.len() && !matches!(toks[i], Tok::Group('{', _)) {
                    i += 1;
                }
                i += 1;
            }
            None if i >= toks.len() => break,
            other => return Err(format!("unexpected item `{other:?}` in a contract block")),
        }
    }
    Ok(())
}

/// A `use` path as text with the crate-relative prefix removed (`vocab::conversation1::tag::*`).
fn path_text(toks: &[Tok]) -> String {
    let mut s = String::new();
    for t in toks {
        match t {
            Tok::Ident(x) if x == "crate" || x == "self" || x == "super" => {}
            Tok::Punct(p) if p == "::" && s.is_empty() => {}
            Tok::Ident(x) => s.push_str(x),
            Tok::Punct(p) => s.push_str(p),
            Tok::Group(_, inner) => {
                s.push('{');
                s.push_str(&path_text(inner));
                s.push('}');
            }
            _ => {}
        }
    }
    s
}

fn named_fields(body: &[Tok]) -> Result<Vec<Field>, String> {
    split_commas(body)
        .iter()
        .map(|f| {
            let mut at = 0;
            attrs(f, &mut at)?;
            skip_vis(f, &mut at);
            let name = ident(f.get(at))
                .ok_or("a field without a name")?
                .to_string();
            if !is_punct(f.get(at + 1), ":") {
                return Err(format!("field {name} without a type"));
            }
            Ok(Field {
                name,
                ty: ty(&f[at + 2..])?,
            })
        })
        .collect()
}

/// Splits `>>`/`<<` so angle brackets nest one token at a time (types never shift).
fn normalise(toks: &[Tok]) -> Vec<Tok> {
    let mut out = Vec::new();
    for t in toks {
        match t {
            Tok::Punct(p) if p == ">>" => {
                out.push(Tok::Punct(">".into()));
                out.push(Tok::Punct(">".into()));
            }
            Tok::Punct(p) if p == "<<" => {
                out.push(Tok::Punct("<".into()));
                out.push(Tok::Punct("<".into()));
            }
            other => out.push(other.clone()),
        }
    }
    out
}

/// Parses a type.
pub fn ty(toks: &[Tok]) -> Result<Ty, String> {
    let toks = normalise(toks);
    let (t, rest) = ty_at(&toks)?;
    if !rest.is_empty() {
        return Err(format!("trailing tokens after a type: {rest:?}"));
    }
    Ok(t)
}

fn ty_at(toks: &[Tok]) -> Result<(Ty, &[Tok]), String> {
    let mut t = toks;
    // for<'a, ..>
    if is_ident(t.first(), "for") {
        let mut i = 1;
        skip_generics(t, &mut i);
        t = &t[i..];
    }
    while let Some(first) = t.first() {
        match first {
            Tok::Ident(x) if x == "unsafe" || x == "dyn" => t = &t[1..],
            Tok::Ident(x) if x == "extern" => {
                t = &t[1..];
                if let Some(Tok::Lit(Lit::Str(_))) = t.first() {
                    t = &t[1..];
                }
            }
            _ => break,
        }
    }
    match t.first() {
        None => Err("an empty type".into()),
        Some(Tok::Punct(p)) if p == "&" || p == "&&" => {
            let mut r = &t[1..];
            if let Some(Tok::Lifetime(_)) = r.first() {
                r = &r[1..];
            }
            if is_ident(r.first(), "mut") {
                r = &r[1..];
            }
            if is_ident(r.first(), "str") {
                return Ok((Ty::Str, &r[1..]));
            }
            if let Some(Tok::Group('[', inner)) = r.first() {
                if !inner.iter().any(|x| is_punct(Some(x), ";")) {
                    return Ok((
                        Ty::Ptr(Some(Box::new(Ty::Slice(Box::new(ty(inner)?))))),
                        &r[1..],
                    ));
                }
            }
            let (inner, rest) = ty_at(r)?;
            Ok((Ty::Ptr(Some(Box::new(inner))), rest))
        }
        Some(Tok::Punct(p)) if p == "*" => {
            let mut r = &t[1..];
            if is_ident(r.first(), "const") || is_ident(r.first(), "mut") {
                r = &r[1..];
            }
            let (inner, rest) = ty_at(r)?;
            Ok((ptr_to(inner), rest))
        }
        Some(Tok::Group('[', inner)) => {
            let semi = inner
                .iter()
                .position(|x| is_punct(Some(x), ";"))
                .ok_or("a slice type outside a reference")?;
            let len = match inner.get(semi + 1) {
                Some(Tok::Lit(Lit::Int(n))) => int_lit(n).ok_or("a bad array length")?,
                _ => return Err("an array length that is not a literal".into()),
            };
            Ok((Ty::Array(Box::new(ty(&inner[..semi])?), len), &t[1..]))
        }
        Some(Tok::Group('(', inner)) => {
            let parts = split_commas(inner);
            let tys = parts.iter().map(|p| ty(p)).collect::<Result<Vec<_>, _>>()?;
            Ok((Ty::Tuple(tys), &t[1..]))
        }
        Some(Tok::Ident(x)) if x == "fn" => {
            let Some(Tok::Group('(', args)) = t.get(1) else {
                return Err("fn type without arguments".into());
            };
            let args = split_commas(args)
                .iter()
                .map(|a| {
                    // A named argument `name: T`.
                    if matches!(a.first(), Some(Tok::Ident(_))) && is_punct(a.get(1), ":") {
                        ty(&a[2..])
                    } else {
                        ty(a)
                    }
                })
                .collect::<Result<Vec<_>, _>>()?;
            let mut rest = &t[2..];
            let mut ret = None;
            if is_punct(rest.first(), "->") {
                let (r, after) = ty_at(&rest[1..])?;
                ret = Some(Box::new(r));
                rest = after;
            }
            Ok((
                Ty::Fn {
                    nullable: false,
                    args,
                    ret,
                },
                rest,
            ))
        }
        Some(Tok::Ident(_)) | Some(Tok::Punct(_)) => {
            // A path: [::] seg (:: seg)* [<args>]
            let mut i = 0;
            let mut last = String::new();
            loop {
                if is_punct(t.get(i), "::") {
                    i += 1;
                    continue;
                }
                if is_punct(t.get(i), "$") {
                    i += 1;
                    continue;
                }
                match t.get(i) {
                    Some(Tok::Ident(x)) => {
                        last.clone_from(x);
                        i += 1;
                    }
                    _ => break,
                }
                if !is_punct(t.get(i), "::") {
                    break;
                }
            }
            if last.is_empty() {
                return Err(format!("not a type: {t:?}"));
            }
            let mut args = Vec::new();
            if is_punct(t.get(i), "<") {
                let start = i + 1;
                let mut j = i;
                skip_generics(t, &mut j);
                let inner = &t[start..j - 1];
                for a in split_commas(inner) {
                    if let [Tok::Lifetime(_)] = a.as_slice() {
                        continue;
                    }
                    // A bound `T: View`: the parameter only.
                    if matches!(a.first(), Some(Tok::Ident(_))) && is_punct(a.get(1), ":") {
                        args.push(ty(&a[..1])?);
                        continue;
                    }
                    args.push(ty(&a)?);
                }
                i = j;
            }
            let rest = &t[i..];
            Ok((named(last, args), rest))
        }
        Some(other) => Err(format!("not a type: {other:?}")),
    }
}

fn ptr_to(inner: Ty) -> Ty {
    match inner {
        Ty::Named(n, _) if n == "c_void" => Ty::Ptr(None),
        other => Ty::Ptr(Some(Box::new(other))),
    }
}

fn named(name: String, mut args: Vec<Ty>) -> Ty {
    match name.as_str() {
        "u8" | "u16" | "u32" | "u64" | "u128" | "i8" | "i16" | "i32" | "i64" | "i128" | "usize"
        | "isize" | "f32" | "f64" | "bool" => Ty::Prim(name),
        "PhantomData" => Ty::Phantom,
        "Shared" | "NonNull" if args.len() == 1 => ptr_to(args.remove(0)),
        "Option" if args.len() == 1 => match args.remove(0) {
            Ty::Fn { args, ret, .. } => Ty::Fn {
                nullable: true,
                args,
                ret,
            },
            Ty::Ptr(p) => Ty::Ptr(p),
            other => Ty::Named("Option".into(), vec![other]),
        },
        _ => Ty::Named(name, args),
    }
}

/// Reads one `kind! { .. }` body.
fn kind(body: &[Tok]) -> Result<Kind, String> {
    let mut i = 0;
    attrs(body, &mut i)?;
    if !(is_ident(body.get(i), "pub") && is_ident(body.get(i + 1), "trait")) {
        return Err("a kind! block without `pub trait`".into());
    }
    i += 3; // pub trait Name
            // : kind = N , abi = M [, session]
    let header_end = (i..body.len())
        .find(|&k| matches!(body[k], Tok::Group('{', _)))
        .ok_or("a kind! block without a body")?;
    let head = &body[i..header_end];
    let mut number = None;
    let mut abi = None;
    let mut session = false;
    for (k, t) in head.iter().enumerate() {
        match t {
            Tok::Ident(x) if x == "kind" && is_punct(head.get(k + 1), "=") => {
                number = lit_u64(head.get(k + 2))
            }
            Tok::Ident(x) if x == "abi" && is_punct(head.get(k + 1), "=") => {
                abi = lit_u64(head.get(k + 2))
            }
            Tok::Ident(x) if x == "session" => session = true,
            _ => {}
        }
    }
    let Tok::Group('{', inner) = &body[header_end] else {
        unreachable!()
    };
    let mut k = Kind {
        number: number.ok_or("kind without a number")?,
        abi: abi.ok_or("kind without an abi")?,
        session,
        views: Vec::new(),
        pods: Vec::new(),
        tags: Vec::new(),
        consts: Vec::new(),
        retired: Vec::new(),
        added_tags: Vec::new(),
        added_consts: Vec::new(),
        methods: Vec::new(),
    };
    let mut i = 0;
    while i < inner.len() {
        match (ident(inner.get(i)), inner.get(i + 1)) {
            (Some("views"), Some(Tok::Group('{', b))) => {
                k.views = structs(b)?;
                i += 2;
            }
            (Some("pods"), Some(Tok::Group('{', b))) => {
                k.pods = structs(b)?;
                i += 2;
            }
            (Some("tags"), Some(Tok::Group('{', b))) => {
                k.tags = tags(b)?;
                i += 2;
            }
            (Some("consts"), Some(Tok::Group('{', b))) => {
                k.consts = consts(b)?;
                i += 2;
            }
            (Some("retired"), Some(Tok::Group('{', b))) => {
                k.retired = split_values(b);
                i += 2;
            }
            (Some("added"), Some(Tok::Group('{', b))) => {
                let mut j = 0;
                while j < b.len() {
                    match (ident(b.get(j)), b.get(j + 1)) {
                        (Some("tags"), Some(Tok::Group('{', t))) => k.added_tags = tags(t)?,
                        (Some("consts"), Some(Tok::Group('{', c))) => k.added_consts = consts(c)?,
                        other => return Err(format!("unexpected in added: {other:?}")),
                    }
                    j += 2;
                }
                i += 2;
            }
            (Some("extras"), Some(Tok::Group('{', _))) => i += 2,
            _ => {
                let (m, next) = method(inner, i)?;
                k.methods.push(m);
                i = next;
            }
        }
    }
    Ok(k)
}

fn lit_u64(t: Option<&Tok>) -> Option<u64> {
    match t {
        Some(Tok::Lit(Lit::Int(v))) => int_lit(v),
        _ => None,
    }
}

fn structs(b: &[Tok]) -> Result<Vec<Struct>, String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        attrs(b, &mut i)?;
        skip_vis(b, &mut i);
        if !is_ident(b.get(i), "struct") {
            return Err(format!("expected a struct, found {:?}", b.get(i)));
        }
        let name = ident(b.get(i + 1))
            .ok_or("struct without a name")?
            .to_string();
        i += 2;
        skip_generics(b, &mut i);
        let Some(Tok::Group('{', body)) = b.get(i) else {
            return Err(format!("struct {name} without fields"));
        };
        // kind! writes the one `#[repr(C)]` of a pod itself.
        out.push(Struct {
            name,
            repr: Repr::C,
            align: None,
            fields: named_fields(body)?,
        });
        i += 1;
    }
    Ok(out)
}

/// `NAME = lit ;` or, ADDED, `NAME = lit , since = n , absent = word ;`.
fn tags(b: &[Tok]) -> Result<Vec<Tag>, String> {
    let mut out = Vec::new();
    for stmt in statements(b) {
        let mut at = 0;
        attrs(&stmt, &mut at)?;
        let s = &stmt[at..];
        let name = ident(s.first()).ok_or("a tag without a name")?.to_string();
        if !is_punct(s.get(1), "=") {
            return Err(format!("tag {name} without `=`"));
        }
        let parts = split_commas(&s[2..]);
        let value = parts.first().cloned().unwrap_or_default();
        let mut since = None;
        let mut absent = None;
        for p in &parts[1..] {
            match (ident(p.first()), p.get(2)) {
                (Some("since"), t) => since = lit_u64(t),
                (Some("absent"), Some(Tok::Ident(w))) => absent = Some(w.clone()),
                _ => return Err(format!("tag {name}: unexpected {p:?}")),
            }
        }
        let added = match (since, absent) {
            (Some(s), Some(a)) => Some((s, a)),
            (None, None) => None,
            _ => return Err(format!("tag {name}: since without absent")),
        };
        out.push(Tag { name, value, added });
    }
    Ok(out)
}

/// `NAME : T = expr ;` or, ADDED, `NAME : T = expr , since = n ;`.
fn consts(b: &[Tok]) -> Result<Vec<Const>, String> {
    let mut out = Vec::new();
    for stmt in statements(b) {
        let mut at = 0;
        attrs(&stmt, &mut at)?;
        let s = &stmt[at..];
        let name = ident(s.first())
            .ok_or("a const without a name")?
            .to_string();
        if !is_punct(s.get(1), ":") {
            return Err(format!("const {name} without a type"));
        }
        let eq = s
            .iter()
            .position(|t| is_punct(Some(t), "="))
            .ok_or_else(|| format!("const {name} without a value"))?;
        let mut expr = s[eq + 1..].to_vec();
        let mut since = None;
        // `, since = n` at the end (an expression has no top-level comma).
        let parts = split_commas(&expr);
        if parts.len() == 2 && is_ident(parts[1].first(), "since") {
            since = lit_u64(parts[1].get(2));
            expr.clone_from(&parts[0]);
        }
        out.push(Const {
            scope: Vec::new(),
            name,
            ty: ty(&s[2..eq])?,
            expr,
            since,
        });
    }
    Ok(out)
}

/// Splits at top-level `;`.
fn statements(b: &[Tok]) -> Vec<Vec<Tok>> {
    let mut out = Vec::new();
    let mut cur = Vec::new();
    for t in b {
        if is_punct(Some(t), ";") {
            out.push(std::mem::take(&mut cur));
        } else {
            cur.push(t.clone());
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// One method at `i`; returns it and the index after it.
fn method(b: &[Tok], mut i: usize) -> Result<(Method, usize), String> {
    attrs(b, &mut i)?;
    let asynchronous = match ident(b.get(i)) {
        Some("sync") => false,
        Some("async") => true,
        other => return Err(format!("expected a method, found {other:?}")),
    };
    i += 1;
    let mut flavour = None;
    if let Some(w @ ("open" | "end")) = ident(b.get(i)) {
        flavour = Some(w.to_string());
        i += 1;
    }
    if !is_ident(b.get(i), "fn") {
        return Err("expected `fn`".into());
    }
    let name = ident(b.get(i + 1))
        .ok_or("a method without a name")?
        .to_string();
    let Some(Tok::Group('(', args)) = b.get(i + 2) else {
        return Err(format!("method {name} without arguments"));
    };
    i += 3;
    // -> Ret, then `;` or a default body.
    while i < b.len() {
        match &b[i] {
            Tok::Punct(p) if p == ";" => {
                i += 1;
                break;
            }
            Tok::Group('{', _) => {
                i += 1;
                break;
            }
            _ => i += 1,
        }
    }
    let mut wire = Vec::new();
    let mut on_session = false;
    for a in split_commas(args) {
        if is_punct(a.first(), "&") && a.iter().any(|t| is_ident(Some(t), "self")) {
            continue;
        }
        let colon = a
            .iter()
            .position(|t| is_punct(Some(t), ":"))
            .ok_or_else(|| format!("method {name}: an argument without a type"))?;
        let t = ty(&a[colon + 1..])?;
        let skip = match &t {
            Ty::Ptr(Some(inner)) => {
                matches!(&**inner, Ty::Named(n, _) if n == "Host" || n == "Out" || n == "Session")
            }
            Ty::Named(n, _) => n == "Session",
            _ => false,
        };
        if skip {
            if matches!(&t, Ty::Ptr(Some(inner)) if matches!(&**inner, Ty::Named(n, _) if n == "Session"))
            {
                on_session = true;
            }
            continue;
        }
        wire.push(t);
    }
    let role = match (asynchronous, flavour.as_deref(), on_session) {
        (true, _, _) => Role::Chain,
        (false, Some("open"), _) => Role::Open,
        (false, Some("end"), _) => Role::End,
        (false, None, true) => Role::On,
        (false, _, _) => Role::Call,
    };
    Ok((
        Method {
            name,
            role,
            args: wire,
        },
        i,
    ))
}
