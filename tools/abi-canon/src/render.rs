// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Renders the canonical contract text: one C section per part of the contract (`generic`, each shared
//! vocabulary inside it, each kind and each kind's ADDED items). Every name is `BBC_<SECTION>_..`; every line is a
//! `#define` (a value, or a layout / call descriptor string) or a typedef of a plain record with its
//! `_Static_assert`. Typedefs come first (dependencies first, else by name), then the `#define` lines sorted
//! by name, so declaration order, module paths, Rust trait spelling, argument names, lifetimes and `async`
//! never reach the text; slots, method names, head offsets, text and blob positions, record names, fields,
//! types, offsets, sizes, tags and constant values do.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::lex::{Lit, Tok};
use crate::parse::{int_lit, Const, Found, Items, Kind, Repr, Role, Struct, Ty};

/// The kind names, by kind number (KindCode).
pub const KINDS: [&str; 7] = [
    "store",
    "secret",
    "auth",
    "hook",
    "export",
    "plane",
    "transport",
];

/// One rendered section: its name (`generic`, `plane`, `plane.added`) and its text.
#[derive(Clone, Debug, PartialEq)]
pub struct Section {
    pub name: String,
    pub text: String,
}

/// The fingerprint of a section text: FNV-1a 64 over its non-whitespace bytes (`fp::fp_text`).
pub fn fp(text: &str) -> u64 {
    busbar_plugin_sdk::fp::fp_text(text.as_bytes())
}

#[derive(Clone, Debug, PartialEq)]
enum Value {
    Int(i128),
    Float(f64),
    Str(String),
    Bytes(Vec<u8>),
    List(Vec<Value>),
    /// `crate::vocab::<name>::FP`: the vocabulary a kind uses, by name.
    Vocab(String),
    /// A struct literal `Name { field: value, .. }`: its fields as written.
    Struct(Vec<(String, Value)>),
}

/// A const known to the evaluator: its qualified path, section and scope, and its expression.
struct Entry {
    path: Vec<String>,
    section: String,
    scope: Vec<String>,
    ty: Ty,
    expr: Vec<Tok>,
}

struct Ctx<'a> {
    found: &'a Found,
    entries: Vec<Entry>,
    values: HashMap<usize, Value>,
    busy: BTreeSet<usize>,
}

/// Renders every section, in the canonical order: generic (the vocabularies inside it), then each kind by
/// number followed by its ADDED section.
pub fn render(found: &Found) -> Result<Vec<Section>, String> {
    let mut ctx = Ctx::new(found)?;
    let mut out = Vec::new();
    let mut generic = Items::default();
    for block in &found.generic {
        generic.structs.extend(block.structs.iter().cloned());
        generic.consts.extend(block.consts.iter().cloned());
        generic.enums.extend(block.enums.iter().cloned());
        generic.aliases.extend(block.aliases.iter().cloned());
        generic.uses.extend(block.uses.iter().cloned());
    }
    // One alphabet: the shared vocabularies are generic, each under its own `VOCAB_<NAME>_` prefix after the
    // mechanism blocks, in name order, covered by GENERIC_FP.
    let mut text = ctx.items_section("generic", &generic)?;
    let mut vocabs: Vec<&(String, Items)> = found.vocabs.iter().collect();
    vocabs.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, items) in vocabs {
        text.push_str(&ctx.items_section(&format!("generic.vocab.{name}"), items)?);
    }
    out.push(Section {
        name: "generic".into(),
        text,
    });
    let mut kinds: Vec<&Kind> = found.kinds.iter().collect();
    kinds.sort_by_key(|k| k.number);
    for k in kinds {
        let name = kind_name(k.number)?;
        let (base, added) = ctx.kind_sections(k)?;
        out.push(Section {
            name: name.to_string(),
            text: base,
        });
        out.push(Section {
            name: format!("{name}.added"),
            text: added,
        });
    }
    Ok(out)
}

/// Kind `number`'s pod and view layouts as the renderer computes them for its section (see
/// `crate::kind_layouts`).
pub fn kind_layouts(found: &Found, number: u64) -> Result<(Vec<u64>, Vec<Vec<u64>>), String> {
    let ctx = Ctx::new(found)?;
    let name = kind_name(number)?;
    let k = found
        .kinds
        .iter()
        .find(|k| k.number == number)
        .ok_or_else(|| format!("no kind {name}"))?;
    let mut pods = Vec::new();
    for s in &k.pods {
        let (size, align, offsets) = ctx.struct_layout(name, s)?;
        pods.push(size);
        pods.push(align);
        for (f, off) in s.fields.iter().zip(offsets) {
            let (fs, fa) = ctx.layout(name, &f.ty)?;
            pods.extend([off, fs, fa]);
        }
    }
    let mut views = Vec::new();
    for v in &k.views {
        let mut words = Vec::new();
        for f in &v.fields {
            let (fs, fa) = ctx.layout(name, &f.ty)?;
            words.extend([fs, fa]);
        }
        views.push(words);
    }
    Ok((pods, views))
}

/// The whole canonical text, every section under its name, for a text diff.
pub fn joined(sections: &[Section]) -> String {
    let mut s = String::new();
    for sec in sections {
        s.push_str(&format!("/* == {} == */\n", sec.name));
        s.push_str(&sec.text);
    }
    s
}

fn kind_name(number: u64) -> Result<&'static str, String> {
    KINDS
        .get((number as usize).wrapping_sub(1))
        .copied()
        .ok_or_else(|| format!("no kind number {number}"))
}

/// `RecHead` -> `REC_HEAD`, `U32Rec` -> `U32_REC`.
pub fn upper_snake(name: &str) -> String {
    let mut s = String::new();
    let chars: Vec<char> = name.chars().collect();
    for (i, c) in chars.iter().enumerate() {
        if c.is_uppercase() && i > 0 {
            let prev = chars[i - 1];
            let next_lower = chars.get(i + 1).is_some_and(|n| n.is_lowercase());
            if prev.is_lowercase() || prev.is_ascii_digit() || (prev.is_uppercase() && next_lower) {
                s.push('_');
            }
        }
        s.push(c.to_ascii_uppercase());
    }
    s
}

fn prefix(section: &str) -> String {
    format!(
        "BBC_{}",
        section
            .replace(".added", "")
            .replace('.', "_")
            .to_uppercase()
    )
}

fn c_scalar(p: &str) -> Option<&'static str> {
    Some(match p {
        "u8" => "uint8_t",
        "u16" => "uint16_t",
        "u32" => "uint32_t",
        "u64" => "uint64_t",
        "i8" => "int8_t",
        "i16" => "int16_t",
        "i32" => "int32_t",
        "i64" => "int64_t",
        "usize" => "size_t",
        "isize" => "ptrdiff_t",
        "f32" => "float",
        "f64" => "double",
        "bool" => "bool",
        _ => return None,
    })
}

const C_KEYWORDS: [&str; 44] = [
    "auto",
    "bool",
    "break",
    "case",
    "char",
    "const",
    "continue",
    "default",
    "do",
    "double",
    "else",
    "enum",
    "extern",
    "false",
    "float",
    "for",
    "goto",
    "if",
    "inline",
    "int",
    "long",
    "register",
    "restrict",
    "return",
    "short",
    "signed",
    "sizeof",
    "static",
    "struct",
    "switch",
    "true",
    "typedef",
    "union",
    "unsigned",
    "void",
    "volatile",
    "while",
    "_Alignas",
    "_Alignof",
    "_Atomic",
    "_Bool",
    "_Complex",
    "_Generic",
    "_Static_assert",
];

impl<'a> Ctx<'a> {
    fn new(found: &'a Found) -> Result<Self, String> {
        let mut entries = Vec::new();
        for block in &found.generic {
            for c in &block.consts {
                entries.push(entry(&c.scope, c, "generic", &[]));
            }
        }
        for (name, items) in &found.vocabs {
            for c in &items.consts {
                entries.push(entry(
                    &c.scope,
                    c,
                    &format!("generic.vocab.{name}"),
                    &["vocab", name.as_str()],
                ));
            }
        }
        for k in &found.kinds {
            let name = kind_name(k.number)?;
            for c in k.consts.iter().chain(&k.added_consts) {
                entries.push(entry(&[], c, name, &[name]));
            }
            for t in k.tags.iter().chain(&k.added_tags) {
                entries.push(Entry {
                    path: vec![name.into(), "tag".into(), t.name.clone()],
                    section: name.into(),
                    scope: vec!["tag".into()],
                    ty: Ty::Prim("u16".into()),
                    expr: t.value.clone(),
                });
            }
        }
        Ok(Ctx {
            found,
            entries,
            values: HashMap::new(),
            busy: BTreeSet::new(),
        })
    }

    // ---- layouts ----

    fn structs_for(&self, section: &str) -> Vec<&'a Struct> {
        let mut out: Vec<&Struct> = self
            .found
            .generic
            .iter()
            .flat_map(|b| b.structs.iter())
            .collect();
        out.extend(self.found.vocabs.iter().flat_map(|(_, i)| i.structs.iter()));
        let base = section.trim_end_matches(".added");
        if let Some(k) = self
            .found
            .kinds
            .iter()
            .find(|k| kind_name(k.number).ok() == Some(base))
        {
            out.extend(k.pods.iter());
        }
        out
    }

    fn alias(&self, name: &str) -> Option<&'a Ty> {
        self.found
            .generic
            .iter()
            .flat_map(|b| b.aliases.iter())
            .chain(self.found.vocabs.iter().flat_map(|(_, i)| i.aliases.iter()))
            .find(|(n, _)| n == name)
            .map(|(_, t)| t)
    }

    fn enum_repr(&self, name: &str) -> Option<&'a str> {
        self.found
            .generic
            .iter()
            .flat_map(|b| b.enums.iter())
            .find(|e| e.name == name)
            .map(|e| e.repr.as_str())
    }

    /// Expands aliases and folds `Option<fn>` / `Option<ptr>` into the nullable forms.
    fn resolve(&self, t: &Ty) -> Ty {
        match t {
            Ty::Named(n, args) if args.is_empty() && self.alias(n).is_some() => {
                self.resolve(self.alias(n).expect("checked"))
            }
            Ty::Named(n, args) if n == "Option" && args.len() == 1 => {
                match self.resolve(&args[0]) {
                    Ty::Fn { args, ret, .. } => Ty::Fn {
                        nullable: true,
                        args,
                        ret,
                    },
                    Ty::Ptr(p) => Ty::Ptr(p),
                    other => Ty::Named("Option".into(), vec![other]),
                }
            }
            Ty::Named(n, args) => {
                Ty::Named(n.clone(), args.iter().map(|a| self.resolve(a)).collect())
            }
            Ty::Array(e, n) => Ty::Array(Box::new(self.resolve(e)), *n),
            Ty::Ptr(Some(p)) => Ty::Ptr(Some(Box::new(self.resolve(p)))),
            Ty::Fn {
                nullable,
                args,
                ret,
            } => Ty::Fn {
                nullable: *nullable,
                args: args.iter().map(|a| self.resolve(a)).collect(),
                ret: ret.as_ref().map(|r| Box::new(self.resolve(r))),
            },
            Ty::Tuple(ts) => Ty::Tuple(ts.iter().map(|a| self.resolve(a)).collect()),
            other => other.clone(),
        }
    }

    /// (size, align) of a type on a 64-bit target.
    fn layout(&self, section: &str, t: &Ty) -> Result<(u64, u64), String> {
        Ok(match self.resolve(t) {
            Ty::Prim(p) => match p.as_str() {
                "u8" | "i8" | "bool" => (1, 1),
                "u16" | "i16" => (2, 2),
                "u32" | "i32" | "f32" => (4, 4),
                "u64" | "i64" | "f64" | "usize" | "isize" => (8, 8),
                other => return Err(format!("no layout for {other}")),
            },
            Ty::Array(e, n) => {
                let (s, a) = self.layout(section, &e)?;
                (s * n, a)
            }
            Ty::Ptr(Some(p)) if matches!(*p, Ty::Slice(_) | Ty::Str) => (16, 8),
            Ty::Ptr(_) | Ty::Fn { .. } => (8, 8),
            Ty::Str => (16, 8),
            Ty::Phantom => (0, 1),
            Ty::Tuple(ts) if ts.is_empty() => (0, 1),
            Ty::Named(n, _) => {
                if let Some(repr) = self.enum_repr(&n) {
                    return self.layout(section, &Ty::Prim(repr.to_string()));
                }
                let s = self
                    .structs_for(section)
                    .into_iter()
                    .find(|s| s.name == n)
                    .ok_or_else(|| format!("{section}: no layout for type {n}"))?;
                let (size, align, _) = self.struct_layout(section, s)?;
                (size, align)
            }
            other => return Err(format!("{section}: no layout for {other:?}")),
        })
    }

    /// (size, align, field offsets) of a struct.
    fn struct_layout(&self, section: &str, s: &Struct) -> Result<(u64, u64, Vec<u64>), String> {
        let mut offsets = Vec::new();
        match s.repr {
            Repr::Transparent => {
                let mut size = 0;
                let mut align = 1;
                for f in &s.fields {
                    let (fs, fa) = self.layout(section, &f.ty)?;
                    offsets.push(0);
                    if fs > 0 || fa > 1 {
                        size = fs;
                        align = fa;
                    }
                }
                Ok((size, align, offsets))
            }
            Repr::C => {
                let mut at: u64 = 0;
                let mut align = s.align.unwrap_or(1);
                for f in &s.fields {
                    let (fs, fa) = self.layout(section, &f.ty)?;
                    at = at.div_ceil(fa) * fa;
                    offsets.push(at);
                    at += fs;
                    align = align.max(fa);
                }
                Ok((at.div_ceil(align) * align, align, offsets))
            }
            other => Err(format!(
                "{section}: struct {} is repr {other:?}, not a wire layout",
                s.name
            )),
        }
    }

    // ---- type words ----

    fn word(&self, t: &Ty) -> String {
        match self.resolve(t) {
            Ty::Prim(p) => p,
            Ty::Array(e, n) => format!("{}[{n}]", self.word(&e)),
            Ty::Ptr(None) => "ptr".into(),
            Ty::Ptr(Some(p)) => format!("ptr<{}>", self.word(&p)),
            Ty::Fn {
                nullable,
                args,
                ret,
            } => {
                let args: Vec<String> = args.iter().map(|a| self.word(a)).collect();
                let ret = ret
                    .map(|r| format!("->{}", self.word(&r)))
                    .unwrap_or_default();
                format!(
                    "fn{}({}){ret}",
                    if nullable { "?" } else { "" },
                    args.join(",")
                )
            }
            Ty::Named(n, args) if args.is_empty() => upper_snake(&n),
            Ty::Named(n, args) => {
                let args: Vec<String> = args.iter().map(|a| self.word(a)).collect();
                format!("{}<{}>", upper_snake(&n), args.join(","))
            }
            Ty::Phantom => "phantom".into(),
            Ty::Tuple(ts) => {
                let ts: Vec<String> = ts.iter().map(|a| self.word(a)).collect();
                format!("({})", ts.join(","))
            }
            Ty::Slice(e) => format!("[{}]", self.word(&e)),
            Ty::Str => "str".into(),
        }
    }

    fn struct_descriptor(&self, section: &str, s: &Struct) -> Result<String, String> {
        if s.repr == Repr::Rust {
            // Not a wire layout (it crosses field by field): its field types, in order.
            let fields: Vec<String> = s
                .fields
                .iter()
                .map(|f| format!("{}:{}", f.name, self.word(&f.ty)))
                .collect();
            return Ok(format!("repr=rust;{}", fields.join(";")));
        }
        let (size, align, offsets) = self.struct_layout(section, s)?;
        let mut d = format!("size={size};align={align}");
        for (f, off) in s.fields.iter().zip(offsets) {
            if self.resolve(&f.ty) == Ty::Phantom {
                continue;
            }
            d.push_str(&format!(";{}:{}@{off}", f.name, self.word(&f.ty)));
        }
        Ok(d)
    }

    /// The C type of a plain field, or None when the struct is not plain (it then has a descriptor only).
    fn c_field(&self, section: &str, t: &Ty) -> Option<(String, String)> {
        match self.resolve(t) {
            Ty::Prim(p) => c_scalar(&p).map(|c| (c.to_string(), String::new())),
            Ty::Array(e, n) => {
                let (c, suffix) = self.c_field(section, &e)?;
                Some((c, format!("[{n}]{suffix}")))
            }
            Ty::Named(n, args) if args.is_empty() => {
                let (owner, s) = self.owner_of(section, &n)?;
                self.plain(&owner, s)
                    .then(|| (typedef_name(&owner, &n), String::new()))
            }
            _ => None,
        }
    }

    /// The section that declares struct `name`, as seen from `section`.
    fn owner_of(&self, section: &str, name: &str) -> Option<(String, &'a Struct)> {
        let base = section.trim_end_matches(".added");
        if let Some(k) = self
            .found
            .kinds
            .iter()
            .find(|k| kind_name(k.number).ok() == Some(base))
        {
            if let Some(s) = k.pods.iter().find(|s| s.name == name) {
                return Some((base.to_string(), s));
            }
        }
        for (v, items) in &self.found.vocabs {
            if let Some(s) = items.structs.iter().find(|s| s.name == name) {
                return Some((format!("generic.vocab.{v}"), s));
            }
        }
        self.found
            .generic
            .iter()
            .flat_map(|b| b.structs.iter())
            .find(|s| s.name == name)
            .map(|s| ("generic".to_string(), s))
    }

    fn plain(&self, section: &str, s: &Struct) -> bool {
        s.repr == Repr::C
            && !s.fields.is_empty()
            && s.fields.iter().all(|f| {
                !C_KEYWORDS.contains(&f.name.as_str())
                    && !f.name.chars().next().is_some_and(|c| c.is_ascii_digit())
                    && self.c_field(section, &f.ty).is_some()
            })
    }

    fn typedef(&self, section: &str, s: &Struct) -> Result<String, String> {
        let name = typedef_name(section, &s.name);
        let (size, align, offsets) = self.struct_layout(section, s)?;
        let mut t = String::from("typedef struct {\n");
        let mut checks = vec![
            format!("sizeof({name}) == {size}"),
            format!("_Alignof({name}) == {align}"),
        ];
        for (f, off) in s.fields.iter().zip(offsets) {
            let (c, suffix) = self.c_field(section, &f.ty).ok_or("not plain")?;
            t.push_str(&format!("    {c} {}{suffix};\n", f.name));
            checks.push(format!("offsetof({name}, {}) == {off}", f.name));
        }
        t.push_str(&format!("}} {name};\n"));
        t.push_str(&format!(
            "_Static_assert({}, \"{name}\");\n",
            checks.join(" && ")
        ));
        Ok(t)
    }

    /// Typedefs of the plain structs of `structs`, dependencies first, else by name.
    fn typedefs(&self, section: &str, structs: &[Struct]) -> Result<String, String> {
        let mut sorted: Vec<&Struct> = structs.iter().filter(|s| self.plain(section, s)).collect();
        sorted.sort_by(|a, b| a.name.cmp(&b.name));
        let mut done = BTreeSet::new();
        let mut out = String::new();
        fn visit<'s>(
            ctx: &Ctx<'_>,
            section: &str,
            s: &'s Struct,
            all: &[&'s Struct],
            done: &mut BTreeSet<String>,
            out: &mut String,
        ) -> Result<(), String> {
            if !done.insert(s.name.clone()) {
                return Ok(());
            }
            for f in &s.fields {
                let mut t = ctx.resolve(&f.ty);
                while let Ty::Array(e, _) = t {
                    t = *e;
                }
                if let Ty::Named(n, _) = t {
                    if let Some(dep) = all.iter().find(|d| d.name == n) {
                        visit(ctx, section, dep, all, done, out)?;
                    }
                }
            }
            out.push_str(&ctx.typedef(section, s)?);
            Ok(())
        }
        for s in &sorted {
            visit(self, section, s, &sorted, &mut done, &mut out)?;
        }
        Ok(out)
    }

    // ---- constants ----

    fn lookup(&mut self, from: &Entry, segs: &[String]) -> Result<Value, String> {
        let segs: Vec<String> = segs
            .iter()
            .filter(|s| !matches!(s.as_str(), "crate" | "self" | "super" | "$crate" | "$"))
            .cloned()
            .collect();
        if segs.len() == 2 {
            if let Some(v) = int_max(&segs[0], &segs[1]) {
                return Ok(v);
            }
        }
        if segs.len() >= 2 && segs[segs.len() - 1] == "FP" {
            let vocab = &segs[segs.len() - 2];
            if self.found.vocabs.iter().any(|(n, _)| n == vocab) {
                // A kind names the vocabulary it uses; its content is generic (GENERIC_FP), never folded
                // into the kind's own fingerprint.
                return Ok(Value::Vocab(vocab.clone()));
            }
        }
        // Candidates whose path agrees with the reference on every segment both have, from the end;
        // the best match is the one agreeing on the most segments, then the one in the same section and scope.
        let mut best: Vec<(usize, usize)> = Vec::new();
        for (id, e) in self.entries.iter().enumerate() {
            let n = segs.len().min(e.path.len());
            if segs[segs.len() - n..] != e.path[e.path.len() - n..] {
                continue;
            }
            let near =
                usize::from(e.section == from.section) * 2 + usize::from(e.scope == from.scope);
            best.push((n * 4 + near, id));
        }
        let top = best
            .iter()
            .map(|b| b.0)
            .max()
            .ok_or_else(|| format!("{}: unknown const {}", from.section, segs.join("::")))?;
        let ids: Vec<usize> = best.iter().filter(|b| b.0 == top).map(|b| b.1).collect();
        let mut value = None;
        for id in ids {
            let v = self.eval(id)?;
            match &value {
                None => value = Some(v),
                Some(old) if *old == v => {}
                Some(_) => {
                    return Err(format!(
                        "{}: ambiguous const {}",
                        from.section,
                        segs.join("::")
                    ))
                }
            }
        }
        Ok(value.expect("one candidate at least"))
    }

    fn eval(&mut self, id: usize) -> Result<Value, String> {
        if let Some(v) = self.values.get(&id) {
            return Ok(v.clone());
        }
        if !self.busy.insert(id) {
            return Err(format!(
                "a const cycle at {}",
                self.entries[id].path.join("::")
            ));
        }
        let expr = self.entries[id].expr.clone();
        let from = Entry {
            path: self.entries[id].path.clone(),
            section: self.entries[id].section.clone(),
            scope: self.entries[id].scope.clone(),
            ty: self.entries[id].ty.clone(),
            expr: Vec::new(),
        };
        let mut at = 0;
        let v = self.expr(&from, &expr, &mut at, 0)?;
        if at != expr.len() {
            return Err(format!(
                "{}: trailing tokens in a const",
                from.path.join("::")
            ));
        }
        self.busy.remove(&id);
        self.values.insert(id, v.clone());
        Ok(v)
    }

    fn expr(&mut self, from: &Entry, t: &[Tok], at: &mut usize, min: u8) -> Result<Value, String> {
        let mut lhs = self.unary(from, t, at)?;
        loop {
            let op = match t.get(*at) {
                Some(Tok::Punct(p)) => p.clone(),
                Some(Tok::Ident(x)) if x == "as" => {
                    let target = match t.get(*at + 1) {
                        Some(Tok::Ident(x)) => x.clone(),
                        _ => return Err("`as` without a type".into()),
                    };
                    *at += 2;
                    lhs = cast(lhs, &target)?;
                    continue;
                }
                _ => break,
            };
            let prec = match op.as_str() {
                "*" | "/" | "%" => 10,
                "+" | "-" => 9,
                "<<" | ">>" => 8,
                "&" => 7,
                "^" => 6,
                "|" => 5,
                _ => break,
            };
            if prec < min {
                break;
            }
            *at += 1;
            let rhs = self.expr(from, t, at, prec + 1)?;
            let (Value::Int(a), Value::Int(b)) = (&lhs, &rhs) else {
                return Err(format!(
                    "{}: arithmetic on a non-integer",
                    from.path.join("::")
                ));
            };
            let (a, b) = (*a, *b);
            lhs = Value::Int(match op.as_str() {
                "*" => a.wrapping_mul(b),
                "/" => a.checked_div(b).ok_or("division by zero")?,
                "%" => a.checked_rem(b).ok_or("division by zero")?,
                "+" => a + b,
                "-" => a - b,
                "<<" => a << b,
                ">>" => a >> b,
                "&" => a & b,
                "^" => a ^ b,
                _ => a | b,
            });
        }
        Ok(lhs)
    }

    fn unary(&mut self, from: &Entry, t: &[Tok], at: &mut usize) -> Result<Value, String> {
        let tok = t.get(*at).ok_or("an empty expression")?.clone();
        *at += 1;
        match tok {
            Tok::Punct(p) if p == "&" || p == "*" => self.unary(from, t, at),
            Tok::Punct(p) if p == "-" => match self.unary(from, t, at)? {
                Value::Int(v) => Ok(Value::Int(-v)),
                Value::Float(v) => Ok(Value::Float(-v)),
                _ => Err("negating a non-number".into()),
            },
            Tok::Punct(p) if p == "!" => match self.unary(from, t, at)? {
                // Masked to the const's type when rendered.
                Value::Int(v) => Ok(Value::Int(!v)),
                _ => Err("`!` on a non-integer".into()),
            },
            Tok::Lit(Lit::Int(s)) => {
                Ok(Value::Int(i128::from(int_lit(&s).ok_or("a bad integer")?)))
            }
            Tok::Lit(Lit::Float(s)) => {
                let digits: String = s
                    .trim_end_matches("f64")
                    .trim_end_matches("f32")
                    .replace('_', "");
                Ok(Value::Float(digits.parse().map_err(|_| "a bad float")?))
            }
            Tok::Lit(Lit::Str(s)) => Ok(Value::Str(s)),
            Tok::Lit(Lit::Bytes(b)) => Ok(Value::Bytes(b)),
            Tok::Lit(Lit::Char(c)) => Ok(Value::Int(i128::from(u32::from(c)))),
            Tok::Lit(Lit::Byte(b)) => Ok(Value::Int(i128::from(b))),
            Tok::Ident(x) if x == "true" || x == "false" => Ok(Value::Int(i128::from(x == "true"))),
            Tok::Group('(', inner) => {
                let parts = crate::parse::split_commas(&inner);
                if parts.len() == 1 && !inner.iter().any(|t| matches!(t, Tok::Punct(p) if p == ","))
                {
                    let mut i = 0;
                    let v = self.expr(from, &inner, &mut i, 0)?;
                    return Ok(v);
                }
                Ok(Value::List(self.list(from, &parts)?))
            }
            Tok::Group('[', inner) => {
                if let Some(semi) = inner
                    .iter()
                    .position(|t| matches!(t, Tok::Punct(p) if p == ";"))
                {
                    let mut i = 0;
                    let v = self.expr(from, &inner[..semi], &mut i, 0)?;
                    let mut j = 0;
                    let Value::Int(n) = self.expr(from, &inner[semi + 1..], &mut j, 0)? else {
                        return Err("a repeat count that is not an integer".into());
                    };
                    return Ok(Value::List(vec![v; n as usize]));
                }
                let parts = crate::parse::split_commas(&inner);
                Ok(Value::List(self.list(from, &parts)?))
            }
            Tok::Ident(_) | Tok::Punct(_) => {
                let mut segs = Vec::new();
                *at -= 1;
                loop {
                    match t.get(*at) {
                        Some(Tok::Ident(x)) => {
                            segs.push(x.clone());
                            *at += 1;
                        }
                        Some(Tok::Punct(p)) if p == "$" => {
                            *at += 1;
                            continue;
                        }
                        _ => break,
                    }
                    if matches!(t.get(*at), Some(Tok::Punct(p)) if p == "::") {
                        *at += 1;
                    } else {
                        break;
                    }
                }
                if segs.is_empty() {
                    return Err(format!(
                        "{}: not an expression: {:?}",
                        from.path.join("::"),
                        t.get(*at)
                    ));
                }
                // A struct literal: `Name { field: value, .. }`.
                if let Some(Tok::Group('{', inner)) = t.get(*at) {
                    *at += 1;
                    let mut fields = Vec::new();
                    for part in crate::parse::split_commas(inner) {
                        let (Some(Tok::Ident(field)), Some(Tok::Punct(colon))) =
                            (part.first(), part.get(1))
                        else {
                            return Err(format!(
                                "{}: a struct literal field without a name",
                                from.path.join("::")
                            ));
                        };
                        if colon != ":" {
                            return Err(format!(
                                "{}: a struct literal field without `:`",
                                from.path.join("::")
                            ));
                        }
                        let mut i = 2;
                        let v = self.expr(from, &part, &mut i, 0)?;
                        fields.push((field.clone(), v));
                    }
                    return Ok(Value::Struct(fields));
                }
                self.lookup(from, &segs)
            }
            other => Err(format!(
                "{}: not an expression: {other:?}",
                from.path.join("::")
            )),
        }
    }

    fn list(&mut self, from: &Entry, parts: &[Vec<Tok>]) -> Result<Vec<Value>, String> {
        parts
            .iter()
            .map(|p| {
                let mut i = 0;
                let v = self.expr(from, p, &mut i, 0)?;
                if i != p.len() {
                    return Err(format!(
                        "{}: trailing tokens in a list item",
                        from.path.join("::")
                    ));
                }
                Ok(v)
            })
            .collect()
    }

    fn entry_id(&self, section: &str, path_tail: &[String]) -> Option<usize> {
        self.entries
            .iter()
            .position(|e| e.section == section && e.path.ends_with(path_tail))
    }

    /// `#define` line value of const `id` in its declared type.
    fn value_text(&mut self, id: usize) -> Result<String, String> {
        let v = self.eval(id)?;
        let ty = self.resolve(&self.entries[id].ty.clone());
        let name = self.entries[id].path.join("::");
        if let Value::Vocab(vocab) = &v {
            return Ok(c_string(&format!("vocab.{vocab}")));
        }
        let section = self.entries[id].section.clone();
        match self.c_struct_value(&section, &ty, &v)? {
            Some(text) => Ok(text),
            None => {
                c_value(&ty, &v).ok_or_else(|| format!("{name}: cannot render {v:?} as {ty:?}"))
            }
        }
    }

    /// A struct literal in its declared struct type: `{field, ..}` in the struct's field order (each field in its
    /// own type); `None` when `v` is no struct literal.
    fn c_struct_value(&self, section: &str, ty: &Ty, v: &Value) -> Result<Option<String>, String> {
        let (Ty::Named(name, _), Value::Struct(given)) = (ty, v) else {
            return Ok(None);
        };
        let (_, def) = self
            .owner_of(section, name)
            .ok_or_else(|| format!("{section}: a literal of unknown struct {name}"))?;
        if given.len() != def.fields.len() {
            return Err(format!(
                "{section}: a {name} literal does not name every field"
            ));
        }
        let mut parts = Vec::new();
        for f in &def.fields {
            let (_, value) = given
                .iter()
                .find(|(n, _)| n == &f.name)
                .ok_or_else(|| format!("{section}: a {name} literal lacks {}", f.name))?;
            let fty = self.resolve(&f.ty);
            let text = match self.c_struct_value(section, &fty, value)? {
                Some(t) => t,
                None => c_value(&fty, value).ok_or_else(|| {
                    format!("{section}: {name}.{} cannot render {value:?}", f.name)
                })?,
            };
            parts.push(text);
        }
        Ok(Some(format!("{{{}}}", parts.join(", "))))
    }

    // ---- sections ----

    fn items_section(&mut self, section: &str, items: &Items) -> Result<String, String> {
        let p = prefix(section);
        let mut lines: BTreeMap<String, String> = BTreeMap::new();
        let put = |lines: &mut BTreeMap<String, String>, name: String, value: String| {
            if lines.insert(name.clone(), value).is_some() {
                return Err(format!("{section}: {name} is defined twice"));
            }
            Ok(())
        };
        for s in &items.structs {
            let d = self.struct_descriptor(section, s)?;
            put(
                &mut lines,
                format!("{p}_STRUCT_{}", upper_snake(&s.name)),
                c_string(&d),
            )?;
        }
        for (name, t) in &items.aliases {
            put(
                &mut lines,
                format!("{p}_TYPE_{}", upper_snake(name)),
                c_string(&self.word(t)),
            )?;
        }
        for e in &items.enums {
            let mut next: i128 = 0;
            for (v, value) in &e.variants {
                if !value.is_empty() {
                    let from = Entry {
                        path: vec![e.name.clone(), v.clone()],
                        section: section.into(),
                        scope: Vec::new(),
                        ty: Ty::Prim(e.repr.clone()),
                        expr: Vec::new(),
                    };
                    let mut at = 0;
                    match self.expr(&from, value, &mut at, 0)? {
                        Value::Int(n) => next = n,
                        _ => return Err(format!("{section}: enum {} value", e.name)),
                    }
                    if at != value.len() {
                        return Err(format!(
                            "{section}: {}: trailing tokens in an enum value",
                            from.path.join("::")
                        ));
                    }
                }
                let text =
                    c_value(&Ty::Prim(e.repr.clone()), &Value::Int(next)).ok_or("enum value")?;
                put(
                    &mut lines,
                    format!("{p}_{}_{}", upper_snake(&e.name), upper_snake(v)),
                    text,
                )?;
                next += 1;
            }
        }
        for c in &items.consts {
            let mut tail = c.scope.clone();
            tail.push(c.name.clone());
            let id = self
                .entry_id(section, &tail)
                .ok_or("an unregistered const")?;
            let value = self.value_text(id)?;
            put(&mut lines, define_name(&p, &c.scope, &c.name), value)?;
        }
        for u in &items.uses {
            let (scope, path) = u.split_once(": ").unwrap_or(("", u.as_str()));
            let segs: Vec<&str> = path.split("::").collect();
            if segs.first() != Some(&"vocab") || segs.len() < 2 {
                return Err(format!(
                    "{section}: a `use` of {path} (only a vocabulary may be re-exported)"
                ));
            }
            let scope: Vec<String> = scope
                .split("::")
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect();
            put(
                &mut lines,
                define_name(&p, &scope, &format!("USES_VOCAB_{}", segs[1])),
                c_string(&format!("vocab.{}", segs[1])),
            )?;
        }
        let mut out = self.typedefs(section, &items.structs)?;
        for (name, value) in lines {
            out.push_str(&format!("#define {name} {value}\n"));
        }
        Ok(out)
    }

    fn kind_sections(&mut self, k: &Kind) -> Result<(String, String), String> {
        let name = kind_name(k.number)?;
        let p = prefix(name);
        let mut lines: BTreeMap<String, String> = BTreeMap::new();
        let put = |lines: &mut BTreeMap<String, String>, n: String, v: String| {
            if lines.insert(n.clone(), v).is_some() {
                return Err(format!("{name}: {n} is defined twice"));
            }
            Ok(())
        };
        put(
            &mut lines,
            format!("{p}_KIND"),
            format!("((uint32_t){}u)", k.number),
        )?;
        put(
            &mut lines,
            format!("{p}_ABI"),
            format!("((uint32_t){}u)", k.abi),
        )?;
        put(
            &mut lines,
            format!("{p}_SESSION"),
            format!("((uint32_t){}u)", u32::from(k.session)),
        )?;
        for (slot, m) in k.methods.iter().enumerate() {
            let d = self.call_descriptor(name, k, m)?;
            put(
                &mut lines,
                format!("{p}_CALL_{slot:02}_{}", m.name.to_uppercase()),
                c_string(&d),
            )?;
        }
        let mut retired = Vec::new();
        for r in &k.retired {
            let from = Entry {
                path: vec![name.into(), "retired".into()],
                section: name.into(),
                scope: Vec::new(),
                ty: Ty::Prim("u16".into()),
                expr: Vec::new(),
            };
            let mut at = 0;
            match self.expr(&from, r, &mut at, 0)? {
                Value::Int(v) => retired.push(format!("0x{v:04X}")),
                _ => return Err(format!("{name}: a retired tag that is not a number")),
            }
            if at != r.len() {
                return Err(format!(
                    "{}: trailing tokens in a retired tag",
                    from.path.join("::")
                ));
            }
        }
        put(
            &mut lines,
            format!("{p}_RETIRED"),
            c_string(&retired.join(",")),
        )?;
        for s in &k.pods {
            let d = self.struct_descriptor(name, s)?;
            put(
                &mut lines,
                format!("{p}_STRUCT_{}", upper_snake(&s.name)),
                c_string(&d),
            )?;
        }
        for t in &k.tags {
            let id = self
                .entry_id(name, &["tag".into(), t.name.clone()])
                .ok_or("tag")?;
            let v = self.value_text(id)?;
            put(&mut lines, format!("{p}_TAG_{}", t.name), v)?;
        }
        for c in &k.consts {
            let id = self
                .entry_id(name, std::slice::from_ref(&c.name))
                .ok_or("const")?;
            let v = self.value_text(id)?;
            put(&mut lines, format!("{p}_{}", c.name), v)?;
        }
        let mut base = self.typedefs(name, &k.pods)?;
        for (n, v) in lines {
            base.push_str(&format!("#define {n} {v}\n"));
        }

        let mut added: BTreeMap<String, String> = BTreeMap::new();
        for t in &k.added_tags {
            let id = self
                .entry_id(name, &["tag".into(), t.name.clone()])
                .ok_or("tag")?;
            let v = self.value_text(id)?;
            let (since, absent) = t.added.clone().ok_or("an ADDED tag without since")?;
            added.insert(format!("{p}_TAG_{}", t.name), v);
            added.insert(
                format!("{p}_TAG_{}_SINCE", t.name),
                c_string(&format!("{since};{absent}")),
            );
        }
        for c in &k.added_consts {
            let id = self
                .entry_id(name, std::slice::from_ref(&c.name))
                .ok_or("const")?;
            let v = self.value_text(id)?;
            added.insert(format!("{p}_{}", c.name), v);
            added.insert(
                format!("{p}_{}_SINCE", c.name),
                c_string(&c.since.ok_or("since")?.to_string()),
            );
        }
        let mut added_text = String::new();
        for (n, v) in added {
            if lines_contains(&base, &n) {
                return Err(format!("{name}: ADDED {n} repeats a BASE name"));
            }
            added_text.push_str(&format!("#define {n} {v}\n"));
        }
        Ok((base, added_text))
    }

    /// `<role>;head=<type>@<offset>,..;texts=<n>;blobs=<bytes|pairs|rest>,..`, by the one call rule.
    fn call_descriptor(
        &self,
        name: &str,
        k: &Kind,
        m: &crate::parse::Method,
    ) -> Result<String, String> {
        let mut head = Vec::new();
        let mut at = 0u64;
        let mut texts = 0;
        let mut blobs = Vec::new();
        fn arg(
            name: &str,
            k: &Kind,
            t: &Ty,
            head: &mut Vec<String>,
            at: &mut u64,
            texts: &mut u32,
            blobs: &mut Vec<&'static str>,
        ) -> Result<(), String> {
            match t {
                Ty::Prim(p) if p == "u32" || p == "u64" => {
                    let size = if p == "u32" { 4 } else { 8 };
                    *at = at.div_ceil(size) * size;
                    head.push(format!("{p}@{at}"));
                    *at += size;
                }
                Ty::Named(n, _) if n == "Str" => *texts += 1,
                Ty::Named(n, _) if n == "Bytes" || n == "ChainBytes" => blobs.push("bytes"),
                Ty::Named(n, args) if n == "Slice" => match args.first() {
                    Some(Ty::Named(e, _)) if e == "Pair" => blobs.push("pairs"),
                    Some(Ty::Named(e, _)) if e == "Bytes" => blobs.push("rest"),
                    other => return Err(format!("{name}: a Slice of {other:?} in a call")),
                },
                Ty::Ptr(Some(v)) => match &**v {
                    Ty::Named(n, _) => {
                        let view = k
                            .views
                            .iter()
                            .find(|s| &s.name == n)
                            .ok_or_else(|| format!("{name}: no view {n}"))?;
                        for f in &view.fields {
                            arg(name, k, &f.ty, head, at, texts, blobs)?;
                        }
                    }
                    other => return Err(format!("{name}: a reference to {other:?} in a call")),
                },
                other => return Err(format!("{name}: {other:?} cannot cross in a call")),
            }
            Ok(())
        }
        for t in &m.args {
            arg(name, k, t, &mut head, &mut at, &mut texts, &mut blobs)?;
        }
        let role = match m.role {
            Role::Call => "call",
            Role::Open => "open",
            Role::On => "on",
            Role::End => "end",
            Role::Chain => "chain",
        };
        Ok(format!(
            "{role};head={};texts={texts};blobs={}",
            head.join(","),
            blobs.join(",")
        ))
    }
}

fn lines_contains(text: &str, name: &str) -> bool {
    text.lines()
        .any(|l| l.strip_prefix("#define ").and_then(|r| r.split(' ').next()) == Some(name))
}

fn entry(scope: &[String], c: &Const, section: &str, root: &[&str]) -> Entry {
    let mut path: Vec<String> = root.iter().map(|s| s.to_string()).collect();
    path.extend(scope.iter().cloned());
    path.push(c.name.clone());
    Entry {
        path,
        section: section.into(),
        scope: scope.to_vec(),
        ty: c.ty.clone(),
        expr: c.expr.clone(),
    }
}

fn define_name(prefix: &str, scope: &[String], name: &str) -> String {
    let mut n = prefix.to_string();
    for s in scope {
        n.push('_');
        n.push_str(&s.to_uppercase());
    }
    n.push('_');
    n.push_str(&name.to_uppercase());
    n
}

fn typedef_name(section: &str, name: &str) -> String {
    format!(
        "bbc_{}_{}",
        section.replace(".added", "").replace('.', "_"),
        upper_snake(name).to_lowercase()
    )
}

fn int_max(t: &str, what: &str) -> Option<Value> {
    let v: i128 = match (t, what) {
        ("u8", "MAX") => u8::MAX.into(),
        ("u16", "MAX") => u16::MAX.into(),
        ("u32", "MAX") => u32::MAX.into(),
        ("u64", "MAX") | ("usize", "MAX") => u64::MAX.into(),
        ("i32", "MAX") => i32::MAX.into(),
        ("i32", "MIN") => i32::MIN.into(),
        ("i64", "MAX") => i64::MAX.into(),
        ("i64", "MIN") => i64::MIN.into(),
        _ => return None,
    };
    Some(Value::Int(v))
}

fn cast(v: Value, target: &str) -> Result<Value, String> {
    let Value::Int(n) = v else {
        return Err("`as` on a non-integer".into());
    };
    Ok(Value::Int(match target {
        "u8" => i128::from(n as u8),
        "u16" => i128::from(n as u16),
        "u32" => i128::from(n as u32),
        "u64" | "usize" => i128::from(n as u64),
        "i8" => i128::from(n as i8),
        "i16" => i128::from(n as i16),
        "i32" => i128::from(n as i32),
        "i64" | "isize" => i128::from(n as i64),
        other => return Err(format!("`as {other}`")),
    }))
}

/// A C string literal.
fn c_string(s: &str) -> String {
    let mut out = String::from("\"");
    for b in s.bytes() {
        match b {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            0x20..=0x7E => out.push(b as char),
            other => out.push_str(&format!("\\{other:03o}")),
        }
    }
    out.push('"');
    out
}

/// A value in its declared type, as C.
fn c_value(ty: &Ty, v: &Value) -> Option<String> {
    match (ty, v) {
        (Ty::Prim(p), Value::Int(n)) => {
            let c = c_scalar(p)?;
            Some(match p.as_str() {
                "bool" => {
                    if *n != 0 {
                        "true".into()
                    } else {
                        "false".into()
                    }
                }
                "u8" | "u16" | "u32" | "usize" | "u64" => {
                    let bits = match p.as_str() {
                        "u8" => 8,
                        "u16" => 16,
                        "u32" => 32,
                        _ => 64,
                    };
                    let masked = (*n as u128) & ((1u128 << bits) - 1);
                    let digits = if p == "u16" {
                        format!("0x{masked:04X}")
                    } else {
                        format!("0x{masked:X}")
                    };
                    let suffix = if bits == 64 { "ull" } else { "u" };
                    format!("(({c}){digits}{suffix})")
                }
                _ => {
                    if *n == i128::from(i64::MIN) {
                        format!("(({c})(-9223372036854775807ll - 1))")
                    } else {
                        format!("(({c}){n}ll)")
                    }
                }
            })
        }
        (Ty::Prim(p), Value::Float(f)) if p == "f64" || p == "f32" => {
            Some(format!("(({})({f:?}))", c_scalar(p)?))
        }
        (Ty::Str, Value::Str(s)) => Some(c_string(s)),
        (Ty::Array(e, n), Value::Bytes(b)) if b.len() as u64 == *n => c_list(
            e,
            &b.iter()
                .map(|x| Value::Int(i128::from(*x)))
                .collect::<Vec<_>>(),
        ),
        (Ty::Array(e, n), Value::List(items)) if items.len() as u64 == *n => c_list(e, items),
        (Ty::Ptr(Some(inner)), v) => match (&**inner, v) {
            (Ty::Slice(e), Value::List(items)) => c_list(e, items),
            (Ty::Slice(e), Value::Bytes(b)) => c_list(
                e,
                &b.iter()
                    .map(|x| Value::Int(i128::from(*x)))
                    .collect::<Vec<_>>(),
            ),
            _ => None,
        },
        (Ty::Tuple(ts), Value::List(items)) if ts.len() == items.len() => {
            let parts: Option<Vec<String>> =
                ts.iter().zip(items).map(|(t, v)| c_value(t, v)).collect();
            Some(format!("{{{}}}", parts?.join(", ")))
        }
        _ => None,
    }
}

fn c_list(e: &Ty, items: &[Value]) -> Option<String> {
    let parts: Option<Vec<String>> = items.iter().map(|v| c_value(e, v)).collect();
    Some(format!("{{{}}}", parts?.join(", ")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_upper_snake() {
        assert_eq!(upper_snake("RecHead"), "REC_HEAD");
        assert_eq!(upper_snake("U32Rec"), "U32_REC");
        assert_eq!(upper_snake("NeedResRec"), "NEED_RES_REC");
        assert_eq!(upper_snake("KindCode"), "KIND_CODE");
        assert_eq!(upper_snake("Store"), "STORE");
    }

    #[test]
    fn values_render_in_their_type() {
        assert_eq!(
            c_value(&Ty::Prim("u32".into()), &Value::Int(256)).unwrap(),
            "((uint32_t)0x100u)"
        );
        assert_eq!(
            c_value(&Ty::Prim("u16".into()), &Value::Int(1)).unwrap(),
            "((uint16_t)0x0001u)"
        );
        assert_eq!(
            c_value(&Ty::Prim("u64".into()), &Value::Int(1 << 63)).unwrap(),
            "((uint64_t)0x8000000000000000ull)"
        );
        assert_eq!(
            c_value(&Ty::Prim("i64".into()), &Value::Int(-3)).unwrap(),
            "((int64_t)-3ll)"
        );
        assert_eq!(
            c_value(&Ty::Str, &Value::Str("a\"b".into())).unwrap(),
            "\"a\\\"b\""
        );
    }
}
