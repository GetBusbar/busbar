// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The size ratchet checks whole-file limits on the lite and default release ELFs. The
//! committed per-crate and per-function-family baseline describes default only.
//!
//! Use `size --binary <default> --lite-binary <lite> [--baseline <tsv>] [--out <dir>]` on the
//! final artifacts. Without paths, `size --baseline <tsv>` builds both release manifests in
//! separate directories. Attribution goes to size-table.tsv (default) and lite-size-table.tsv.
//!
//! The "g2" attribution, read from the stripped (fat- or thin-LTO) ELF itself, no symbols needed:
//!
//! 1. Every function is one FDE of `.eh_frame` (start and length, from `.eh_frame_hdr`'s table).
//! 2. Every `core::panic::Location { file: &str, line: u32, col: u32 }` is a relocated record in
//!    `.data.rel.ro` pointing at a `*.rs` path in `.rodata`: it names the source line that owns the code.
//! 3. Disassembly (`llvm-objdump` or GNU `objdump`): each function votes for the Locations it loads
//!    (aarch64 adrp+add, x86_64 rip-relative lea) and records whom it calls (bl/b, call/jmp).
//! 4. CRATE: a function belongs to the crate it references most (first-party and dependency crates
//!    before std); a function with no Location inherits its callers' majority (8 rounds).
//! 5. FAMILY: among first-party code (`crates/...`), every function that references a Location
//!    directly belongs to the source function that Location is in (`path::fn`, read from the source
//!    tree; `path:line` when the source is not there). COPIES = how many machine functions carry it.
//!
//! The ratchet: a baseline row may shrink, never grow past `SIZE_TOL_PCT` percent (2) plus
//! `SIZE_SLACK` bytes (32768); a NEW first-party family of `SIZE_NEW_FAMILY` bytes (262144) or more
//! is a regression too. `SIZE_FAMILIES` (60) family rows are kept; `OBJDUMP` names the disassembler.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::Outcome;

const USAGE: &str =
    "usage: size [--baseline <tsv>] [--binary <default ELF> --lite-binary <lite ELF>] [--out <dir>]";
const HEADER: &str =
    "# busbar size table v1 (busbar-ci-checks size; g2 attribution of a stripped release ELF)";
/// `.rela.dyn` entry size (Elf64_Rela).
const RELA: u64 = 24;
/// `SHT_NOBITS`: a section with no bytes in the file.
const NOBITS: u32 = 8;
/// Crates below this many bytes get no row of their own.
const CRATE_ROW_MIN: u64 = 65536;

// ---- the ratchet ---------------------------------------------------------------------------------

/// The ratchet's tolerances.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Tolerance {
    /// A row may grow by this many percent ...
    pub(crate) pct: f64,
    /// ... plus this many bytes.
    pub(crate) slack: u64,
    /// A first-party family absent from the baseline fails at this many bytes.
    pub(crate) new_family: u64,
}

impl Default for Tolerance {
    fn default() -> Self {
        Tolerance {
            pct: 2.0,
            slack: 32768,
            new_family: 262_144,
        }
    }
}

impl Tolerance {
    /// The defaults, each overridden by its environment variable when set.
    pub(crate) fn from_env() -> Result<Self, String> {
        let mut tolerance = Tolerance::default();
        if let Some(pct) = env_number::<f64>("SIZE_TOL_PCT")? {
            tolerance.pct = pct;
        }
        if let Some(slack) = env_number::<u64>("SIZE_SLACK")? {
            tolerance.slack = slack;
        }
        if let Some(new_family) = env_number::<u64>("SIZE_NEW_FAMILY")? {
            tolerance.new_family = new_family;
        }
        Ok(tolerance)
    }
}

fn env_number<T: std::str::FromStr>(name: &str) -> Result<Option<T>, String> {
    match std::env::var(name) {
        Ok(value) => value
            .trim()
            .parse::<T>()
            .map(Some)
            .map_err(|_| format!("{name}={value} is not a number")),
        Err(_) => Ok(None),
    }
}

/// A size table: its architecture and its `(kind, name) -> (bytes, copies)` rows (the `arch` row aside).
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Table {
    pub(crate) arch: Option<String>,
    pub(crate) rows: BTreeMap<(String, String), (u64, u64)>,
}

/// Reads a size table: `kind\tname\tbytes[\tcopies]` rows; `#` lines and blank lines are comments.
pub(crate) fn parse_table(text: &str, what: &str) -> Result<Table, String> {
    let mut table = Table::default();
    for line in text.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let mut fields = line.split('\t');
        let (Some(kind), Some(name), Some(bytes)) = (fields.next(), fields.next(), fields.next())
        else {
            return Err(format!(
                "{what}: row `{line}` is not `kind\\tname\\tbytes\\tcopies`"
            ));
        };
        let bytes = bytes
            .trim()
            .parse::<u64>()
            .map_err(|error| format!("{what}: row `{line}`: bytes: {error}"))?;
        let copies = match fields.next() {
            Some(copies) => copies
                .trim()
                .parse::<u64>()
                .map_err(|error| format!("{what}: row `{line}`: copies: {error}"))?,
            None => 0,
        };
        if kind == "arch" {
            table.arch = Some(name.to_owned());
        } else {
            table
                .rows
                .insert((kind.to_owned(), name.to_owned()), (bytes, copies));
        }
    }
    Ok(table)
}

/// A comparison's verdict: `findings` (a row grew, a large new family) fail the ratchet; `shrank`
/// rows are a gain to lock in by committing the new table.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Comparison {
    pub(crate) findings: Vec<String>,
    pub(crate) shrank: Vec<String>,
}

/// The ratchet: a baseline row may shrink, never grow past tolerance; a NEW first-party family at or
/// above `new_family` bytes is a regression too (it is the next monomorphised helper). The two
/// tables must be of one architecture.
pub(crate) fn compare(
    base: &Table,
    current: &Table,
    tolerance: Tolerance,
) -> Result<Comparison, String> {
    match (base.arch.as_deref(), current.arch.as_deref()) {
        (Some(b), Some(c)) if b == c => {}
        (b, c) => {
            return Err(format!(
                "the baseline is {}, the binary is {}: compare one architecture",
                b.unwrap_or("of no architecture"),
                c.unwrap_or("of no architecture")
            ))
        }
    }
    let grow = 1.0 + tolerance.pct / 100.0;
    let slack = tolerance.slack as f64;
    let mut verdict = Comparison::default();
    for ((kind, name), &(b, _)) in &base.rows {
        let key = (kind.clone(), name.clone());
        let c = current.rows.get(&key).map_or(0, |&(bytes, _)| bytes);
        if c as f64 > b as f64 * grow + slack {
            verdict.findings.push(format!(
                "GREW\t{kind}\t{name}\t{b} -> {c} (+{})",
                c.saturating_sub(b)
            ));
        } else if (c as f64) < b as f64 - slack {
            verdict.shrank.push(format!(
                "SHRANK\t{kind}\t{name}\t{b} -> {c} (-{})",
                b.saturating_sub(c)
            ));
        }
    }
    for ((kind, name), &(bytes, copies)) in &current.rows {
        let new = kind == "family" && !base.rows.contains_key(&(kind.clone(), name.clone()));
        if new && bytes >= tolerance.new_family {
            verdict.findings.push(format!(
                "NEW\t{kind}\t{name}\t{bytes} bytes in {copies} copies"
            ));
        }
    }
    Ok(verdict)
}

// ---- the ELF -------------------------------------------------------------------------------------

/// The two architectures the table reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Arch {
    Aarch64,
    X86_64,
}

impl Arch {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Arch::Aarch64 => "aarch64",
            Arch::X86_64 => "x86_64",
        }
    }

    /// The `R_*_RELATIVE` relocation type.
    fn relative(self) -> u64 {
        match self {
            Arch::Aarch64 => 1027,
            Arch::X86_64 => 8,
        }
    }
}

/// The architecture of an ELF from its header: a 64-bit little-endian aarch64 or x86_64 ELF, else refused.
pub(crate) fn elf_arch(header: &[u8]) -> Result<Arch, String> {
    if header.get(..4) != Some(b"\x7fELF".as_slice()) {
        return Err("not an ELF".to_owned());
    }
    if header.get(4) != Some(&2) || header.get(5) != Some(&1) {
        return Err("not a 64-bit little-endian ELF".to_owned());
    }
    match u16_at(header, 0x12)? {
        183 => Ok(Arch::Aarch64),
        62 => Ok(Arch::X86_64),
        machine => Err(format!(
            "e_machine {machine} unsupported (aarch64 or x86_64)"
        )),
    }
}

fn read_array<const N: usize>(data: &[u8], at: u64) -> Result<[u8; N], String> {
    let start = usize::try_from(at).map_err(|_| format!("offset {at:#x} is not addressable"))?;
    let bytes = start
        .checked_add(N)
        .and_then(|end| data.get(start..end))
        .ok_or_else(|| format!("offset {at:#x} is past the end of the file"))?;
    let mut out = [0u8; N];
    out.copy_from_slice(bytes);
    Ok(out)
}

fn u16_at(data: &[u8], at: u64) -> Result<u16, String> {
    read_array::<2>(data, at).map(u16::from_le_bytes)
}

fn u32_at(data: &[u8], at: u64) -> Result<u32, String> {
    read_array::<4>(data, at).map(u32::from_le_bytes)
}

fn i32_at(data: &[u8], at: u64) -> Result<i32, String> {
    read_array::<4>(data, at).map(i32::from_le_bytes)
}

fn u64_at(data: &[u8], at: u64) -> Result<u64, String> {
    read_array::<8>(data, at).map(u64::from_le_bytes)
}

fn i64_at(data: &[u8], at: u64) -> Result<i64, String> {
    read_array::<8>(data, at).map(i64::from_le_bytes)
}

fn add(a: u64, b: u64) -> Result<u64, String> {
    a.checked_add(b)
        .ok_or_else(|| format!("address overflow at {a:#x} + {b:#x}"))
}

fn add_signed(a: u64, b: i64) -> Result<u64, String> {
    a.checked_add_signed(b)
        .ok_or_else(|| format!("address overflow at {a:#x} + {b}"))
}

#[derive(Clone, Copy, Debug)]
struct Section {
    addr: u64,
    off: u64,
    size: u64,
    kind: u32,
}

impl Section {
    fn holds(&self, va: u64, len: u64) -> bool {
        self.off != 0
            && self.kind != NOBITS
            && va >= self.addr
            && va
                .checked_add(len)
                .is_some_and(|end| end <= self.addr.saturating_add(self.size))
    }
}

/// A 64-bit little-endian ELF and its named sections (section headers survive `strip`).
pub(crate) struct Elf<'a> {
    data: &'a [u8],
    pub(crate) arch: Arch,
    sections: HashMap<String, Section>,
}

/// What `Elf::locations` returns: the distinct `(file, line)` pairs, and each record's address -> its pair.
type PanicLocations = (Vec<(String, u32)>, HashMap<u64, usize>);

impl<'a> Elf<'a> {
    pub(crate) fn parse(data: &'a [u8]) -> Result<Self, String> {
        let arch = elf_arch(data)?;
        let shoff = u64_at(data, 0x28)?;
        let shentsize = u64::from(u16_at(data, 0x3A)?);
        let shnum = u16_at(data, 0x3C)?;
        let shstrndx = usize::from(u16_at(data, 0x3E)?);
        let mut headers = Vec::with_capacity(usize::from(shnum));
        for index in 0..u64::from(shnum) {
            let at = add(shoff, index * shentsize)?;
            let name = u32_at(data, at)?;
            let section = Section {
                kind: u32_at(data, at + 4)?,
                addr: u64_at(data, at + 16)?,
                off: u64_at(data, at + 24)?,
                size: u64_at(data, at + 32)?,
            };
            headers.push((name, section));
        }
        let strtab = headers
            .get(shstrndx)
            .map(|(_, section)| section.off)
            .ok_or("the section name table index is out of range")?;
        let mut sections = HashMap::new();
        for (name, section) in headers {
            let start = usize::try_from(add(strtab, u64::from(name))?)
                .map_err(|_| "a section name is not addressable".to_owned())?;
            let tail = data.get(start..).unwrap_or_default();
            let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
            let name = String::from_utf8_lossy(&tail[..end]).into_owned();
            sections.insert(name, section);
        }
        for name in [
            ".text",
            ".rodata",
            ".data.rel.ro",
            ".rela.dyn",
            ".eh_frame_hdr",
            ".eh_frame",
        ] {
            if !sections.contains_key(name) {
                return Err(format!("no {name} section"));
            }
        }
        Ok(Elf {
            data,
            arch,
            sections,
        })
    }

    fn section(&self, name: &str) -> Result<Section, String> {
        self.sections
            .get(name)
            .copied()
            .ok_or_else(|| format!("no {name} section"))
    }

    /// The file offset of `len` bytes at virtual address `va`.
    fn offset_of(&self, va: u64, len: u64) -> Result<u64, String> {
        for section in self.sections.values() {
            if section.holds(va, len) {
                return add(section.off, va - section.addr);
            }
        }
        Err(format!("address {va:#x} is not in a section"))
    }

    /// Every function: `(start, size)` of each FDE named by `.eh_frame_hdr`'s table, by start.
    pub(crate) fn functions(&self) -> Result<Vec<(u64, u64)>, String> {
        let hdr = self.section(".eh_frame_hdr")?;
        let head = read_array::<4>(self.data, hdr.off)?;
        if head != [1, 0x1b, 0x03, 0x3b] {
            return Err(format!(
                ".eh_frame_hdr version/encodings {head:?} unsupported (1, 0x1b, 0x03, 0x3b expected)"
            ));
        }
        let count = u64::from(u32_at(self.data, hdr.off + 8)?);
        let mut functions = Vec::new();
        for index in 0..count {
            let at = add(hdr.off, 12 + 8 * index)?;
            let loc = i32_at(self.data, at)?;
            let fde = i32_at(self.data, at + 4)?;
            let start = add_signed(hdr.addr, i64::from(loc))?;
            let fva = add_signed(hdr.addr, i64::from(fde))?;
            let off = self.offset_of(fva, 16)?;
            if u32_at(self.data, off)? == u32::MAX {
                return Err("a 64-bit FDE is unsupported".to_owned());
            }
            let begin = i32_at(self.data, off + 8)?;
            let range = u64::from(u32_at(self.data, off + 12)?);
            if add_signed(add(fva, 8)?, i64::from(begin))? != start {
                return Err(format!(
                    "the FDE at {fva:#x} does not start at {start:#x} (pcrel sdata4 expected)"
                ));
            }
            functions.push((start, range));
        }
        functions.sort_unstable();
        Ok(functions)
    }

    /// Every panic Location: the distinct `(file, line)` pairs, and each record's address -> its pair.
    pub(crate) fn locations(&self) -> Result<PanicLocations, String> {
        let (ro, dr, rela) = (
            self.section(".rodata")?,
            self.section(".data.rel.ro")?,
            self.section(".rela.dyn")?,
        );
        let mut locs = Vec::new();
        let mut ids: HashMap<(String, u32), usize> = HashMap::new();
        let mut by_record = HashMap::new();
        let mut p = 0;
        while p + RELA <= rela.size {
            let at = add(rela.off, p)?;
            p += RELA;
            let offset = u64_at(self.data, at)?;
            let info = u64_at(self.data, at + 8)?;
            let addend = i64_at(self.data, at + 16)?;
            if info & 0xffff_ffff != self.arch.relative() {
                continue;
            }
            let Ok(target) = u64::try_from(addend) else {
                continue;
            };
            if target < ro.addr || target >= ro.addr.saturating_add(ro.size) {
                continue;
            }
            if offset < dr.addr || offset.saturating_add(24) > dr.addr.saturating_add(dr.size) {
                continue;
            }
            let record = add(dr.off, offset - dr.addr)?;
            let len = u64_at(self.data, record + 8)?;
            let line = u32_at(self.data, record + 16)?;
            if len <= 4 || len >= 300 {
                continue;
            }
            let start = add(ro.off, target - ro.addr)?;
            let Some(bytes) = usize::try_from(start).ok().and_then(|start| {
                let end = start.checked_add(usize::try_from(len).ok()?)?;
                self.data.get(start..end)
            }) else {
                continue;
            };
            let end = bytes.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
            let file = String::from_utf8_lossy(&bytes[..end]).into_owned();
            if !file.ends_with(".rs") {
                continue;
            }
            let id = *ids.entry((file.clone(), line)).or_insert_with(|| {
                locs.push((file, line));
                locs.len() - 1
            });
            by_record.insert(offset, id);
        }
        Ok((locs, by_record))
    }
}

// ---- the disassembly -----------------------------------------------------------------------------

/// One disassembly line: `<hex pc>: <op> <args>` (raw bytes not shown), else `None`.
pub(crate) fn parse_insn(line: &str) -> Option<(u64, &str, &str)> {
    let line = line.trim_start();
    let colon = line.find(':')?;
    let (pc, rest) = (&line[..colon], &line[colon + 1..]);
    if pc.is_empty() || !pc.bytes().all(is_lower_hex) {
        return None;
    }
    if !rest.starts_with(char::is_whitespace) {
        return None;
    }
    let rest = rest.trim_start();
    let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
    let (op, args) = rest.split_at(end);
    if op.is_empty() {
        return None;
    }
    let pc = u64::from_str_radix(pc, 16).ok()?;
    Some((pc, op, args.trim_start()))
}

fn is_lower_hex(b: u8) -> bool {
    b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
}

/// The leading `[0-9a-f]+` of `s` (after an optional `0x`), and what follows it.
fn hex_prefix(s: &str) -> Option<(u64, &str)> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    let end = s.bytes().position(|b| !is_lower_hex(b)).unwrap_or(s.len());
    if end == 0 {
        return None;
    }
    let value = u64::from_str_radix(&s[..end], 16).ok()?;
    Some((value, &s[end..]))
}

/// `hex_prefix` ending at a word boundary (a branch target: `4005d0 <...>`).
fn hex_word(s: &str) -> Option<u64> {
    let (value, rest) = hex_prefix(s)?;
    if rest
        .chars()
        .next()
        .is_some_and(|c| c.is_alphanumeric() || c == '_')
    {
        return None;
    }
    Some(value)
}

/// `x<digits>`.
fn xreg(s: &str) -> bool {
    s.strip_prefix('x')
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// What one instruction does that the attribution reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Insn<'a> {
    /// aarch64 `adrp xN, page`: register `xN` holds `page`.
    Page(&'a str, u64),
    /// aarch64 `add xD, xN, #0xoff`: `xN`'s page plus `off`, when `xN` holds one.
    AddPage(&'a str, u64),
    /// An address the instruction loads or branches to.
    Target(u64),
}

/// Reads what an instruction contributes: a page load, a page offset or a target address.
pub(crate) fn decode<'a>(arch: Arch, op: &str, args: &'a str) -> Option<Insn<'a>> {
    match arch {
        Arch::Aarch64 => {
            if op == "adrp" {
                let (reg, rest) = args.split_once(',')?;
                if !xreg(reg) {
                    return None;
                }
                let (page, _) = hex_prefix(rest.trim_start())?;
                return Some(Insn::Page(reg, page));
            }
            if op == "add" {
                let mut parts = args.splitn(3, ',');
                let (dst, src, imm) = (parts.next()?, parts.next()?, parts.next()?);
                let src = src.trim_start();
                if !xreg(dst) || !xreg(src) {
                    return None;
                }
                let (off, _) = hex_prefix(imm.trim_start().strip_prefix("#0x")?)?;
                return Some(Insn::AddPage(src, off));
            }
            if op == "bl" || op == "b" {
                return hex_word(args).map(Insn::Target);
            }
            None
        }
        Arch::X86_64 => {
            if let Some(rip) = args.find("(%rip)") {
                let after = rip + "(%rip)".len();
                for (hash, _) in args.rmatch_indices('#') {
                    if hash < after {
                        break;
                    }
                    if let Some((target, _)) = hex_prefix(args[hash + 1..].trim_start()) {
                        return Some(Insn::Target(target));
                    }
                }
                return None;
            }
            if matches!(op, "call" | "callq" | "jmp" | "jmpq") {
                return hex_word(args).map(Insn::Target);
            }
            None
        }
    }
}

/// The disassembly's facts per function: the Locations it loads (votes) and the functions that call it.
pub(crate) struct Walk<'f> {
    arch: Arch,
    functions: &'f [(u64, u64)],
    starts: HashMap<u64, usize>,
    records: &'f HashMap<u64, usize>,
    current: usize,
    pages: HashMap<String, u64>,
    pub(crate) votes: Vec<BTreeMap<usize, u32>>,
    pub(crate) callers: Vec<BTreeSet<usize>>,
}

impl<'f> Walk<'f> {
    pub(crate) fn new(
        arch: Arch,
        functions: &'f [(u64, u64)],
        records: &'f HashMap<u64, usize>,
    ) -> Self {
        let mut starts = HashMap::with_capacity(functions.len());
        for (index, &(start, _)) in functions.iter().enumerate() {
            starts.insert(start, index);
        }
        Walk {
            arch,
            functions,
            starts,
            records,
            current: 0,
            pages: HashMap::new(),
            votes: vec![BTreeMap::new(); functions.len()],
            callers: vec![BTreeSet::new(); functions.len()],
        }
    }

    /// Feeds one line of `objdump -d --no-show-raw-insn` output (in address order).
    pub(crate) fn line(&mut self, line: &str) {
        let Some((pc, op, args)) = parse_insn(line) else {
            return;
        };
        if self.functions.is_empty() {
            return;
        }
        while self.current + 1 < self.functions.len() {
            let (start, size) = self.functions[self.current];
            if pc < start.saturating_add(size) {
                break;
            }
            self.current += 1;
            self.pages.clear();
        }
        if pc < self.functions[self.current].0 {
            return;
        }
        let target = match decode(self.arch, op, args) {
            Some(Insn::Page(reg, page)) => {
                self.pages.insert(reg.to_owned(), page);
                return;
            }
            Some(Insn::AddPage(reg, off)) => match self.pages.get(reg) {
                Some(page) => page.wrapping_add(off),
                None => return,
            },
            Some(Insn::Target(target)) => target,
            None => return,
        };
        if let Some(&loc) = self.records.get(&target) {
            *self.votes[self.current].entry(loc).or_insert(0) += 1;
        } else if let Some(&callee) = self.starts.get(&target) {
            if callee != self.current {
                self.callers[callee].insert(self.current);
            }
        }
    }
}

// ---- attribution ---------------------------------------------------------------------------------

/// The crate a source path belongs to: `name` (crates.io registry), `git:repo[/subdir]` (a git
/// checkout), `bb:name` (first party), `std:name` (the standard library), else `?...`.
pub(crate) fn crate_of(path: &str) -> String {
    if let Some(name) = segment_after(path, "registry/src/").and_then(|rest| {
        let (index, rest) = rest.split_once('/')?;
        let (name, _) = rest.split_once('/')?;
        (!index.is_empty() && !name.is_empty()).then_some(name)
    }) {
        let bytes = name.as_bytes();
        let cut = (0..bytes.len())
            .find(|&i| bytes[i] == b'-' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit))
            .unwrap_or(bytes.len());
        return name[..cut].to_owned();
    }
    for (at, _) in path.match_indices("git/checkouts/") {
        let rest = &path[at + "git/checkouts/".len()..];
        let Some((dir, rest)) = rest.split_once('/') else {
            continue;
        };
        if dir.len() <= 17 || !dir.is_char_boundary(dir.len() - 17) {
            continue;
        }
        let (repo, hash) = dir.split_at(dir.len() - 17);
        if !hash.starts_with('-') || !hash[1..].bytes().all(is_lower_hex) {
            continue;
        }
        let Some((rev, rest)) = rest.split_once('/') else {
            continue;
        };
        if rev.is_empty() {
            continue;
        }
        let sub = rest.split_once('/').map(|(sub, _)| sub).filter(|sub| {
            !sub.is_empty() && sub.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
        });
        return match sub {
            Some(sub) if sub != "src" => format!("git:{repo}/{sub}"),
            _ => format!("git:{repo}"),
        };
    }
    if let Some(name) = first_party_crate(path) {
        return format!("bb:{name}");
    }
    for prefix in ["/rustc/", ""] {
        let rest = if prefix.is_empty() {
            Some(path)
        } else {
            path.strip_prefix(prefix).and_then(|rest| {
                let (hash, rest) = rest.split_once('/')?;
                (!hash.is_empty() && hash.bytes().all(is_lower_hex)).then_some(rest)
            })
        };
        if let Some((name, _)) = rest
            .and_then(|rest| rest.strip_prefix("library/"))
            .and_then(|rest| rest.split_once('/'))
        {
            if !name.is_empty() && name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
                return format!("std:{name}");
            }
        }
    }
    if path.starts_with("src/") {
        return "?src".to_owned();
    }
    format!("?{}", path.chars().take(40).collect::<String>())
}

/// What follows the first `needle` in `path`.
fn segment_after<'p>(path: &'p str, needle: &str) -> Option<&'p str> {
    path.find(needle).map(|at| &path[at + needle.len()..])
}

/// `name` when `path` holds `crates/<name>/` at its start or after a `/`, name `[a-z0-9_-]+`.
fn first_party_crate(path: &str) -> Option<&str> {
    for (at, _) in path.match_indices("crates/") {
        if at != 0 && !path[..at].ends_with('/') {
            continue;
        }
        let rest = &path[at + "crates/".len()..];
        let Some((name, _)) = rest.split_once('/') else {
            continue;
        };
        if !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        {
            return Some(name);
        }
    }
    None
}

/// A first-party source path: `crates/<anything>/` at the start or after a `/`.
fn is_first_party(path: &str) -> bool {
    path.match_indices("crates/").any(|(at, _)| {
        (at == 0 || path[..at].ends_with('/'))
            && path[at + "crates/".len()..]
                .split_once('/')
                .is_some_and(|(name, _)| !name.is_empty())
    })
}

/// `path::fn` for a first-party Location: the nearest `fn name` at or above the line in the source
/// tree under `src` (stable across edits that move lines); `path:line` when the file is not there.
pub(crate) fn family_key(
    src: &Path,
    path: &str,
    line: u32,
    cache: &mut HashMap<String, Vec<String>>,
) -> String {
    let path = path
        .match_indices("crates/")
        .find(|&(at, _)| {
            path[at + "crates/".len()..]
                .split_once('/')
                .is_some_and(|(name, _)| !name.is_empty())
        })
        .map_or(path, |(at, _)| &path[at..]);
    let lines = cache.entry(path.to_owned()).or_insert_with(|| {
        std::fs::read_to_string(src.join(path))
            .map(|text| text.lines().map(str::to_owned).collect())
            .unwrap_or_default()
    });
    let line_no = usize::try_from(line).unwrap_or(usize::MAX);
    if lines.is_empty() || line_no > lines.len() {
        return format!("{path}:{line}");
    }
    for source_line in lines[..line_no].iter().rev() {
        if let Some(name) = fn_name(source_line) {
            return format!("{path}::{name}");
        }
    }
    format!("{path}:{line}")
}

/// The name of the first `fn <name>` on a source line (`\bfn\s+([A-Za-z_][A-Za-z0-9_]*)`).
pub(crate) fn fn_name(line: &str) -> Option<&str> {
    for (at, _) in line.match_indices("fn") {
        let word_before = line[..at]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_alphanumeric() || c == '_');
        if word_before {
            continue;
        }
        let rest = &line[at + 2..];
        let trimmed = rest.trim_start();
        if trimmed.len() == rest.len() {
            continue;
        }
        let end = trimmed
            .char_indices()
            .find(|&(i, c)| !(c.is_ascii_alphabetic() || c == '_' || (i > 0 && c.is_ascii_digit())))
            .map_or(trimmed.len(), |(i, _)| i);
        if end > 0 {
            return Some(&trimmed[..end]);
        }
    }
    None
}

/// What the attribution reads: the functions, the Locations, and the disassembly's votes and callers.
pub(crate) struct Measured {
    pub(crate) arch: Arch,
    pub(crate) functions: Vec<(u64, u64)>,
    pub(crate) locs: Vec<(String, u32)>,
    pub(crate) votes: Vec<BTreeMap<usize, u32>>,
    pub(crate) callers: Vec<BTreeSet<usize>>,
}

/// The candidate with the most weight; ties go to the smallest name.
fn majority<'n>(weights: impl Iterator<Item = (&'n str, u32)>) -> Option<&'n str> {
    let mut best: Option<(&str, u32)> = None;
    for (name, weight) in weights {
        best = match best {
            Some((b, w)) if w > weight || (w == weight && b <= name) => Some((b, w)),
            _ => Some((name, weight)),
        };
    }
    best.map(|(name, _)| name)
}

impl Measured {
    /// Each function's crate (step 4), `None` when nothing names one.
    pub(crate) fn owners(&self) -> Vec<Option<String>> {
        let crate_of_loc: Vec<String> = self.locs.iter().map(|(file, _)| crate_of(file)).collect();
        let mut own: Vec<Option<String>> = vec![None; self.functions.len()];
        for (k, votes) in self.votes.iter().enumerate() {
            if votes.is_empty() {
                continue;
            }
            let mut by_crate: BTreeMap<&str, u32> = BTreeMap::new();
            for (&loc, &count) in votes {
                *by_crate.entry(crate_of_loc[loc].as_str()).or_insert(0) += count;
            }
            let any_not_std = by_crate.keys().any(|name| !name.starts_with("std:"));
            own[k] = majority(
                by_crate
                    .iter()
                    .filter(|(name, _)| !any_not_std || !name.starts_with("std:"))
                    .map(|(name, &count)| (*name, count)),
            )
            .map(str::to_owned);
        }
        for _round in 0..8 {
            let mut changed = false;
            for (k, callers) in self.callers.iter().enumerate() {
                if own[k]
                    .as_deref()
                    .is_some_and(|name| !name.starts_with("std:"))
                {
                    continue;
                }
                if callers.is_empty() {
                    continue;
                }
                let mut tally: BTreeMap<String, u32> = BTreeMap::new();
                for &caller in callers {
                    if let Some(name) = own[caller].as_deref() {
                        if !name.starts_with("std:") {
                            *tally.entry(name.to_owned()).or_insert(0) += 1;
                        }
                    }
                }
                let Some(best) =
                    majority(tally.iter().map(|(name, &count)| (name.as_str(), count)))
                else {
                    continue;
                };
                if own[k].as_deref() != Some(best) {
                    own[k] = Some(best.to_owned());
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        own
    }

    /// Bytes per crate.
    pub(crate) fn crates(&self) -> BTreeMap<String, u64> {
        let mut crates = BTreeMap::new();
        for (k, owner) in self.owners().into_iter().enumerate() {
            *crates
                .entry(owner.unwrap_or_else(|| "(none)".to_owned()))
                .or_insert(0) += self.functions[k].1;
        }
        crates
    }

    /// Bytes and copies per first-party family (step 5), keys read from the source tree at `src`.
    pub(crate) fn families(&self, src: &Path) -> BTreeMap<String, (u64, u64)> {
        let mut cache = HashMap::new();
        let mut families: BTreeMap<String, (u64, u64)> = BTreeMap::new();
        for (k, votes) in self.votes.iter().enumerate() {
            let mut best: Option<(usize, u32)> = None;
            for (&loc, &count) in votes {
                if !is_first_party(&self.locs[loc].0) {
                    continue;
                }
                // Most votes; ties go to the lowest Location id (BTreeMap order: the first seen wins).
                if best.is_none_or(|(_, top)| count > top) {
                    best = Some((loc, count));
                }
            }
            let Some((loc, _)) = best else {
                continue;
            };
            let (file, line) = &self.locs[loc];
            let entry = families
                .entry(family_key(src, file, *line, &mut cache))
                .or_insert((0, 0));
            entry.0 += self.functions[k].1;
            entry.1 += 1;
        }
        families
    }

    /// The size table: arch, total, crates of 64 KiB or more, the `keep` largest families.
    pub(crate) fn table(&self, src: &Path, keep: usize) -> String {
        let text: u64 = self.functions.iter().map(|&(_, size)| size).sum();
        let mut out = format!(
            "{HEADER}\n# kind\tname\tbytes\tcopies\narch\t{}\t0\t0\ntotal\ttext\t{text}\t{}\n",
            self.arch.name(),
            self.functions.len()
        );
        let mut crates: Vec<(String, u64)> = self.crates().into_iter().collect();
        crates.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        for (name, bytes) in crates {
            if bytes >= CRATE_ROW_MIN {
                out.push_str(&format!("crate\t{name}\t{bytes}\t0\n"));
            }
        }
        let mut families: Vec<(String, (u64, u64))> = self.families(src).into_iter().collect();
        families.sort_by(|a, b| b.1 .0.cmp(&a.1 .0).then_with(|| a.0.cmp(&b.0)));
        families.truncate(keep);
        for (name, (bytes, copies)) in families {
            out.push_str(&format!("family\t{name}\t{bytes}\t{copies}\n"));
        }
        out
    }
}

// ---- side effects: build, disassemble, write -----------------------------------------------------

/// The disassembler: `OBJDUMP`, else the active toolchain's `llvm-objdump` (rustup's LLVM component), else
/// `llvm-objdump` or `objdump` on PATH.
fn disassembler() -> Result<PathBuf, String> {
    if let Some(program) = std::env::var_os("OBJDUMP").filter(|t| !t.is_empty()) {
        return Ok(PathBuf::from(program));
    }
    if let Ok(output) = Command::new("rustc").args(["--print", "sysroot"]).output() {
        let sysroot = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        if output.status.success() && !sysroot.is_empty() {
            let rustlib = Path::new(&sysroot).join("lib/rustlib");
            if let Ok(entries) = std::fs::read_dir(&rustlib) {
                let mut found: Vec<PathBuf> = entries
                    .filter_map(Result::ok)
                    .map(|entry| entry.path().join("bin/llvm-objdump"))
                    .filter(|program| program.is_file())
                    .collect();
                found.sort();
                if let Some(program) = found.into_iter().next() {
                    return Ok(program);
                }
            }
        }
    }
    for program in ["llvm-objdump", "objdump"] {
        let works = Command::new(program)
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success());
        if works {
            return Ok(PathBuf::from(program));
        }
    }
    Err("no disassembler: set OBJDUMP, or install llvm-objdump (from LLVM or its rustup component) or binutils".to_owned())
}

/// Disassembles `binary` and walks every line.
fn disassemble(binary: &Path, walk: &mut Walk<'_>) -> Result<(), String> {
    let program = disassembler()?;
    let mut child = Command::new(&program)
        .args(["-d", "--no-show-raw-insn"])
        .arg(binary)
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|error| format!("{}: {error}", program.display()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| format!("{}: no stdout", program.display()))?;
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    loop {
        line.clear();
        let read = reader
            .read_line(&mut line)
            .map_err(|error| format!("{}: {error}", program.display()))?;
        if read == 0 {
            break;
        }
        walk.line(line.trim_end_matches(['\n', '\r']));
    }
    let status = child
        .wait()
        .map_err(|error| format!("{}: {error}", program.display()))?;
    if !status.success() {
        return Err(format!("{} failed: {status}", program.display()));
    }
    Ok(())
}

/// The size table of a release ELF, families keyed on the source tree at `src`.
fn measure(binary: &Path, src: &Path, written: &Path) -> Result<(u64, Table), String> {
    let data = std::fs::read(binary).map_err(|error| format!("{}: {error}", binary.display()))?;
    let bytes = data.len() as u64;
    let (arch, functions, locs, records) = {
        let elf = Elf::parse(&data).map_err(|error| format!("{}: {error}", binary.display()))?;
        if !matches!(u16_at(&data, 0x10)?, 2 | 3) {
            return Err(format!("{}: expected executable or PIE", binary.display()));
        }
        let functions = elf
            .functions()
            .map_err(|error| format!("{}: {error}", binary.display()))?;
        let (locs, records) = elf
            .locations()
            .map_err(|error| format!("{}: {error}", binary.display()))?;
        (elf.arch, functions, locs, records)
    };
    drop(data);
    let (votes, callers) = {
        let mut walk = Walk::new(arch, &functions, &records);
        disassemble(binary, &mut walk)?;
        (walk.votes, walk.callers)
    };
    let keep = env_number::<usize>("SIZE_FAMILIES")?.unwrap_or(60);
    let measured = Measured {
        arch,
        functions,
        locs,
        votes,
        callers,
    };
    let text = measured.table(src, keep);
    std::fs::write(written, &text).map_err(|error| format!("{}: {error}", written.display()))?;
    println!(
        "size: {} ({bytes} bytes) -> {}",
        binary.display(),
        written.display()
    );
    Ok((bytes, parse_table(&text, &written.display().to_string())?))
}

/// Both manifests produce a file named `busbar`. Never overwrite one with the other.
fn build(root: &Path, variant: &str, manifest: &str) -> Result<PathBuf, String> {
    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .filter(|dir| !dir.is_empty())
        .map_or_else(|| root.join("target"), |dir| root.join(dir))
        .join(variant);
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let status = Command::new(cargo)
        .current_dir(root)
        .args([
            "build",
            "--release",
            "--locked",
            "--manifest-path",
            manifest,
            "--bin",
            "busbar",
            "--target-dir",
        ])
        .arg(&target_dir)
        .status()
        .map_err(|error| format!("cargo build: {error}"))?;
    if !status.success() {
        return Err(format!("cargo build of {variant} busbar failed: {status}"));
    }
    Ok(target_dir.join("release").join("busbar"))
}

pub(crate) fn size_findings(lite: u64, default: u64) -> Vec<String> {
    let mut findings = Vec::new();
    for (name, bytes, mib) in [("lite", lite, 25), ("default", default, 40)] {
        let limit = mib * 1024 * 1024;
        if bytes > limit {
            findings.push(format!(
                "{name}: {bytes} bytes exceeds {mib} MiB ({limit} bytes)"
            ));
        }
    }
    findings
}

struct Args {
    baseline: Option<String>,
    binaries: Option<(String, String)>,
    out: String,
}

fn parse_args(args: &[String]) -> Result<Args, String> {
    let (mut baseline, mut binary, mut lite, mut out) = (None, None, None, None);
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let slot = match arg.as_str() {
            "--baseline" => &mut baseline,
            "--binary" => &mut binary,
            "--lite-binary" => &mut lite,
            "--out" => &mut out,
            _ => return Err(format!("unexpected argument `{arg}`; {USAGE}")),
        };
        if slot.is_some() {
            return Err(format!("duplicate {arg}; {USAGE}"));
        }
        *slot = Some(
            iter.next()
                .ok_or_else(|| format!("{arg} needs a value; {USAGE}"))?
                .clone(),
        );
    }
    Ok(Args {
        binaries: match (binary, lite) {
            (Some(default), Some(lite)) => Some((default, lite)),
            (None, None) if baseline.is_some() => None,
            _ => return Err(USAGE.to_owned()),
        },
        baseline,
        out: out.unwrap_or_else(|| "ci-reports/size".to_owned()),
    })
}

/// Compare the final file sizes independently of optional default-only attribution thresholds.
pub(crate) fn run(root: &Path, args: &[String]) -> Outcome {
    let args = parse_args(args)?;
    let baseline = args
        .baseline
        .map(|path| {
            let text = std::fs::read_to_string(root.join(&path))
                .map_err(|error| format!("{path}: {error}"))?;
            parse_table(&text, &path).map(|table| (path, table))
        })
        .transpose()?;
    let (binary, lite) = match args.binaries {
        Some((default, lite)) => (root.join(default), root.join(lite)),
        None => (
            build(root, "default", "dist/default/Cargo.toml")?,
            build(root, "lite", "crates/busbar/Cargo.toml")?,
        ),
    };
    let canonical = |path: &Path| {
        path.canonicalize()
            .map_err(|e| format!("{}: {e}", path.display()))
    };
    if canonical(&binary)? == canonical(&lite)? {
        return Err("size: --binary and --lite-binary must be distinct artifacts".to_owned());
    }
    let out = root.join(args.out);
    std::fs::create_dir_all(&out).map_err(|error| format!("{}: {error}", out.display()))?;
    let written = out.join("size-table.tsv");
    let (default_bytes, current) = measure(&binary, root, &written)?;
    let (lite_bytes, lite_table) = measure(&lite, root, &out.join("lite-size-table.tsv"))?;
    if current.arch != lite_table.arch {
        return Err("size: lite and default must target the same architecture".to_owned());
    }
    let mut findings = size_findings(lite_bytes, default_bytes);
    let Some((baseline, base)) = baseline else {
        return Ok(findings);
    };
    let verdict = compare(&base, &current, Tolerance::from_env()?)?;
    for line in &verdict.shrank {
        println!("{line}");
    }
    if !verdict.findings.is_empty() {
        println!(
            "size: {} row(s) grew: shrink the code or, if the growth is wanted, commit {} as {}",
            verdict.findings.len(),
            written.display(),
            baseline
        );
    } else if findings.is_empty() && !verdict.shrank.is_empty() {
        println!(
            "size: green; {} row(s) shrank: commit {} as {} to lock the gain in",
            verdict.shrank.len(),
            written.display(),
            baseline
        );
    }
    findings.extend(verdict.findings);
    Ok(findings)
}
