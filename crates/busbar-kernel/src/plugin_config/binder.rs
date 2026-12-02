// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! [`Binder`]: core's [`ConfigBinder`] (IF §12.7). Cold code: it runs once per instance load (boot, reload,
//! admin install, `--validate`), and the lookups the hot paths make (`secret`, `trust`, `dest`, `unix_path`)
//! take one read lock and index a vector.
//!
//! Handle order (the suites bind pointers in this order, T1 `FakeNeeds`): secrets are numbered from 1 in the
//! order of the declared D_SECRET_PATH pointers, a `*` pointer in ascending array index, then (`bind_any` only)
//! every other reference in document order; trust and dest handles likewise in their own declared order.
//!
//! Custody (Q24, DES-SECURE-JSON): the operator's bag is read into a [`SecureJson`] (all its text in one wiping
//! arena), each bound node's text is kept as a `SecureJson` of its own, a replaced node is wiped where it was,
//! a reference is parsed straight off the tree (`node_de.rs`) and the bound bag is written into a `SecureVec`.

use busbar_ports::binder::RefSource;
use busbar_ports::binder::{NetworkEndpoint, NetworkLease, NetworkPermit, ReachOrigin};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use busbar_contract::json::SchemaCheck;
use busbar_contract::secret_ref::{context, SecretRef, Sugars};
use busbar_contract::secure::{
    decode_json_string, push_json_string, Overflow, SecureJson, SecureJsonView, SecureVec,
};
use busbar_contract::spans::{self, MAX_JSON_DEPTH};

use super::node_de::{self, Node};
use super::{pem, pointer, BindError, BoxFut, ConfigBinder, DestDef, TrustAnchor};

/// The most secret plus trust handles one instance binds (IF §12.7 C-REF-PATH); it also bounds the instance's
/// scrub set (§12.16). More is [`BindError::TooMany`].
pub const MAX_BINDINGS: usize = 1_024;
/// host_disk.rs `MAX_KEEP`: the most rotated files a file-sink destination keeps.
const MAX_KEEP: u32 = crate::host_disk::MAX_KEEP;
const DEFAULT_ROTATE_MB: u64 = 64;
const DEFAULT_KEEP: u32 = 9;
const SECRET: &str = "$secret";
const TRUST: &str = "$trust";
const DEST: &str = "$dest";

/// A generation's complete config binder; every instance opened in that generation binds through it.
pub struct Binder {
    sugars: Arc<Sugars>,
    schemas: HashMap<Arc<str>, Option<SchemaCheck>>,
    instances: RwLock<HashMap<u64, Arc<Entry>>>,
}

/// One instance's bindings (the frozen [`super::Bindings`] fields, trust shared as `Arc`) and the operator's
/// original text of each, for `unbind_refs`. Each text is a [`SecureJson`]: wiped when the last holder lets the
/// entry go (Q24).
struct Entry {
    network_lease: NetworkLease,
    network: OnceLock<Box<[NetworkEndpoint]>>,
    /// The instance's operator-written `private_reach` origins ([`ConfigBinder::lift_network`]), set once.
    reach: OnceLock<Box<[ReachOrigin]>>,
    secrets: Vec<SecretRef>,
    secret_text: Vec<SecureJson>,
    trust: Vec<Arc<TrustAnchor>>,
    trust_text: Vec<SecureJson>,
    dests: Vec<Arc<DestDef>>,
    dest_text: Vec<SecureJson>,
    refs: Vec<RefEntry>,
    /// The D_REF_PATH patterns of the describe the instance was bound under.
    ref_paths: Vec<Box<str>>,
}

/// One `Bindings.refs` entry.
struct RefEntry {
    pointer: Box<str>,
    reference: SecretRef,
    text: SecureJson,
    /// SHA-256 of the value `resolve_refs` wrote (the value itself is never kept here).
    resolved: Mutex<Option<[u8; 32]>>,
}

impl Binder {
    #[must_use]
    pub fn new(sugars: Arc<Sugars>, schemas: Vec<(Arc<str>, Box<str>)>) -> Self {
        let schemas = schemas
            .into_iter()
            .map(|(name, schema)| (name, SchemaCheck::new(schema.as_bytes()).ok()))
            .collect();
        Self {
            sugars,
            schemas,
            instances: RwLock::new(HashMap::new()),
        }
    }

    fn entry(&self, instance: u64) -> Option<Arc<Entry>> {
        self.instances
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&instance)
            .cloned()
    }

    fn bind_mode(
        &self,
        instance: u64,
        config: &[u8],
        paths: Paths<'_>,
        any: bool,
    ) -> Result<SecureVec, BindError> {
        let sugars = Arc::clone(&self.sugars);
        // Q24: the operator's text (a password inside a URL, a 1.x literal) is in this tree's wiping arena, read
        // without a reader scratch; a node replaced below is wiped where it was.
        let mut doc = SecureJson::parse(config)
            .map_err(|_| BindError::NotAReference { pointer: "".into() })?;

        let secret_at = concrete(doc.view(), paths.secret);
        let trust_at = concrete(doc.view(), paths.trust);
        let dest_at = concrete(doc.view(), paths.dest);
        let ref_at = concrete(doc.view(), paths.reference);

        // Stray references and markers, on the operator's text, outside every declared position. In
        // `bind_any` a reference there is bound instead (collected in document order).
        let mut declared: Vec<&str> = Vec::new();
        for at in secret_at
            .iter()
            .chain(&trust_at)
            .chain(&dest_at)
            .chain(&ref_at)
        {
            declared.push(at.as_str());
        }
        let mut anywhere = Vec::new();
        let mut at = String::new();
        scan(doc.view(), &mut at, &declared, &sugars, any, &mut anywhere)?;

        let mut entry = Entry {
            network_lease: NetworkLease::new(instance),
            network: OnceLock::new(),
            reach: OnceLock::new(),
            secrets: Vec::new(),
            secret_text: Vec::new(),
            trust: Vec::new(),
            trust_text: Vec::new(),
            dests: Vec::new(),
            dest_text: Vec::new(),
            refs: Vec::new(),
            ref_paths: paths.reference.iter().map(|p| Box::from(*p)).collect(),
        };

        for at in &secret_at {
            let Some(node) = doc.pointer(at) else {
                continue;
            };
            // Round 31: a 1.x literal at a declared secret position, for CORE_CFG(LIFT).
            if node.is_null() || (any && node.is_string()) {
                continue;
            }
            let reference =
                parse_reference(node, &sugars).ok_or_else(|| BindError::NotAReference {
                    pointer: at.as_str().into(),
                })?;
            self.check_ref_schema(at, node, &reference, &sugars)?;
            let text = node.subtree().map_err(|_| too_large())?;
            let handle = push_secret(&mut entry, reference, text)?;
            replace(&mut doc, at, SECRET, handle)?;
        }
        for at in &anywhere {
            let Some(node) = doc.pointer(at) else {
                continue;
            };
            let Some(reference) = parse_reference(node, &sugars) else {
                continue;
            };
            self.check_ref_schema(at, node, &reference, &sugars)?;
            let text = node.subtree().map_err(|_| too_large())?;
            let handle = push_secret(&mut entry, reference, text)?;
            replace(&mut doc, at, SECRET, handle)?;
        }
        // The bind's one clock reading, taken only when a trust path is present: every anchor is judged in force now.
        let now = (!trust_at.is_empty()).then(std::time::SystemTime::now);
        for at in &trust_at {
            let Some(node) = doc.pointer(at) else {
                continue;
            };
            if node.is_null() {
                continue;
            }
            let anchor = node
                .as_text()
                .zip(now)
                .and_then(|(text, now)| pem::trust_anchor(text.expose(), now).ok())
                .ok_or_else(|| BindError::BadPem {
                    pointer: at.as_str().into(),
                })?;
            entry
                .trust_text
                .push(node.subtree().map_err(|_| too_large())?);
            entry.trust.push(Arc::new(anchor));
            if entry.secrets.len() + entry.trust.len() > MAX_BINDINGS {
                return Err(BindError::TooMany);
            }
            let handle = entry.trust.len();
            replace(&mut doc, at, TRUST, handle)?;
        }
        for at in &ref_at {
            let Some(node) = doc.pointer(at) else {
                continue;
            };
            if node.is_null() || node.is_string() {
                continue;
            }
            let reference =
                parse_reference(node, &sugars).ok_or_else(|| BindError::NotAReference {
                    pointer: at.as_str().into(),
                })?;
            self.check_ref_schema(at, node, &reference, &sugars)?;
            entry.refs.push(RefEntry {
                pointer: at.as_str().into(),
                reference,
                text: node.subtree().map_err(|_| too_large())?,
                resolved: Mutex::new(None),
            });
        }
        // Last: a dest at `""` is the whole bag.
        for at in &dest_at {
            let Some(node) = doc.pointer(at) else {
                continue;
            };
            if node.is_null() {
                continue;
            }
            // Its handle is the next one: the key an append names it by is written once, here.
            let dest = dest_def(node, entry.dests.len() + 1).ok_or_else(|| BindError::BadDest {
                pointer: at.as_str().into(),
            })?;
            entry
                .dest_text
                .push(node.subtree().map_err(|_| too_large())?);
            entry.dests.push(Arc::new(dest));
            if entry.dests.len() > usize::from(u16::MAX) {
                return Err(BindError::TooMany);
            }
            let handle = entry.dests.len();
            replace(&mut doc, at, DEST, handle)?;
        }

        // Encoded straight into custody (growth moves into a new block and wipes the old one), in the bytes the
        // plugin has always received: members in key order, numbers spelled as binary64 read them.
        let mut bound =
            SecureVec::with_capacity(config.len().saturating_add(16)).map_err(|_| too_large())?;
        doc.write_with_numbers(&mut bound, &mut spell_number)
            .map_err(|_| too_large())?;
        drop(doc);
        let mut instances = self
            .instances
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if instances.contains_key(&instance) {
            return Err(BindError::BadNetwork);
        }
        instances.insert(instance, Arc::new(entry));
        Ok(bound)
    }

    /// Round 8: a Source reference's `settings` against the D_REF_SCHEMA of the secret instance it routes to.
    /// A template reference routes to its fill source and carries no settings of its own. The settings are
    /// written from the tree into custody for the check; no tree copy is made.
    fn check_ref_schema(
        &self,
        at: &str,
        node: SecureJsonView<'_>,
        reference: &SecretRef,
        sugars: &Sugars,
    ) -> Result<(), BindError> {
        if !matches!(reference, SecretRef::Source(_)) || !node.is_object() {
            return Ok(());
        }
        let mut settings = SecureVec::new();
        let (key, written, names) =
            if let Some(module) = node.get("module").and_then(|m| m.as_text()) {
                let written = match node.get("settings") {
                    Some(given) => given.write_into(&mut settings),
                    None => settings.extend(b"{}"),
                };
                (module.expose(), written, None)
            } else if let Some((word, value)) = node.members().next().filter(|_| node.len() == 1) {
                let Some(sugar) = sugars.get(word.expose()) else {
                    return Ok(());
                };
                let written = sugar_settings(&mut settings, &sugar.setting, value);
                (word.expose(), written, Some(sugar.names.as_str()))
            } else {
                return Ok(());
            };
        let Some(check) = self.schemas.get(key) else {
            return Ok(());
        };
        let valid = match check {
            Some(check) => written.is_ok() && check.is_valid(&settings),
            None => false,
        };
        drop(settings);
        if valid {
            return Ok(());
        }
        let mut text = String::new();
        {
            use std::fmt::Write as _;
            let _ = write!(
                text,
                "the secret reference at {} does not match the reference settings secret instance '{}' accepts",
                display_pointer(at),
                key
            );
            if let Some(names) = names {
                let _ = write!(text, " (the value names {names})");
            }
        }
        Err(BindError::BadReference {
            pointer: at.into(),
            text: text.into(),
        })
    }
}

/// A shorthand's settings, `{"<setting>": <value>}`, written into `out`.
fn sugar_settings(
    out: &mut SecureVec,
    setting: &str,
    value: SecureJsonView<'_>,
) -> Result<(), Overflow> {
    out.extend(b"{")?;
    push_json_string(out, setting)?;
    out.extend(b":")?;
    value.write_into(out)?;
    out.extend(b"}")
}

/// The four declared path sets of one bind.
#[derive(Clone, Copy)]
struct Paths<'a> {
    secret: &'a [&'a str],
    trust: &'a [&'a str],
    dest: &'a [&'a str],
    reference: &'a [&'a str],
}

fn concrete(doc: SecureJsonView<'_>, patterns: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for p in patterns {
        let mark = out.len();
        pointer::expand(doc, p, &mut out);
        // A pattern repeated in the describe binds its node once.
        let mut i = mark;
        while i < out.len() {
            if out[..mark].contains(&out[i]) {
                out.remove(i);
            } else {
                i += 1;
            }
        }
    }
    out
}

fn display_pointer(at: &str) -> &str {
    if at.is_empty() {
        "the top of the config"
    } else {
        at
    }
}

/// The bag or a bound node's text does not fit in custody.
fn too_large() -> BindError {
    BindError::NotAReference { pointer: "".into() }
}

/// A node as a reference under the installed shorthand table; None = it is not one. Read off the tree itself
/// (`node_de.rs`): no reader, no copy of the node's text, no scratch left unwiped (#31).
fn parse_reference(node: SecureJsonView<'_>, sugars: &Sugars) -> Option<SecretRef> {
    context::deserialize::<SecretRef, _>(Node(node), sugars).ok()
}

/// Whether an object node reads as a reference: a canonical `{module, settings?}`, a `{template: ..}`, or a
/// declared shorthand `{<word>: X}`.
fn is_reference_object(node: SecureJsonView<'_>, sugars: &Sugars) -> bool {
    let candidate = node.get("module").is_some()
        || node.get("template").is_some()
        || (node.len() == 1
            && node
                .members()
                .next()
                .is_some_and(|(word, _)| sugars.get(word.expose()).is_some()));
    candidate && parse_reference(node, sugars).is_some()
}

fn is_marker(node: SecureJsonView<'_>) -> bool {
    node.get(SECRET).is_some() || node.get(TRUST).is_some() || node.get(DEST).is_some()
}

/// Provider projections have no secret positions. Reuse the binder's reference/marker scan.
pub(crate) fn check_projection(node: SecureJsonView<'_>, sugars: &Sugars) -> Result<(), BindError> {
    scan(
        node,
        &mut String::new(),
        &[],
        sugars,
        false,
        &mut Vec::new(),
    )
}

fn scan(
    node: SecureJsonView<'_>,
    at: &mut String,
    declared: &[&str],
    sugars: &Sugars,
    any: bool,
    anywhere: &mut Vec<String>,
) -> Result<(), BindError> {
    if declared.iter().any(|d| pointer::within(d, at)) {
        return Ok(());
    }
    let mark = at.len();
    if node.is_object() {
        if is_marker(node) {
            return Err(BindError::StraySecret {
                pointer: at.as_str().into(),
            });
        }
        if is_reference_object(node, sugars) {
            if any {
                anywhere.push(at.clone());
                return Ok(());
            }
            return Err(BindError::StraySecret {
                pointer: at.as_str().into(),
            });
        }
        for (key, child) in node.members() {
            at.push('/');
            pointer::escape_into(at, key.expose());
            scan(child, at, declared, sugars, any, anywhere)?;
            at.truncate(mark);
        }
    } else if node.is_array() {
        for (i, child) in node.items().enumerate() {
            use std::fmt::Write as _;
            let _ = write!(at, "/{i}");
            scan(child, at, declared, sugars, any, anywhere)?;
            at.truncate(mark);
        }
    }
    Ok(())
}

fn push_secret(
    entry: &mut Entry,
    reference: SecretRef,
    text: SecureJson,
) -> Result<usize, BindError> {
    entry.secrets.push(reference);
    entry.secret_text.push(text);
    if entry.secrets.len() + entry.trust.len() > MAX_BINDINGS {
        return Err(BindError::TooMany);
    }
    Ok(entry.secrets.len())
}

/// `{"<key>": handle}`, the marker a bound node is replaced by.
fn marker(key: &str, handle: usize) -> Result<SecureJson, BindError> {
    let mut text = String::new();
    {
        use std::fmt::Write as _;
        let _ = write!(text, "{{\"{key}\":{handle}}}");
    }
    SecureJson::parse(text.as_bytes()).map_err(|_| too_large())
}

/// The node at `at` replaced by its marker; the operator's text it held is wiped where it was.
fn replace(doc: &mut SecureJson, at: &str, key: &str, handle: usize) -> Result<(), BindError> {
    let marker = marker(key, handle)?;
    if let Some(mut slot) = doc.pointer_mut(at) {
        slot.set(marker.view()).map_err(|_| too_large())?;
    }
    Ok(())
}

/// A number of the bound bag, spelled as the plugin has always received it (the bag was read in binary64 and
/// written by serde_json): an integer that fits `u64` or `i64` in decimal, anything else as the binary64 value's
/// shortest spelling.
fn spell_number(lexeme: &str, out: &mut SecureVec) -> Result<(), Overflow> {
    use std::io::Write as _;
    let integer = node_de::is_integer(lexeme);
    let written = if let Some(n) = integer.then(|| lexeme.parse::<u64>().ok()).flatten() {
        write!(out, "{n}")
    } else if let Some(n) = integer.then(|| lexeme.parse::<i64>().ok()).flatten() {
        write!(out, "{n}")
    } else {
        let value = lexeme.parse::<f64>().map_err(|_| Overflow)?;
        let number = serde_json::Number::from_f64(value).ok_or(Overflow)?;
        write!(out, "{number}")
    };
    written.map_err(|_| Overflow)
}

/// The marker word a key is, if it is one.
fn marker_word(key: &str) -> Option<&'static str> {
    match key {
        SECRET => Some(SECRET),
        TRUST => Some(TRUST),
        DEST => Some(DEST),
        _ => None,
    }
}

/// `{"$secret": n}` (or `$trust`/`$dest`) as the binder writes it, read off the located object: one key (a
/// repeated key counts once, the last value read, as a last-wins reader does), a non-negative integer written
/// in digits. `Some(None)` = the object names a marker word but is not a marker; `None` = it names none.
fn read_marker(b: &[u8], obj: &spans::Object) -> Option<Option<(&'static str, usize)>> {
    let first = obj.members.iter().find_map(|m| marker_word(&m.key))?;
    if obj.members.iter().any(|m| m.key != first) {
        return Some(None);
    }
    let value = obj
        .last(first)
        .and_then(|m| b.get(m.value_start..m.value_end));
    let n = value
        .filter(|v| is_json_number(v) && v.iter().all(u8::is_ascii_digit))
        .and_then(|v| std::str::from_utf8(v).ok())
        .and_then(|v| v.parse::<u64>().ok())
        .and_then(|n| usize::try_from(n).ok());
    Some(n.map(|n| (first, n)))
}

/// Round 7: `{path, rotate_mb?, keep?}`; `path` passes today's destination admission (a non-empty path with no
/// NUL and no `..` segment) and `keep` ≤ `MAX_KEEP`.
fn dest_def(node: SecureJsonView<'_>, handle: usize) -> Option<DestDef> {
    if !node.is_object() {
        return None;
    }
    if node
        .members()
        .any(|(k, _)| !matches!(k.expose(), "path" | "rotate_mb" | "keep"))
    {
        return None;
    }
    let path = node.get("path")?.as_text()?.expose();
    if path.trim().is_empty() || path.contains('\0') || path.split('/').any(|seg| seg == "..") {
        return None;
    }
    let rotate_mb = match node.get("rotate_mb") {
        None => DEFAULT_ROTATE_MB,
        Some(v) => v.as_u64()?,
    };
    let keep = match node.get("keep") {
        None => DEFAULT_KEEP,
        Some(v) => u32::try_from(v.as_u64()?).ok()?,
    };
    if keep > MAX_KEEP {
        return None;
    }
    Some(DestDef {
        key: handle.to_string().into(),
        path: path.into(),
        rotate_mb,
        keep,
    })
}

/// A refusal at `at`.
fn not_a_reference(at: &str) -> BindError {
    BindError::NotAReference { pointer: at.into() }
}

/// `v` is one JSON number as the grammar spells it: `-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?`.
fn is_json_number(v: &[u8]) -> bool {
    let digits = |from: usize| {
        v.iter()
            .skip(from)
            .take_while(|c| c.is_ascii_digit())
            .count()
    };
    let mut i = usize::from(v.first() == Some(&b'-'));
    match v.get(i) {
        Some(b'0') => i += 1,
        Some(b'1'..=b'9') => i += digits(i),
        _ => return false,
    }
    if v.get(i) == Some(&b'.') {
        let n = digits(i + 1);
        if n == 0 {
            return false;
        }
        i += 1 + n;
    }
    if matches!(v.get(i), Some(b'e' | b'E')) {
        i += 1;
        if matches!(v.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        let n = digits(i);
        if n == 0 {
            return false;
        }
        i += n;
    }
    i == v.len()
}

/// The JSON whitespace at `i` skipped.
fn past_ws(b: &[u8], mut i: usize) -> usize {
    while matches!(b.get(i), Some(b' ' | b'\t' | b'\n' | b'\r')) {
        i += 1;
    }
    i
}

/// One stored text (an operator reference, PEM or dest object; never a resolved value) written into `out`,
/// as the operator wrote it (numbers by their lexemes).
fn write_text(out: &mut SecureVec, text: &SecureJson, at: &str) -> Result<(), BindError> {
    text.view().write_into(out).map_err(|_| not_a_reference(at))
}

/// UNBIND ON THE BYTES (#436): the bag a plugin settled carries resolved plaintext at its D_REF_PATH positions,
/// so it is never read into a tree, whose strings would be freed unwiped. The walk copies the bag's own spans
/// into `out` (wiped custody, grown by copy-and-wipe), writes each marker's and each matched value's original
/// text in its place, and decodes a string only into `scratch` (custody, wiped after each string) to digest it.
struct Restore<'a> {
    b: &'a [u8],
    entry: &'a Entry,
    out: SecureVec,
    scratch: SecureVec,
    at: String,
}

impl<'a> Restore<'a> {
    /// The value at `i` (whitespace before it allowed), restored into `out`; returns one past its end.
    fn value(&mut self, i: usize, depth: usize) -> Result<usize, BindError> {
        if depth > MAX_JSON_DEPTH {
            return Err(not_a_reference(&self.at));
        }
        let i = past_ws(self.b, i);
        match self.b.get(i) {
            Some(b'{') => self.object(i, depth),
            Some(b'[') => self.array(i, depth),
            Some(b'"') => self.string(i),
            Some(_) => {
                let end = spans::value_end(self.b, i).ok_or_else(|| not_a_reference(&self.at))?;
                let raw = &self.b[i..end];
                if !(matches!(raw, b"true" | b"false" | b"null") || is_json_number(raw)) {
                    return Err(not_a_reference(&self.at));
                }
                self.out.extend_from_slice(raw);
                Ok(end)
            }
            None => Err(not_a_reference(&self.at)),
        }
    }

    fn object(&mut self, i: usize, depth: usize) -> Result<usize, BindError> {
        let obj = spans::members(self.b, i).ok_or_else(|| not_a_reference(&self.at))?;
        match read_marker(self.b, &obj) {
            Some(Some((key, n))) => {
                let entry = self.entry;
                let texts = match key {
                    SECRET => &entry.secret_text,
                    TRUST => &entry.trust_text,
                    _ => &entry.dest_text,
                };
                let text = n
                    .checked_sub(1)
                    .and_then(|i| texts.get(i))
                    .ok_or_else(|| not_a_reference(&self.at))?;
                write_text(&mut self.out, text, &self.at)?;
                return Ok(obj.close + 1);
            }
            Some(None) => return Err(not_a_reference(&self.at)),
            None => {}
        }
        let mark = self.at.len();
        self.out.extend_from_slice(b"{");
        for (n, m) in obj.members.iter().enumerate() {
            if n > 0 {
                self.out.extend_from_slice(b",");
            }
            let key_end =
                spans::string_end(self.b, m.key_start).ok_or_else(|| not_a_reference(&self.at))?;
            self.out.extend_from_slice(&self.b[m.key_start..key_end]);
            self.out.extend_from_slice(b":");
            self.at.push('/');
            pointer::escape_into(&mut self.at, &m.key);
            let end = self.value(m.value_start, depth + 1)?;
            if end != m.value_end {
                return Err(not_a_reference(&self.at));
            }
            self.at.truncate(mark);
        }
        self.out.extend_from_slice(b"}");
        Ok(obj.close + 1)
    }

    fn array(&mut self, open: usize, depth: usize) -> Result<usize, BindError> {
        let mark = self.at.len();
        self.out.extend_from_slice(b"[");
        let mut i = past_ws(self.b, open + 1);
        if self.b.get(i) == Some(&b']') {
            self.out.extend_from_slice(b"]");
            return Ok(i + 1);
        }
        let mut n = 0usize;
        loop {
            if n > 0 {
                self.out.extend_from_slice(b",");
            }
            {
                use std::fmt::Write as _;
                let _ = write!(self.at, "/{n}");
            }
            let end = self.value(i, depth + 1)?;
            self.at.truncate(mark);
            i = past_ws(self.b, end);
            match self.b.get(i) {
                Some(b',') => i += 1,
                Some(b']') => break,
                _ => return Err(not_a_reference(&self.at)),
            }
            n += 1;
        }
        self.out.extend_from_slice(b"]");
        Ok(i + 1)
    }

    /// A string: kept as written, unless it is a resolved D_REF_PATH value, which goes back to its reference
    /// text (at its recorded pointer, or at any D_REF_PATH pointer of the describe). A resolved value anywhere
    /// else is never written back.
    fn string(&mut self, i: usize) -> Result<usize, BindError> {
        let end = spans::string_end(self.b, i).ok_or_else(|| not_a_reference(&self.at))?;
        let raw = &self.b[i..end];
        self.scratch.clear();
        decode_json_string(raw, &mut self.scratch).ok_or_else(|| not_a_reference(&self.at))?;
        let chosen = if self.entry.refs.is_empty() {
            None
        } else {
            self.resolved_here()?
        };
        self.scratch.clear();
        match chosen {
            Some(r) => write_text(&mut self.out, &r.text, &self.at)?,
            None => self.out.extend_from_slice(raw),
        }
        Ok(end)
    }

    /// The reference the decoded string in `scratch` goes back to, if it is a resolved value.
    fn resolved_here(&self) -> Result<Option<&'a RefEntry>, BindError> {
        let entry: &'a Entry = self.entry;
        let digest = busbar_contract::crypto::sha256(self.scratch.as_slice());
        let mut equal = entry.refs.iter().filter(|r| {
            *r.resolved
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                == Some(digest)
        });
        let Some(first) = equal.next() else {
            return Ok(None);
        };
        let at = self.at.as_str();
        let here = std::iter::once(first)
            .chain(equal)
            .find(|r| &*r.pointer == at);
        let movable = entry.ref_paths.iter().any(|p| pointer::matches(p, at));
        match (here, movable) {
            (Some(r), _) => Ok(Some(r)),
            (None, true) => Ok(Some(first)),
            (None, false) => Err(not_a_reference(at)),
        }
    }
}

/// Every marker back to its original text, and every resolved D_REF_PATH value back to its reference, on the
/// bytes ([`Restore`]).
fn restore(bound: &[u8], entry: &Entry) -> Result<SecureVec, BindError> {
    std::str::from_utf8(bound).map_err(|_| not_a_reference(""))?;
    let mut walk = Restore {
        b: bound,
        entry,
        out: SecureVec::new(),
        scratch: SecureVec::new(),
        at: String::new(),
    };
    let end = walk.value(0, 0)?;
    if past_ws(bound, end) != bound.len() {
        return Err(not_a_reference(""));
    }
    Ok(walk.out)
}

impl ConfigBinder for Binder {
    fn freeze_network(
        &self,
        instance: u64,
        endpoints: &[NetworkEndpoint],
    ) -> Result<(), BindError> {
        let bad = || BindError::BadNetwork;
        let entry = self.entry(instance).ok_or_else(bad)?;
        if endpoints.len() > busbar_plugin_sdk::plugin::ENDPOINTS_MAX {
            return Err(BindError::TooMany);
        }
        let frozen = NetworkEndpoint::canonical_set(endpoints).ok_or_else(bad)?;
        entry.network.set(frozen).map_err(|_| bad())
    }

    fn lift_network(&self, instance: u64, origins: &[ReachOrigin]) -> Result<(), BindError> {
        let bad = || BindError::BadNetwork;
        let entry = self.entry(instance).ok_or_else(bad)?;
        // Only after the freeze, and only to an origin the frozen check declares: the loader refuses an
        // undeclared entry with its words first; this holds the rule wherever the binder is driven from.
        let frozen = entry.network.get().ok_or_else(bad)?;
        let declared = |origin: &ReachOrigin| {
            frozen
                .iter()
                .filter_map(ReachOrigin::of_endpoint)
                .any(|declared| origin.covers(&declared))
        };
        if !origins.iter().all(declared) {
            return Err(bad());
        }
        entry.reach.set(origins.into()).map_err(|_| bad())
    }

    fn admit_network(&self, instance: u64, endpoint: &NetworkEndpoint) -> Option<NetworkPermit> {
        use busbar_plugin_sdk::need::egress;
        let entry = self.entry(instance)?;
        if !entry.network_lease.live() {
            return None;
        }
        let frozen = entry.network.get()?;
        let canonical = NetworkEndpoint::new(endpoint.op, endpoint.flags, &endpoint.dest)?;
        let class = canonical.flags >> 16;
        // H-OUTBOUND-AUTHZ §3.10: the operator's `private_reach` names this origin (exact authority and secure flag, or the loopback any-port form).
        let lifted = entry.reach.get().is_some_and(|reach| {
            ReachOrigin::of_endpoint(&canonical)
                .is_some_and(|origin| reach.iter().any(|granted| granted.covers(&origin)))
        });
        if matches!(
            class,
            egress::OPERATOR_INFRASTRUCTURE | egress::LOOPBACK_ALLOWED
        ) {
            let (index, checked) = frozen.iter().enumerate().find(|(_, e)| **e == canonical)?;
            Some(NetworkPermit {
                lease: entry.network_lease.clone(),
                instance,
                registration: u32::try_from(index + 1).ok()?,
                endpoint: checked.clone(),
                lifted,
            })
        } else {
            Some(NetworkPermit {
                lease: entry.network_lease.clone(),
                instance,
                registration: 0,
                endpoint: canonical,
                lifted,
            })
        }
    }
    fn bind(
        &self,
        instance: u64,
        config: &[u8],
        secret_paths: &[&str],
        trust_paths: &[&str],
        dest_paths: &[&str],
        ref_paths: &[&str],
    ) -> Result<SecureVec, BindError> {
        let paths = Paths {
            secret: secret_paths,
            trust: trust_paths,
            dest: dest_paths,
            reference: ref_paths,
        };
        self.bind_mode(instance, config, paths, false)
    }

    fn resolve_refs<'a>(
        &'a self,
        instance: u64,
        slot: u32,
        bound: SecureVec,
        source: &'a dyn RefSource,
    ) -> BoxFut<'a, Result<SecureVec, BindError>> {
        Box::pin(async move {
            // `bound` is custody already: the bag holds the operator's text, so it is wiped on every path out.
            let Some(entry) = self.entry(instance).filter(|e| !e.refs.is_empty()) else {
                return Ok(bound);
            };
            // RESOLVE INTO CUSTODY (#436): `bound` holds references only, so it is located, never copied into a
            // tree; each resolved value is escaped straight into wiped custody (no encoder stages it) and the
            // answer is spliced together in custody.
            crate::json::parse::<serde::de::IgnoredAny>(&bound).map_err(|_| not_a_reference(""))?;
            let mut values: Vec<(spans::Span, SecureVec)> = Vec::with_capacity(entry.refs.len());
            for (binding, r) in entry.refs.iter().enumerate() {
                let refused = |why: &str| {
                    let mut text = String::new();
                    {
                        use std::fmt::Write as _;
                        let _ = write!(
                            text,
                            "the secret reference at {} {why}",
                            display_pointer(&r.pointer)
                        );
                    }
                    BindError::BadReference {
                        pointer: r.pointer.clone(),
                        text: text.into(),
                    }
                };
                let binding = u32::try_from(binding).map_err(|_| BindError::TooMany)?;
                let Some(value) = source.resolve(instance, slot, binding, &r.reference).await
                else {
                    return Err(refused("could not be resolved"));
                };
                let Ok(text) = std::str::from_utf8(value.as_slice()) else {
                    return Err(refused("resolved to a value that is not UTF-8 text"));
                };
                *r.resolved
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                    Some(busbar_contract::crypto::sha256(text.as_bytes()));
                if let spans::Resolved::Found(span) = spans::resolve_pointer(&bound, &r.pointer) {
                    let mut escaped = SecureVec::new();
                    push_json_string(&mut escaped, text)
                        .map_err(|_| not_a_reference(&r.pointer))?;
                    values.push((span, escaped));
                }
            }
            values.sort_by_key(|(span, _)| span.start);
            let mut out = SecureVec::new();
            let mut at = 0;
            for (span, escaped) in &values {
                let before = bound
                    .get(at..span.start)
                    .ok_or_else(|| not_a_reference(""))?;
                out.extend(before).map_err(|_| not_a_reference(""))?;
                out.extend(escaped).map_err(|_| not_a_reference(""))?;
                at = span.end;
            }
            out.extend(bound.get(at..).unwrap_or_default())
                .map_err(|_| not_a_reference(""))?;
            Ok(out)
        })
    }

    fn unbind(&self, instance: u64) {
        if let Some(entry) = self
            .instances
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&instance)
        {
            entry.network_lease.retire();
        }
    }

    fn committed(&self, instance: u64) -> Option<Vec<[u8; 32]>> {
        self.entry(instance)?
            .refs
            .iter()
            .map(|r| {
                *r.resolved
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
            })
            .collect()
    }

    fn bind_any(
        &self,
        instance: u64,
        config: &[u8],
        secret_paths: &[&str],
        trust_paths: &[&str],
        dest_paths: &[&str],
        ref_paths: &[&str],
    ) -> Result<SecureVec, BindError> {
        let paths = Paths {
            secret: secret_paths,
            trust: trust_paths,
            dest: dest_paths,
            reference: ref_paths,
        };
        self.bind_mode(instance, config, paths, true)
    }

    fn unbind_refs(&self, instance: u64, bound: &[u8]) -> Result<SecureVec, BindError> {
        let entry = self.entry(instance).ok_or_else(|| not_a_reference(""))?;
        restore(bound, &entry)
    }

    fn secret(&self, instance: u64, handle: u32) -> Option<SecretRef> {
        let entry = self.entry(instance)?;
        let i = usize::try_from(handle).ok()?.checked_sub(1)?;
        entry.secrets.get(i).cloned()
    }

    fn trust(&self, instance: u64, handle: u32) -> Option<Arc<TrustAnchor>> {
        let entry = self.entry(instance)?;
        let i = usize::try_from(handle).ok()?.checked_sub(1)?;
        entry.trust.get(i).cloned()
    }

    fn dest(&self, instance: u64, handle: u32) -> Option<Arc<DestDef>> {
        let entry = self.entry(instance)?;
        let i = usize::try_from(handle).ok()?.checked_sub(1)?;
        entry.dests.get(i).cloned()
    }
}
