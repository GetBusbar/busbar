// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//! A small version-3 directory server for the two directory auth plugins: BER over a plain TCP
//! listener, one fixed corporate directory.
//!
//! It answers what those two plugins send and nothing more: simple BIND (the service accounts and
//! the users, by password), SEARCH (base, one-level and subtree scope; a filter of AND, OR, NOT,
//! equality, presence and the two domain-controller extensible rules; an attribute list; the
//! simple paged results control) and UNBIND. The RootDSE is a base read of the empty DN, the one
//! SEARCH a connection may make before a BIND succeeds. Anything else closes the connection. The
//! directory is the shape of a real one, not a script: a login reads it, it does not replay a
//! recording.
//!
//! It follows the two plugins' own scripted test servers of the same wire messages.

use super::Stats;
use std::collections::HashSet;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The naming context of every entry.
pub const BASE: &str = "dc=corp,dc=example";

/// A message larger than this closes the connection.
const MAX_MESSAGE: usize = 1 << 20;

/// The bitwise-AND extensible matching rule.
const BIT_AND: &str = "1.2.840.113556.1.4.803";
/// The transitive (in-chain) extensible matching rule.
const IN_CHAIN: &str = "1.2.840.113556.1.4.1941";
/// The simple paged results control.
const PAGED: &[u8] = b"1.2.840.113556.1.4.319";

/// A filter nested deeper than this matches nothing.
const MAX_FILTER_DEPTH: usize = 32;

const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const INTEGER: u8 = 0x02;
const OCTET_STRING: u8 = 0x04;
const ENUMERATED: u8 = 0x0a;

const BIND_REQUEST: u8 = 0x60;
const BIND_RESPONSE: u8 = 0x61;
const UNBIND_REQUEST: u8 = 0x42;
const SEARCH_REQUEST: u8 = 0x63;
const SEARCH_ENTRY: u8 = 0x64;
const SEARCH_DONE: u8 = 0x65;
const ABANDON_REQUEST: u8 = 0x50;
const EXTENDED_REQUEST: u8 = 0x77;
const EXTENDED_RESPONSE: u8 = 0x78;

const RC_SUCCESS: i64 = 0;
const RC_PROTOCOL_ERROR: i64 = 2;
const RC_AUTH_METHOD_NOT_SUPPORTED: i64 = 7;
const RC_NO_SUCH_OBJECT: i64 = 32;
const RC_INVALID_CREDENTIALS: i64 = 49;
const RC_INSUFFICIENT_ACCESS_RIGHTS: i64 = 50;

/// One BER element: its tag byte and its content.
struct Tlv<'a> {
    tag: u8,
    content: &'a [u8],
}

/// BER that is not a directory protocol message this server reads.
struct Malformed;

/// The first element of `buf`: `Ok(None)` while it is incomplete.
fn read(buf: &[u8]) -> Result<Option<(Tlv<'_>, usize)>, Malformed> {
    let Some(&tag) = buf.first() else {
        return Ok(None);
    };
    if tag & 0x1f == 0x1f {
        return Err(Malformed);
    }
    let Some(&first) = buf.get(1) else {
        return Ok(None);
    };
    let (len, head) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 {
            return Err(Malformed);
        }
        let Some(bytes) = buf.get(2..2 + n) else {
            return Ok(None);
        };
        (
            bytes
                .iter()
                .fold(0_usize, |a, b| (a << 8) | usize::from(*b)),
            2 + n,
        )
    };
    if len > MAX_MESSAGE {
        return Err(Malformed);
    }
    let Some(content) = buf.get(head..head + len) else {
        return Ok(None);
    };
    Ok(Some((Tlv { tag, content }, head + len)))
}

/// The first element of `buf` and what follows it; `None` when it is not whole.
fn take(buf: &[u8]) -> Option<(Tlv<'_>, &[u8])> {
    let (tlv, n) = read(buf).ok().flatten()?;
    Some((tlv, buf.get(n..)?))
}

/// Append one element.
fn put(out: &mut Vec<u8>, tag: u8, content: &[u8]) {
    out.push(tag);
    let n = content.len();
    match u8::try_from(n) {
        Ok(short) if short < 0x80 => out.push(short),
        _ => {
            let bytes = n.to_be_bytes();
            let skip = bytes.iter().take_while(|b| **b == 0).count();
            out.push(0x80 | u8::try_from(bytes.len() - skip).unwrap_or(0));
            out.extend_from_slice(&bytes[skip..]);
        }
    }
    out.extend_from_slice(content);
}

/// Append a non-negative integer (or enumerated) element.
fn put_int(out: &mut Vec<u8>, tag: u8, v: i64) {
    let bytes = v.max(0).to_be_bytes();
    let skip = bytes.iter().take_while(|b| **b == 0).count().min(7);
    let mut content = Vec::new();
    if bytes[skip] & 0x80 != 0 {
        content.push(0);
    }
    content.extend_from_slice(&bytes[skip..]);
    put(out, tag, &content);
}

/// The value of an integer element's content.
fn int_value(content: &[u8]) -> i64 {
    let mut v: i64 = if content.first().is_some_and(|b| b & 0x80 != 0) {
        -1
    } else {
        0
    };
    for b in content.iter().take(8) {
        v = (v << 8) | i64::from(*b);
    }
    v
}

fn text(v: &[u8]) -> String {
    String::from_utf8_lossy(v).into_owned()
}

/// One directory entry: its DN, its password when it can bind, its attributes.
struct Entry {
    dn: String,
    password: Option<String>,
    attrs: Vec<(String, Vec<Vec<u8>>)>,
}

impl Entry {
    /// The values of `name` (case-insensitive); none when the entry has no such attribute.
    fn get(&self, name: &str) -> &[Vec<u8>] {
        self.attrs
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_slice())
            .unwrap_or(&[])
    }

    fn texts(&self, name: &str) -> Vec<String> {
        self.get(name).iter().map(|v| text(v)).collect()
    }
}

fn attr(name: &str, values: &[&str]) -> (String, Vec<Vec<u8>>) {
    (
        name.to_string(),
        values.iter().map(|v| v.as_bytes().to_vec()).collect(),
    )
}

fn user(dn: &str, password: &str, mut attrs: Vec<(String, Vec<Vec<u8>>)>) -> Entry {
    attrs.push(attr("objectClass", &["top", "person", "user"]));
    attrs.push(attr("objectCategory", &["person"]));
    Entry {
        dn: dn.to_string(),
        password: Some(password.to_string()),
        attrs,
    }
}

fn group(dn: &str, cn: &str, members: &[&str]) -> Entry {
    Entry {
        dn: dn.to_string(),
        password: None,
        attrs: vec![
            attr("objectClass", &["top", "group"]),
            attr("cn", &[cn]),
            attr("member", members),
        ],
    }
}

/// The directory: its entries and the service accounts that may search.
pub struct Directory {
    entries: Vec<Entry>,
    /// `(name, password)` of each service account: a DN or a UPN.
    service: Vec<(String, String)>,
}

impl Directory {
    /// The corporate directory both plugins are trained against.
    ///
    /// For the uid directory plugin (search-then-bind `(uid={username})`, or the direct bind of
    /// `uid={username},ou=people,dc=corp,dc=example`): `alice` and `bob`, password `<name>-pw`,
    /// service account `cn=svc,dc=corp,dc=example` with `svc-pw`, groups `eng` and `ops` under
    /// `ou=groups`.
    ///
    /// For the domain-controller plugin: `adrian` and `beth` (`sAMAccountName`, and
    /// `userPrincipalName` `<name>@corp.example`), password `<name>-pw`, service account
    /// `svc-busbar@corp.example` with `svc-pw`, groups under `OU=Security`, `eng` nested in `staff`.
    pub fn corp() -> Directory {
        let alice = "uid=alice,ou=people,dc=corp,dc=example";
        let bob = "uid=bob,ou=people,dc=corp,dc=example";
        let adrian = "CN=Adrian Lee,OU=Users,DC=corp,DC=example";
        let beth = "CN=Beth Cole,OU=Users,DC=corp,DC=example";
        let eng = "CN=eng,OU=Security,DC=corp,DC=example";
        let staff = "CN=staff,OU=Security,DC=corp,DC=example";
        let ad_user = |dn: &str, sam: &str, display: &str, guid: [u8; 16]| {
            let upn = format!("{sam}@corp.example");
            let mut attrs = vec![
                attr("sAMAccountName", &[sam]),
                attr("userPrincipalName", &[upn.as_str()]),
                attr("displayName", &[display]),
                attr("userAccountControl", &["512"]),
            ];
            attrs.push(("objectGUID".to_string(), vec![guid.to_vec()]));
            user(dn, &format!("{sam}-pw"), attrs)
        };
        let uid_user = |dn: &str, uid: &str, cn: &str, uuid: &str| {
            user(
                dn,
                &format!("{uid}-pw"),
                vec![
                    attr("uid", &[uid]),
                    attr("cn", &[cn]),
                    attr("entryUUID", &[uuid]),
                ],
            )
        };
        let mut entries = vec![
            uid_user(
                alice,
                "alice",
                "Alice Adams",
                "0b5c1d2e-3f40-4a5b-8c6d-7e8f90a1b2c3",
            ),
            uid_user(
                bob,
                "bob",
                "Bob Brown",
                "1c6d2e3f-4051-4b6c-9d7e-8f90a1b2c3d4",
            ),
            ad_user(
                adrian,
                "adrian",
                "Adrian Lee",
                [
                    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc,
                    0xdd, 0xee, 0xff,
                ],
            ),
            ad_user(
                beth,
                "beth",
                "Beth Cole",
                [
                    0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87, 0x78, 0x69, 0x5a, 0x4b, 0x3c,
                    0x2d, 0x1e, 0x0f,
                ],
            ),
            group("cn=eng,ou=groups,dc=corp,dc=example", "eng", &[alice, bob]),
            group("cn=ops,ou=groups,dc=corp,dc=example", "ops", &[bob]),
            group(eng, "eng", &[adrian, beth]),
            group("CN=ops,OU=Security,DC=corp,DC=example", "ops", &[beth]),
            group(staff, "staff", &[eng]),
        ];
        // `memberOf`: the groups that hold the entry directly.
        let held: Vec<(String, Vec<String>)> = entries
            .iter()
            .map(|e| {
                let groups = entries
                    .iter()
                    .filter(|g| {
                        g.texts("member")
                            .iter()
                            .any(|m| m.eq_ignore_ascii_case(&e.dn))
                    })
                    .map(|g| g.dn.clone())
                    .collect();
                (e.dn.clone(), groups)
            })
            .collect();
        for (dn, groups) in held {
            if groups.is_empty() {
                continue;
            }
            if let Some(e) = entries.iter_mut().find(|e| e.dn == dn) {
                e.attrs.push((
                    "memberOf".to_string(),
                    groups.into_iter().map(String::into_bytes).collect(),
                ));
            }
        }
        Directory {
            entries,
            service: vec![
                ("cn=svc,dc=corp,dc=example".into(), "svc-pw".into()),
                ("svc-busbar@corp.example".into(), "svc-pw".into()),
            ],
        }
    }

    /// Whether `password` binds as `dn`: a service account or an entry with that password. An
    /// empty password never does (the unauthenticated bind is not offered).
    fn bind_ok(&self, dn: &str, password: &str) -> bool {
        if password.is_empty() {
            return false;
        }
        self.service
            .iter()
            .any(|(d, p)| d.eq_ignore_ascii_case(dn) && p == password)
            || self
                .entries
                .iter()
                .any(|e| e.dn.eq_ignore_ascii_case(dn) && e.password.as_deref() == Some(password))
    }

    fn find(&self, dn: &str) -> Option<&Entry> {
        self.entries.iter().find(|e| e.dn.eq_ignore_ascii_case(dn))
    }

    /// Whether `member` is held by the group `group_dn`, directly or through other groups.
    fn in_chain_down(&self, group_dn: &str, member: &str) -> bool {
        let mut seen: HashSet<String> = HashSet::new();
        let mut queue = vec![group_dn.to_ascii_lowercase()];
        while let Some(dn) = queue.pop() {
            if !seen.insert(dn.clone()) {
                continue;
            }
            let Some(g) = self.find(&dn) else {
                continue;
            };
            for m in g.texts("member") {
                if m.eq_ignore_ascii_case(member) {
                    return true;
                }
                queue.push(m.to_ascii_lowercase());
            }
        }
        false
    }

    /// Whether the entry `dn` is held by the group `group`, directly or through other groups.
    fn in_chain_up(&self, dn: &str, group: &str) -> bool {
        self.in_chain_down(group, dn)
    }

    /// Whether `e` matches `filter`; `None` when any part of it is unreadable, unknown or nested
    /// too deep, whatever the AND, OR or NOT around that part (such a filter matches nothing).
    fn matches(&self, e: &Entry, filter: &Tlv<'_>, depth: usize) -> Option<bool> {
        if depth > MAX_FILTER_DEPTH {
            return None;
        }
        let hit = match filter.tag {
            0xa0..=0xa2 => {
                let mut children = Vec::new();
                let mut rest = filter.content;
                while !rest.is_empty() {
                    let (child, next) = take(rest)?;
                    children.push(self.matches(e, &child, depth + 1)?);
                    rest = next;
                }
                match filter.tag {
                    0xa0 => !children.contains(&false),
                    0xa1 => children.contains(&true),
                    _ => !*children.first()?,
                }
            }
            0xa3 => {
                let (name, rest) = take(filter.content)?;
                let (value, _) = take(rest)?;
                let name = text(name.content);
                e.get(&name)
                    .iter()
                    .any(|v| v.eq_ignore_ascii_case(value.content))
            }
            0x87 => !e.get(&text(filter.content)).is_empty(),
            0xa9 => {
                let (mut rule, mut name, mut value) = (String::new(), String::new(), Vec::new());
                let mut rest = filter.content;
                while !rest.is_empty() {
                    let (t, next) = take(rest)?;
                    match t.tag {
                        0x81 => rule = text(t.content),
                        0x82 => name = text(t.content),
                        0x83 => value = t.content.to_vec(),
                        _ => {}
                    }
                    rest = next;
                }
                let value_text = text(&value);
                match rule.as_str() {
                    "" => e.get(&name).iter().any(|v| v.eq_ignore_ascii_case(&value)),
                    BIT_AND => {
                        let mask = value_text.trim().parse::<i64>().ok()?;
                        e.texts(&name)
                            .iter()
                            .filter_map(|v| v.trim().parse::<i64>().ok())
                            .any(|v| v & mask == mask)
                    }
                    IN_CHAIN if name.eq_ignore_ascii_case("member") => {
                        self.in_chain_down(&e.dn, &value_text)
                    }
                    IN_CHAIN if name.eq_ignore_ascii_case("memberOf") => {
                        self.in_chain_up(&e.dn, &value_text)
                    }
                    _ => return None,
                }
            }
            _ => return None,
        };
        Some(hit)
    }

    /// One whole request message answered into `out`; whether the connection goes on. `bound` is
    /// whether the connection's last BIND succeeded.
    fn message(&self, msg: &[u8], bound: &mut bool, out: &mut Vec<u8>) -> bool {
        let Some((outer, _)) = take(msg) else {
            return false;
        };
        let Some((id, rest)) = take(outer.content) else {
            return false;
        };
        let id = int_value(id.content);
        let Some((op, rest)) = take(rest) else {
            return false;
        };
        let controls = take(rest).filter(|(c, _)| c.tag == 0xa0).map(|(c, _)| c);
        match op.tag {
            BIND_REQUEST => {
                let rc = self.bind(op.content);
                *bound = rc == RC_SUCCESS;
                reply(out, id, BIND_RESPONSE, &result(rc, ""));
                true
            }
            SEARCH_REQUEST => self.search(id, op.content, controls.as_ref(), *bound, out),
            EXTENDED_REQUEST => {
                // StartTLS and every other extended operation: not offered.
                reply(out, id, EXTENDED_RESPONSE, &result(RC_PROTOCOL_ERROR, ""));
                true
            }
            ABANDON_REQUEST => true,
            UNBIND_REQUEST => false,
            _ => false,
        }
    }

    fn bind(&self, content: &[u8]) -> i64 {
        let Some((_, rest)) = take(content) else {
            return RC_PROTOCOL_ERROR;
        };
        let Some((name, rest)) = take(rest) else {
            return RC_PROTOCOL_ERROR;
        };
        let Some((auth, _)) = take(rest) else {
            return RC_PROTOCOL_ERROR;
        };
        if auth.tag != 0x80 {
            return RC_AUTH_METHOD_NOT_SUPPORTED;
        }
        if self.bind_ok(&text(name.content), &text(auth.content)) {
            RC_SUCCESS
        } else {
            RC_INVALID_CREDENTIALS
        }
    }

    fn search(
        &self,
        id: i64,
        content: &[u8],
        controls: Option<&Tlv<'_>>,
        bound: bool,
        out: &mut Vec<u8>,
    ) -> bool {
        // base, scope, derefAliases, sizeLimit, timeLimit, typesOnly, filter, attributes
        let Some((base, rest)) = take(content) else {
            return false;
        };
        let Some((scope, rest)) = take(rest) else {
            return false;
        };
        let mut rest = rest;
        for _ in 0..4 {
            let Some((_, next)) = take(rest) else {
                return false;
            };
            rest = next;
        }
        let Some((filter, rest)) = take(rest) else {
            return false;
        };
        let wanted: Vec<String> = take(rest).map_or_else(Vec::new, |(list, _)| {
            let mut names = Vec::new();
            let mut r = list.content;
            while let Some((n, next)) = take(r) {
                names.push(text(n.content));
                r = next;
            }
            names
        });
        let base = text(base.content);
        let scope = int_value(scope.content);
        let paged = paged_request(controls);
        let is_paged = paged.is_some();
        let (page_size, cookie) = paged.unwrap_or((usize::MAX, Vec::new()));

        let root_dse = base.is_empty() && scope == 0;
        if !bound && !root_dse {
            let refused = result(RC_INSUFFICIENT_ACCESS_RIGHTS, "");
            reply(out, id, SEARCH_DONE, &refused);
            return true;
        }
        let in_context = {
            let lower = base.to_ascii_lowercase();
            lower == BASE || lower.ends_with(&format!(",{BASE}"))
        };
        if !root_dse && !in_context {
            reply(out, id, SEARCH_DONE, &result(RC_NO_SUCH_OBJECT, ""));
            return true;
        }
        if root_dse {
            let e = Entry {
                dn: String::new(),
                password: None,
                attrs: vec![
                    attr("namingContexts", &[BASE]),
                    attr("defaultNamingContext", &[BASE]),
                ],
            };
            reply(out, id, SEARCH_ENTRY, &entry_body(&e, &wanted));
            reply(out, id, SEARCH_DONE, &result(RC_SUCCESS, ""));
            return true;
        }
        if scope == 0 && self.find(&base).is_none() {
            reply(out, id, SEARCH_DONE, &result(RC_NO_SUCH_OBJECT, ""));
            return true;
        }
        let lower = base.to_ascii_lowercase();
        let hits: Vec<&Entry> = self
            .entries
            .iter()
            .filter(|e| {
                let dn = e.dn.to_ascii_lowercase();
                match scope {
                    0 => dn == lower,
                    1 => dn
                        .split_once(',')
                        .is_some_and(|(_, parent)| parent == lower),
                    _ => dn == lower || dn.ends_with(&format!(",{lower}")),
                }
            })
            .filter(|e| self.matches(e, &filter, 0) == Some(true))
            .collect();
        let from = std::str::from_utf8(&cookie)
            .ok()
            .and_then(|c| c.parse::<usize>().ok())
            .unwrap_or(0);
        let page: Vec<&Entry> = hits.iter().skip(from).take(page_size).copied().collect();
        for e in &page {
            reply(out, id, SEARCH_ENTRY, &entry_body(e, &wanted));
        }
        let controls = is_paged.then(|| {
            let next = if from + page.len() < hits.len() {
                (from + page.len()).to_string()
            } else {
                String::new()
            };
            paged_response(next.as_bytes())
        });
        reply_with(
            out,
            id,
            SEARCH_DONE,
            &result(RC_SUCCESS, ""),
            controls.as_deref(),
        );
        true
    }
}

/// A result message: code, matched DN, diagnostic.
fn result(rc: i64, diag: &str) -> Vec<u8> {
    let mut c = Vec::new();
    put_int(&mut c, ENUMERATED, rc);
    put(&mut c, OCTET_STRING, b"");
    put(&mut c, OCTET_STRING, diag.as_bytes());
    c
}

fn reply(out: &mut Vec<u8>, id: i64, tag: u8, content: &[u8]) {
    reply_with(out, id, tag, content, None);
}

fn reply_with(out: &mut Vec<u8>, id: i64, tag: u8, content: &[u8], controls: Option<&[u8]>) {
    let mut body = Vec::new();
    put_int(&mut body, INTEGER, id);
    put(&mut body, tag, content);
    if let Some(c) = controls {
        put(&mut body, 0xa0, c);
    }
    put(out, SEQUENCE, &body);
}

/// A SearchResultEntry's content: the DN and the attributes `wanted` (all when it is empty or
/// names `*`; none for `1.1`).
fn entry_body(e: &Entry, wanted: &[String]) -> Vec<u8> {
    let all = wanted.is_empty() || wanted.iter().any(|w| w == "*");
    let mut list = Vec::new();
    for (name, values) in &e.attrs {
        if !all && !wanted.iter().any(|w| w.eq_ignore_ascii_case(name)) {
            continue;
        }
        let mut vals = Vec::new();
        for v in values {
            put(&mut vals, OCTET_STRING, v);
        }
        let mut a = Vec::new();
        put(&mut a, OCTET_STRING, name.as_bytes());
        put(&mut a, SET, &vals);
        put(&mut list, SEQUENCE, &a);
    }
    let mut body = Vec::new();
    put(&mut body, OCTET_STRING, e.dn.as_bytes());
    put(&mut body, SEQUENCE, &list);
    body
}

/// The page size and cookie of a request's paged results control; `None` when it carries none.
fn paged_request(controls: Option<&Tlv<'_>>) -> Option<(usize, Vec<u8>)> {
    let all = Some((usize::MAX, Vec::new()));
    let mut rest = controls?.content;
    while let Some((control, next)) = take(rest) {
        rest = next;
        let Some((oid, fields)) = take(control.content) else {
            continue;
        };
        if oid.content != PAGED {
            continue;
        }
        // [criticality BOOLEAN] value OCTET STRING
        let mut fields = fields;
        let mut value = None;
        while let Some((t, next)) = take(fields) {
            if t.tag == OCTET_STRING {
                value = Some(t.content);
            }
            fields = next;
        }
        let Some(value) = value else {
            return all;
        };
        let Some((seq, _)) = take(value) else {
            return all;
        };
        let Some((size, rest)) = take(seq.content) else {
            return all;
        };
        let cookie = take(rest).map_or_else(Vec::new, |(c, _)| c.content.to_vec());
        let size = usize::try_from(int_value(size.content)).unwrap_or(0);
        // A size of 0 asks for the end of the paging: the whole answer.
        return Some((if size == 0 { usize::MAX } else { size }, cookie));
    }
    None
}

/// The paged results control of a response, carrying `cookie`.
fn paged_response(cookie: &[u8]) -> Vec<u8> {
    let mut value = Vec::new();
    put_int(&mut value, INTEGER, 0);
    put(&mut value, OCTET_STRING, cookie);
    let mut seq = Vec::new();
    put(&mut seq, SEQUENCE, &value);
    let mut control = Vec::new();
    put(&mut control, OCTET_STRING, PAGED);
    put(&mut control, OCTET_STRING, &seq);
    let mut out = Vec::new();
    put(&mut out, SEQUENCE, &control);
    out
}

/// Serve one connection until it closes: every whole message that has arrived is answered, in
/// order, before the next read.
pub async fn connection(
    mut stream: tokio::net::TcpStream,
    dir: Arc<Directory>,
    stats: Arc<Stats>,
    slot: usize,
) {
    let mut buf: Vec<u8> = Vec::new();
    let mut bound = false;
    let mut chunk = [0_u8; 4096];
    loop {
        let mut out = Vec::new();
        let mut open = true;
        loop {
            let whole = match read(&buf) {
                Ok(Some((_, n))) => n,
                Ok(None) => break,
                Err(Malformed) => {
                    open = false;
                    break;
                }
            };
            let msg: Vec<u8> = buf.drain(..whole).collect();
            stats.hit(slot);
            if !dir.message(&msg, &mut bound, &mut out) {
                open = false;
                break;
            }
        }
        if !out.is_empty() && stream.write_all(&out).await.is_err() {
            return;
        }
        if !open {
            return;
        }
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One response message: id, operation tag, operation content, controls.
    type Frame = (i64, u8, Vec<u8>, Vec<u8>);

    fn message(id: i64, tag: u8, content: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        put_int(&mut body, INTEGER, id);
        put(&mut body, tag, content);
        let mut out = Vec::new();
        put(&mut out, SEQUENCE, &body);
        out
    }

    fn bind_request(id: i64, dn: &str, password: &str) -> Vec<u8> {
        let mut c = Vec::new();
        put_int(&mut c, INTEGER, 3);
        put(&mut c, OCTET_STRING, dn.as_bytes());
        put(&mut c, 0x80, password.as_bytes());
        message(id, BIND_REQUEST, &c)
    }

    fn eq(name: &str, value: &str) -> Vec<u8> {
        let mut c = Vec::new();
        put(&mut c, OCTET_STRING, name.as_bytes());
        put(&mut c, OCTET_STRING, value.as_bytes());
        let mut out = Vec::new();
        put(&mut out, 0xa3, &c);
        out
    }

    fn all_of(tag: u8, parts: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        put(&mut out, tag, &parts.concat());
        out
    }

    fn extensible(rule: &str, name: &str, value: &str) -> Vec<u8> {
        let mut c = Vec::new();
        put(&mut c, 0x81, rule.as_bytes());
        put(&mut c, 0x82, name.as_bytes());
        put(&mut c, 0x83, value.as_bytes());
        let mut out = Vec::new();
        put(&mut out, 0xa9, &c);
        out
    }

    fn paged_control(size: i64, cookie: &[u8]) -> Vec<u8> {
        let mut inner = Vec::new();
        put_int(&mut inner, INTEGER, size);
        put(&mut inner, OCTET_STRING, cookie);
        let mut seq = Vec::new();
        put(&mut seq, SEQUENCE, &inner);
        let mut control = Vec::new();
        put(&mut control, OCTET_STRING, PAGED);
        put(&mut control, OCTET_STRING, &seq);
        let mut out = Vec::new();
        put(&mut out, SEQUENCE, &control);
        out
    }

    fn search_request(
        id: i64,
        base: &str,
        scope: i64,
        filter: &[u8],
        attrs: &[&str],
        controls: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut c = Vec::new();
        put(&mut c, OCTET_STRING, base.as_bytes());
        put_int(&mut c, ENUMERATED, scope);
        put_int(&mut c, ENUMERATED, 0);
        put_int(&mut c, INTEGER, 0);
        put_int(&mut c, INTEGER, 0);
        put(&mut c, 0x01, &[0]);
        c.extend_from_slice(filter);
        let mut list = Vec::new();
        for a in attrs {
            put(&mut list, OCTET_STRING, a.as_bytes());
        }
        put(&mut c, SEQUENCE, &list);
        let mut body = Vec::new();
        put_int(&mut body, INTEGER, id);
        put(&mut body, SEARCH_REQUEST, &c);
        if let Some(controls) = controls {
            put(&mut body, 0xa0, controls);
        }
        let mut out = Vec::new();
        put(&mut out, SEQUENCE, &body);
        out
    }

    /// The messages of a response: id, operation tag, operation content, controls.
    fn frames(mut bytes: &[u8]) -> Vec<Frame> {
        let mut out = Vec::new();
        while let Some((outer, rest)) = take(bytes) {
            bytes = rest;
            let (id, r) = take(outer.content).expect("id");
            let (op, r) = take(r).expect("op");
            let controls = take(r).map_or_else(Vec::new, |(c, _)| c.content.to_vec());
            out.push((int_value(id.content), op.tag, op.content.to_vec(), controls));
        }
        out
    }

    fn result_code(op: &[u8]) -> i64 {
        int_value(take(op).expect("code").0.content)
    }

    /// The answer to one request on a connection that is already bound.
    fn ask(dir: &Directory, request: &[u8]) -> Vec<Frame> {
        let mut out = Vec::new();
        assert!(dir.message(request, &mut true, &mut out));
        frames(&out)
    }

    /// The DNs of a response's entries.
    fn dns(response: &[Frame]) -> Vec<String> {
        response
            .iter()
            .filter(|(_, tag, _, _)| *tag == SEARCH_ENTRY)
            .map(|(_, _, op, _)| text(take(op).expect("dn").0.content))
            .collect()
    }

    #[test]
    fn a_long_length_round_trips() {
        let mut out = Vec::new();
        put(&mut out, OCTET_STRING, &[7_u8; 300]);
        assert_eq!(&out[..4], &[OCTET_STRING, 0x82, 0x01, 0x2c]);
        let (tlv, n) = read(&out).ok().flatten().expect("whole");
        assert_eq!((tlv.content.len(), n), (300, 304));
        assert!(
            matches!(read(&out[..100]), Ok(None)),
            "an element cut short waits"
        );
        assert!(read(&[0x1f, 0]).is_err(), "a high tag number is refused");
        assert!(
            read(&[0x04, 0x85, 1, 2, 3, 4, 5]).is_err(),
            "a length of five bytes is refused"
        );
    }

    #[test]
    fn integers_are_minimal_and_signed_correctly() {
        for v in [0_i64, 1, 127, 128, 255, 256, 65_535, 70_000] {
            let mut out = Vec::new();
            put_int(&mut out, INTEGER, v);
            let (tlv, _) = take(&out).expect("int");
            assert_eq!(int_value(tlv.content), v, "{v}");
        }
        let mut out = Vec::new();
        put_int(&mut out, INTEGER, 128);
        assert_eq!(out, [INTEGER, 2, 0, 0x80], "a high bit is padded");
    }

    #[test]
    fn a_bind_succeeds_only_with_the_right_password() {
        let dir = Directory::corp();
        let uid = "uid=alice,ou=people,dc=corp,dc=example";
        for (dn, pw, rc) in [
            (uid, "alice-pw", RC_SUCCESS),
            (uid, "wrong", RC_INVALID_CREDENTIALS),
            (uid, "", RC_INVALID_CREDENTIALS),
            (
                "UID=ALICE,OU=PEOPLE,DC=CORP,DC=EXAMPLE",
                "alice-pw",
                RC_SUCCESS,
            ),
            ("cn=svc,dc=corp,dc=example", "svc-pw", RC_SUCCESS),
            ("svc-busbar@corp.example", "svc-pw", RC_SUCCESS),
            (
                "svc-busbar@corp.example",
                "alice-pw",
                RC_INVALID_CREDENTIALS,
            ),
            (
                "cn=busbar-ldap-no-such-user,dc=corp,dc=example",
                "x",
                RC_INVALID_CREDENTIALS,
            ),
            (
                "CN=Adrian Lee,OU=Users,DC=corp,DC=example",
                "adrian-pw",
                RC_SUCCESS,
            ),
        ] {
            let r = ask(&dir, &bind_request(1, dn, pw));
            assert_eq!(r.len(), 1);
            assert_eq!((r[0].0, r[0].1), (1, BIND_RESPONSE));
            assert_eq!(result_code(&r[0].2), rc, "{dn} {pw:?}");
        }
    }

    #[test]
    fn a_sasl_bind_is_not_offered() {
        let dir = Directory::corp();
        let mut c = Vec::new();
        put_int(&mut c, INTEGER, 3);
        put(&mut c, OCTET_STRING, b"");
        put(&mut c, 0xa3, b"");
        let r = ask(&dir, &message(1, BIND_REQUEST, &c));
        assert_eq!(result_code(&r[0].2), RC_AUTH_METHOD_NOT_SUPPORTED);
    }

    #[test]
    fn a_subtree_search_by_uid_finds_the_one_user_with_the_attributes_asked() {
        let dir = Directory::corp();
        let r = ask(
            &dir,
            &search_request(
                2,
                "dc=corp,dc=example",
                2,
                &eq("uid", "ALICE"),
                &["entryUUID"],
                None,
            ),
        );
        assert_eq!(dns(&r), ["uid=alice,ou=people,dc=corp,dc=example"]);
        let (_, tag, op, _) = &r[0];
        assert_eq!(*tag, SEARCH_ENTRY);
        let text_of_entry = text(op);
        assert!(text_of_entry.contains("entryUUID"));
        assert!(!text_of_entry.contains("memberOf"), "only what was asked");
        assert_eq!(r[1].1, SEARCH_DONE);
        assert_eq!(result_code(&r[1].2), RC_SUCCESS);
        let none = ask(
            &dir,
            &search_request(3, BASE, 2, &eq("uid", "nobody"), &[], None),
        );
        assert_eq!(dns(&none), Vec::<String>::new());
        assert_eq!(result_code(&none[0].2), RC_SUCCESS);
    }

    #[test]
    fn a_base_read_returns_the_group_attribute_of_that_entry() {
        let dir = Directory::corp();
        let bob = "uid=bob,ou=people,dc=corp,dc=example";
        let r = ask(
            &dir,
            &search_request(
                4,
                bob,
                0,
                &extensible_present("objectClass"),
                &["memberOf", "entryUUID", "objectGUID", "nsUniqueId"],
                None,
            ),
        );
        assert_eq!(dns(&r), [bob]);
        let body = text(&r[0].2);
        assert!(body.contains("cn=eng,ou=groups,dc=corp,dc=example"));
        assert!(body.contains("cn=ops,ou=groups,dc=corp,dc=example"));
        assert!(body.contains("1c6d2e3f-4051-4b6c-9d7e-8f90a1b2c3d4"));
        let missing = ask(
            &dir,
            &search_request(
                5,
                "uid=nobody,ou=people,dc=corp,dc=example",
                0,
                &extensible_present("objectClass"),
                &[],
                None,
            ),
        );
        assert_eq!(result_code(&missing[0].2), RC_NO_SUCH_OBJECT);
    }

    /// `(name=*)`.
    fn extensible_present(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        put(&mut out, 0x87, name.as_bytes());
        out
    }

    #[test]
    fn an_active_directory_user_filter_is_evaluated_not_ignored() {
        let dir = Directory::corp();
        let filter = |sam: &str| {
            all_of(
                0xa0,
                &[
                    eq("objectCategory", "person"),
                    eq("objectClass", "user"),
                    eq("sAMAccountName", sam),
                    all_of(0xa2, &[extensible(BIT_AND, "userAccountControl", "2")]),
                ],
            )
        };
        let r = ask(
            &dir,
            &search_request(
                6,
                "DC=corp,DC=example",
                2,
                &filter("adrian"),
                &["objectGUID", "displayName", "memberOf"],
                None,
            ),
        );
        assert_eq!(dns(&r), ["CN=Adrian Lee,OU=Users,DC=corp,DC=example"]);
        let upn = ask(
            &dir,
            &search_request(
                7,
                "DC=corp,DC=example",
                2,
                &all_of(0xa0, &[eq("userPrincipalName", "BETH@corp.example")]),
                &["objectGUID"],
                None,
            ),
        );
        assert_eq!(dns(&upn), ["CN=Beth Cole,OU=Users,DC=corp,DC=example"]);
        let guid = [
            0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87, 0x78, 0x69, 0x5a, 0x4b, 0x3c, 0x2d,
            0x1e, 0x0f,
        ];
        assert!(
            upn[0].2.windows(16).any(|w| w == guid),
            "objectGUID is the raw 16 bytes"
        );
        let nobody = ask(
            &dir,
            &search_request(8, BASE, 2, &filter("nobody"), &[], None),
        );
        assert!(dns(&nobody).is_empty());
    }

    #[test]
    fn a_disabled_account_is_excluded_by_the_bit_and_rule() {
        let mut dir = Directory::corp();
        for e in &mut dir.entries {
            if e.dn.starts_with("CN=Beth") {
                for (n, v) in &mut e.attrs {
                    if n.as_str() == "userAccountControl" {
                        *v = vec![b"514".to_vec()];
                    }
                }
            }
        }
        let filter = all_of(
            0xa0,
            &[
                eq("sAMAccountName", "beth"),
                all_of(0xa2, &[extensible(BIT_AND, "userAccountControl", "2")]),
            ],
        );
        let r = ask(&dir, &search_request(9, BASE, 2, &filter, &[], None));
        assert!(dns(&r).is_empty(), "514 has the disabled bit");
    }

    #[test]
    fn the_in_chain_rule_returns_nested_groups_in_pages() {
        let dir = Directory::corp();
        let filter = all_of(
            0xa0,
            &[
                eq("objectClass", "group"),
                extensible(
                    IN_CHAIN,
                    "member",
                    "CN=Adrian Lee,OU=Users,DC=corp,DC=example",
                ),
            ],
        );
        let whole = ask(&dir, &search_request(10, BASE, 2, &filter, &["cn"], None));
        assert_eq!(
            dns(&whole),
            [
                "CN=eng,OU=Security,DC=corp,DC=example",
                "CN=staff,OU=Security,DC=corp,DC=example"
            ],
            "eng directly, staff through eng; not ops"
        );
        // Pages of one: the cookie walks the answer and ends empty.
        let first = ask(
            &dir,
            &search_request(
                11,
                BASE,
                2,
                &filter,
                &["cn"],
                Some(paged_control(1, b"").as_slice()),
            ),
        );
        assert_eq!(dns(&first), ["CN=eng,OU=Security,DC=corp,DC=example"]);
        let done = first.last().expect("done");
        assert_eq!(done.1, SEARCH_DONE);
        let cookie = |controls: &[u8]| {
            let (control, _) = take(controls).expect("control");
            let (_, r) = take(control.content).expect("oid");
            let (value, _) = take(r).expect("value");
            let (seq, _) = take(value.content).expect("seq");
            let (_, r) = take(seq.content).expect("size");
            take(r).expect("cookie").0.content.to_vec()
        };
        let next = cookie(&done.3);
        assert_eq!(next, b"1");
        let second = ask(
            &dir,
            &search_request(
                12,
                BASE,
                2,
                &filter,
                &["cn"],
                Some(paged_control(1, &next).as_slice()),
            ),
        );
        assert_eq!(dns(&second), ["CN=staff,OU=Security,DC=corp,DC=example"]);
        assert!(cookie(&second.last().expect("done").3).is_empty());
    }

    #[test]
    fn direct_groups_come_from_member_of_and_a_foreign_base_is_no_such_object() {
        let dir = Directory::corp();
        let r = ask(
            &dir,
            &search_request(
                13,
                BASE,
                2,
                &eq("sAMAccountName", "beth"),
                &["memberOf"],
                None,
            ),
        );
        let body = text(&r[0].2);
        assert!(body.contains("CN=eng,OU=Security,DC=corp,DC=example"));
        assert!(body.contains("CN=ops,OU=Security,DC=corp,DC=example"));
        assert!(!body.contains("staff"), "direct groups only");
        let foreign = ask(
            &dir,
            &search_request(14, "dc=other,dc=test", 2, &eq("uid", "alice"), &[], None),
        );
        assert_eq!(result_code(&foreign[0].2), RC_NO_SUCH_OBJECT);
    }

    #[test]
    fn the_root_dse_names_the_naming_context() {
        let dir = Directory::corp();
        let r = ask(
            &dir,
            &search_request(15, "", 0, &extensible_present("objectClass"), &[], None),
        );
        assert!(text(&r[0].2).contains(BASE));
        assert_eq!(result_code(&r[1].2), RC_SUCCESS);
    }

    #[test]
    fn unbind_and_a_stranger_close_the_connection() {
        let dir = Directory::corp();
        let mut out = Vec::new();
        let unbind = message(3, UNBIND_REQUEST, b"");
        assert!(!dir.message(&unbind, &mut true, &mut out));
        assert!(out.is_empty());
        assert!(!dir.message(b"\x30\x03\x02\x01", &mut true, &mut out));
        let r = ask(&dir, &message(4, EXTENDED_REQUEST, b""));
        assert_eq!(
            (r[0].1, result_code(&r[0].2)),
            (EXTENDED_RESPONSE, RC_PROTOCOL_ERROR)
        );
    }

    #[test]
    fn a_deeply_nested_filter_matches_nothing() {
        let dir = Directory::corp();
        let mut filter = eq("uid", "alice");
        for _ in 0..40 {
            filter = all_of(0xa0, &[filter]);
        }
        let r = ask(&dir, &search_request(16, BASE, 2, &filter, &[], None));
        assert!(dns(&r).is_empty());
    }

    #[tokio::test]
    async fn a_connection_answers_messages_that_arrive_in_pieces_and_together() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stats = Arc::new(Stats::new(&["ldap".to_string()]));
        let server = {
            let stats = Arc::clone(&stats);
            tokio::spawn(async move {
                let (s, _) = listener.accept().await.unwrap();
                connection(s, Arc::new(Directory::corp()), stats, 0).await;
            })
        };
        let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
        let bind = bind_request(1, "cn=svc,dc=corp,dc=example", "svc-pw");
        // The bind in two writes, then a search and an unbind in one.
        c.write_all(&bind[..5]).await.unwrap();
        c.flush().await.unwrap();
        tokio::task::yield_now().await;
        c.write_all(&bind[5..]).await.unwrap();
        let both = [
            search_request(2, BASE, 2, &eq("uid", "alice"), &[], None),
            message(3, UNBIND_REQUEST, b""),
        ]
        .concat();
        c.write_all(&both).await.unwrap();
        let mut got = Vec::new();
        c.read_to_end(&mut got).await.unwrap();
        server.await.unwrap();
        let r = frames(&got);
        let tags: Vec<(i64, u8)> = r.iter().map(|f| (f.0, f.1)).collect();
        assert_eq!(
            tags,
            [(1, BIND_RESPONSE), (2, SEARCH_ENTRY), (2, SEARCH_DONE)]
        );
        let snap = stats.snapshot();
        assert_eq!(snap["ldap"], 3, "bind, search and unbind each counted");
    }

    /// A filter with any part too deep, cut short or unparseable matches nothing, under a NOT too.
    #[test]
    fn fix1_an_unreadable_filter_matches_nothing() {
        let dir = Directory::corp();
        let cut = vec![0xa3_u8, 0x20, 0x04];
        let mask = extensible(BIT_AND, "userAccountControl", "abc");
        let filters = [
            (0..33).fold(eq("uid", "alice"), |f, _| all_of(0xa2, &[f])),
            all_of(0xa0, &[eq("uid", "alice"), cut.clone()]),
            all_of(0xa0, &[cut]),
            all_of(0xa2, std::slice::from_ref(&mask)),
            mask,
        ];
        for (n, filter) in filters.iter().enumerate() {
            let r = ask(&dir, &search_request(17, BASE, 2, filter, &[], None));
            assert_eq!(dns(&r), Vec::<String>::new(), "filter {n}");
        }
    }

    /// Only a paged request gets a paged answer, not one with some other control (ManageDsaIT).
    #[test]
    fn fix1_another_control_gets_no_paged_results_control() {
        let mut oid = Vec::new();
        put(&mut oid, OCTET_STRING, b"2.16.840.1.113730.3.4.2");
        let control = all_of(SEQUENCE, &[oid]);
        let find = search_request(18, BASE, 2, &eq("uid", "alice"), &[], Some(&control));
        let r = ask(&Directory::corp(), &find);
        let done = r.last().expect("done");
        assert_eq!((done.1, result_code(&done.2)), (SEARCH_DONE, RC_SUCCESS));
        assert!(done.3.is_empty(), "{:02x?}", done.3);
    }

    /// A connection searches only while its last bind succeeded; the RootDSE stays anonymous.
    #[tokio::test]
    async fn fix1_a_search_needs_a_successful_bind() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            let dir = Arc::new(Directory::corp());
            connection(s, dir, Arc::new(Stats::default()), 0).await;
        });
        let find = |id: i64| search_request(id, BASE, 2, &eq("uid", "alice"), &[], None);
        let bind = |id: i64, pw: &str| bind_request(id, "cn=svc,dc=corp,dc=example", pw);
        let requests = [
            search_request(1, "", 0, &extensible_present("objectClass"), &[], None),
            find(2),
            bind(3, "wrong"),
            find(4),
            bind(5, "svc-pw"),
            find(6),
            bind(7, "wrong"),
            find(8),
            message(9, UNBIND_REQUEST, b""),
        ];
        let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
        c.write_all(&requests.concat()).await.unwrap();
        let mut got = Vec::new();
        c.read_to_end(&mut got).await.unwrap();
        let mut seen = Vec::new();
        for (id, tag, op, _) in frames(&got) {
            let code = (tag != SEARCH_ENTRY).then(|| result_code(&op));
            seen.push((id, code));
        }
        let want = [
            (1, None),
            (1, Some(0)),
            (2, Some(50)),
            (3, Some(49)),
            (4, Some(50)),
            (5, Some(0)),
            (6, None),
            (6, Some(0)),
            (7, Some(49)),
            (8, Some(50)),
        ];
        assert_eq!(seen, want);
    }
}
