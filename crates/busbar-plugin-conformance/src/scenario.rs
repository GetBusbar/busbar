// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The cases a plugin's former test-kit tests become (`cases_more.rs`), run: the R131 source scan, file fixtures,
//! observations on what core saw, port facts, export deliveries, auth logins and the transport message echo.

use std::path::{Path, PathBuf};
use std::time::Duration;

use busbar_contract::secure::{SecureString, SecureVec};
use busbar_plugin_loader::instance::OpenedPort;
use busbar_plugin_test::fake_needs::{FakeNeeds, ParkedFetch};
use busbar_plugin_test::suites::harness::Harness;
use busbar_plugin_test::suites::Source;
use busbar_plugin_test::{call_cx, LoginAnswer, LoginIn, PortError};

use crate::cases::more::{
    Answer, Deliver, Echo, EchoMessage, FailFacts, FileFixture, Login, LoginAction, LoginExpect,
    Observe, PortFacts, Resolve, ResolveExpect, CANARY,
};

/// The per-case scratch directory with the file fixtures written into it; removed on drop.
pub struct Fixtures {
    dir: PathBuf,
    files: Vec<(String, PathBuf)>,
}

impl Fixtures {
    /// Write `files` into a fresh directory, `{canary}` in their contents replaced by `canary`.
    ///
    /// # Errors
    /// A write error, or a `{canary}` with no canary drawn.
    pub fn create(files: &[FileFixture], canary: Option<&SecureString>) -> Result<Self, String> {
        let dir = std::env::temp_dir().join(format!(
            "busbar-plugin-conformance-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default()
        ));
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let mut made = Fixtures {
            dir,
            files: Vec::new(),
        };
        for f in files {
            let path = made.dir.join(&f.name);
            let contents = plant(&f.contents, canary.map(|c| c.as_str().as_bytes()))
                .map_err(|e| format!("files `{}`: {e}", f.name))?;
            std::fs::write(&path, &*contents).map_err(|e| format!("{}: {e}", path.display()))?;
            made.files.push((f.name.clone(), path));
        }
        Ok(made)
    }

    /// `bytes` with `{dir}` and every `{file:<name>}` replaced by their paths, and every `{canary}` by `canary`,
    /// held wiped on drop.
    ///
    /// # Errors
    /// A `{canary}` with no canary drawn.
    pub fn subst(&self, bytes: &[u8], canary: Option<&[u8]>) -> Result<SecureVec, String> {
        let text = String::from_utf8_lossy(bytes);
        if !text.contains('{') {
            return Ok(SecureVec::from(bytes));
        }
        let mut out = text.replace("{dir}", &self.dir.to_string_lossy());
        for (name, path) in &self.files {
            out = out.replace(&format!("{{file:{name}}}"), &path.to_string_lossy());
        }
        plant(out.as_bytes(), canary)
    }
}

/// `bytes` with every `{canary}` replaced by `canary` and every `{env:BUSBAR_TEST_*}` by that variable's value,
/// held wiped on drop.
///
/// # Errors
/// A `{canary}` with no canary drawn, or an `{env:NAME}` whose variable is unset (never an empty string).
pub fn plant(bytes: &[u8], canary: Option<&[u8]>) -> Result<SecureVec, String> {
    const ENV: &[u8] = b"{env:";
    let mut out = SecureVec::new();
    let mut rest = bytes;
    loop {
        let next_canary = rest
            .windows(CANARY.len())
            .position(|w| w == CANARY.as_bytes());
        let next_env = rest.windows(ENV.len()).position(|w| w == ENV);
        match (next_canary, next_env) {
            (Some(c), e) if e.is_none_or(|e| c < e) => {
                let canary =
                    canary.ok_or_else(|| format!("{CANARY} is stated but no canary was drawn"))?;
                out.extend_from_slice(&rest[..c]);
                out.extend_from_slice(canary);
                rest = &rest[c + CANARY.len()..];
            }
            (_, Some(e)) => {
                let after = &rest[e + ENV.len()..];
                let end = after
                    .iter()
                    .position(|b| *b == b'}')
                    .ok_or("an `{env:` token has no closing `}`")?;
                let name = String::from_utf8_lossy(&after[..end]).into_owned();
                if crate::cases::env_names(&format!("{{env:{name}}}")).is_err() {
                    return Err(format!(
                        "`{{env:{name}}}`: only {}* names may be read",
                        crate::cases::ENV_PREFIX
                    ));
                }
                let value = std::env::var_os(&name).ok_or_else(|| {
                    format!(
                        "{{env:{name}}} is unset: the job must export {name} for this case (it is never read as empty)"
                    )
                })?;
                out.extend_from_slice(&rest[..e]);
                out.extend_from_slice(value.as_encoded_bytes());
                rest = &after[end + 1..];
            }
            _ => break,
        }
    }
    out.extend_from_slice(rest);
    Ok(out)
}

impl Drop for Fixtures {
    fn drop(&mut self) {
        // The scratch directory is the case's own; a removal failure leaves only a temp directory behind.
        if std::fs::remove_dir_all(&self.dir).is_err() {
            eprintln!("note: {} was not removed", self.dir.display());
        }
    }
}

/// R131 over the plugin's source tree at `dir` (relative to the cases file's directory).
///
/// # Errors
/// Each finding, or an unreadable tree.
pub fn scan(cases_file: &Path, dir: &str) -> Result<Vec<String>, String> {
    let base = cases_file.parent().unwrap_or_else(|| Path::new("."));
    let root = base.join(dir);
    if !root.join("Cargo.toml").is_file() {
        return Err(format!(
            "[source] dir {} holds no Cargo.toml: name the plugin repository (or crate) root",
            root.display()
        ));
    }
    let findings = busbar_contract::abi_scan::try_r131(&root)
        .map_err(|e| format!("the scan of {} is incomplete: {e}", root.display()))?;
    let reached = busbar_contract::abi_scan::test_reachable(&root);
    if findings.is_empty() {
        Ok(vec![format!(
            "{} test-reachable files under {}, no R131 finding",
            reached.len(),
            root.display()
        )])
    } else {
        Err(findings
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n"))
    }
}

/// Check `observe` against what the harness and its Needs saw.
///
/// # Errors
/// Every observation that does not hold, joined.
pub fn observe(o: &Observe, h: &Harness, instance: &str) -> Result<Vec<String>, String> {
    let mut wrong = Vec::new();
    let logs = h.logs();
    let mut matched = vec![false; logs.len()];
    for want in &o.logs {
        let hits: Vec<usize> = logs
            .iter()
            .enumerate()
            .filter(|(_, l)| {
                want.level.is_none_or(|v| v == l.level)
                    && want
                        .contains
                        .as_deref()
                        .is_none_or(|t| l.message.contains(t))
                    && want.code.as_deref().is_none_or(|c| l.code == c)
            })
            .map(|(i, _)| i)
            .collect();
        for i in &hits {
            matched[*i] = true;
        }
        let ok = match want.count {
            Some(n) => hits.len() as u64 == n,
            None => !hits.is_empty(),
        };
        if !ok {
            wrong.push(format!(
                "logs: {} line(s) match level {:?} contains {:?} code {:?}, wanted {}",
                hits.len(),
                want.level,
                want.contains,
                want.code,
                want.count
                    .map_or("at least 1".to_owned(), |n| n.to_string())
            ));
        }
    }
    if o.only_logs {
        for (i, l) in logs.iter().enumerate() {
            if !matched[i] {
                wrong.push(format!(
                    "logs: an unexpected line (level {}, code `{}`): {}",
                    l.level, l.code, l.message
                ));
            }
        }
    }
    if let Some(n) = o.undeclared_errors {
        let got = h.undeclared();
        if got.len() as u64 != n {
            wrong.push(format!("undeclared error numbers {got:?}, wanted {n}"));
        }
    }
    if let Some(n) = o.scrub_slots {
        let got = h.needs().scrub_slots().len() as u64;
        if got != n {
            wrong.push(format!(
                "{got} secrets registered for scrubbing, wanted {n}"
            ));
        }
    }
    if let Some(rows) = &o.records {
        let mut got: Vec<(String, Vec<u8>, Vec<u8>)> = h
            .records()
            .into_iter()
            .map(|r| (r.instance, r.key, r.value))
            .collect();
        let mut want = rows.clone();
        got.sort();
        want.sort();
        if got != want {
            wrong.push(format!(
                "records: {} held, {} wanted (keys held: {:?})",
                got.len(),
                want.len(),
                got.iter()
                    .map(|(i, k, _)| format!("{i}/{}", String::from_utf8_lossy(k)))
                    .collect::<Vec<_>>()
            ));
        }
    }
    if let Some(want) = o.settled {
        let got = h.settled(instance).is_some();
        if got != want {
            wrong.push(format!(
                "settled: the open {} settings back to core",
                if got { "wrote" } else { "wrote no" }
            ));
        }
    }
    if let Some(want) = &o.seen {
        let got: Vec<(String, String)> = h
            .needs()
            .seen()
            .into_iter()
            .map(|s| (s.op.to_owned(), s.dest))
            .collect();
        if got != *want {
            wrong.push(format!("seen: {got:?}, wanted {want:?}"));
        }
    }
    if let Some(want) = &o.endpoints {
        let got = h.declared();
        let same = got.len() == want.len()
            && got.iter().zip(want).all(|(g, (op, dest, flags))| {
                let g_op = if g.op == busbar_plugin_sdk::need::op::OPEN {
                    "open"
                } else if g.op == busbar_plugin_sdk::need::op::FETCH {
                    "fetch"
                } else {
                    ""
                };
                g_op == op.as_str()
                    && &*g.dest == dest.as_str()
                    && flags.is_none_or(|f| f == g.flags)
            });
        if !same {
            let shown: Vec<String> = got
                .iter()
                .map(|g| format!("op {} {} flags {:#x}", g.op, g.dest, g.flags))
                .collect();
            wrong.push(format!("endpoints: {shown:?}, wanted {want:?}"));
        }
    }
    if let Some(want) = &o.fetches {
        let got = h.needs().fetched();
        if got.len() != want.len() {
            wrong.push(format!(
                "fetches: {} requests made, {} wanted ({:?})",
                got.len(),
                want.len(),
                got.iter()
                    .map(|f| format!("{} {}", f.method, f.url))
                    .collect::<Vec<_>>()
            ));
        }
        for (at, (g, w)) in got.iter().zip(want).enumerate() {
            if g.method != w.method || g.url != w.url {
                wrong.push(format!(
                    "fetches[{at}]: {} {}, wanted {} {}",
                    g.method, g.url, w.method, w.url
                ));
            }
            if let Some(headers) = &w.headers {
                let same = g.headers.len() == headers.len()
                    && g.headers
                        .iter()
                        .zip(headers)
                        .all(|((gn, gv), (wn, wv))| gn == wn && gv.as_ref() == wv.as_slice());
                if !same {
                    let names: Vec<&str> = g.headers.iter().map(|(n, _)| n.as_str()).collect();
                    wrong.push(format!(
                        "fetches[{at}]: headers {names:?} (values not shown) differ from the {} stated",
                        headers.len()
                    ));
                }
            }
            if let Some(body) = &w.body {
                if g.body.as_ref() != body.as_slice() {
                    wrong.push(format!(
                        "fetches[{at}]: body of {} bytes differs from the {} stated (first difference at {})",
                        g.body.len(),
                        body.len(),
                        g.body
                            .iter()
                            .zip(body)
                            .position(|(a, b)| a != b)
                            .unwrap_or_else(|| g.body.len().min(body.len()))
                    ));
                }
            }
        }
    }
    if wrong.is_empty() {
        Ok(Vec::new())
    } else {
        Err(wrong.join("\n"))
    }
}

/// Check the opened port's facts.
///
/// # Errors
/// A fact that does not hold, or one stated for another kind's port.
pub fn port(p: &PortFacts, opened: &OpenedPort) -> Result<(), String> {
    if let Some(want) = p.streams {
        match opened {
            OpenedPort::Export(port) if port.streams() == want => {}
            OpenedPort::Export(port) => {
                return Err(format!(
                    "port.streams: {:#x}, wanted {want:#x}",
                    port.streams()
                ))
            }
            _ => return Err("port.streams applies to an export port".to_owned()),
        }
    }
    if let Some(want) = &p.cred_headers {
        match opened {
            OpenedPort::Auth(port) => {
                let got: Vec<&str> = port.cred_headers().iter().map(|h| &**h).collect();
                if got != want.iter().map(String::as_str).collect::<Vec<_>>() {
                    return Err(format!("port.cred_headers: {got:?}, wanted {want:?}"));
                }
            }
            _ => return Err("port.cred_headers applies to an auth port".to_owned()),
        }
    }
    Ok(())
}

fn error_text(error: &PortError) -> (Option<&'static str>, u32, String) {
    match error {
        PortError::Refused { code, text, .. } => (Some("refused"), *code, text.to_string()),
        PortError::Failed { code, text, .. } => (Some("failed"), *code, text.to_string()),
        PortError::Call(call) => (None, 0, format!("{call:?}")),
    }
}

fn coded(
    what: &str,
    want_kind: &str,
    code: u32,
    text: Option<&str>,
    got: &PortError,
) -> Result<String, String> {
    let (kind, got_code, got_text) = error_text(got);
    if kind != Some(want_kind) || got_code != code {
        return Err(format!(
            "{what}: answered {} {got_code} `{got_text}`, wanted {want_kind} {code}",
            kind.unwrap_or("a call error")
        ));
    }
    if text.is_some_and(|t| !got_text.contains(t)) {
        return Err(format!(
            "{what}: text `{got_text}` does not contain `{}`",
            text.unwrap_or_default()
        ));
    }
    Ok(format!("{what}: {want_kind} {code} `{got_text}`"))
}

/// The FAILED answer's facts against the ones stated.
fn fail_facts(what: &str, want: &FailFacts, got: &PortError) -> Result<(), String> {
    let PortError::Failed {
        retry_after_s,
        backend_status,
        ..
    } = got
    else {
        return Ok(());
    };
    if want
        .retry_after_s
        .is_some_and(|s| Some(s) != *retry_after_s)
    {
        return Err(format!(
            "{what}: Retry-After fact {retry_after_s:?}, wanted {:?}",
            want.retry_after_s
        ));
    }
    if want
        .backend_status
        .is_some_and(|s| Some(s) != *backend_status)
    {
        return Err(format!(
            "{what}: backend status fact {backend_status:?}, wanted {:?}",
            want.backend_status
        ));
    }
    Ok(())
}

/// Drive `call` to the parked FETCH and cancel it there, through the loader's own cancellation path.
fn cancel<F: std::future::Future>(
    h: &Harness,
    parked: Option<&ParkedFetch>,
    what: &str,
    call: F,
) -> Result<String, String> {
    let parked = parked.ok_or_else(|| {
        format!("{what}: expects \"cancelled\" but the case states no needs.park")
    })?;
    h.cancel_at_fetch(parked, call);
    if parked.entered() && parked.cancelled() {
        Ok(format!("{what}: cancelled at the parked FETCH"))
    } else {
        Err(format!(
            "{what}: the call did not reach the parked FETCH and end there (entered {}, cancelled {})",
            parked.entered(),
            parked.cancelled()
        ))
    }
}

/// An export instance, then each delivery in order.
///
/// # Errors
/// What did not hold.
pub fn deliver(
    source: &Source,
    d: &Deliver,
    (needs, parked): (FakeNeeds, Option<ParkedFetch>),
    settings: &[u8],
) -> Result<Vec<String>, String> {
    let h = source
        .admit(needs)
        .map_err(|r| format!("the registry refused the image: {r}"))?;
    let port = h
        .open_export(&d.instance, settings)
        .map_err(|e| format!("open: {e:?}"))?;
    let mut facts = Vec::new();
    for (at, step) in d.steps.iter().enumerate() {
        let lines: Vec<&[u8]> = step.lines.iter().map(Vec::as_slice).collect();
        let what = format!("steps[{at}]");
        let mut cx = call_cx(Duration::from_secs(30));
        cx.request_id = step.delivery;
        if matches!(step.expect, Answer::Cancelled) {
            facts.push(cancel(
                &h,
                parked.as_ref(),
                &what,
                port.deliver(cx, step.stream, step.delivery, step.attempt, &lines),
            )?);
            continue;
        }
        let got = h.block_on(port.deliver(cx, step.stream, step.delivery, step.attempt, &lines));
        let fact = match (&step.expect, &got) {
            (
                Answer::Acked { accepted, custody },
                Ok(busbar_ports::export::Delivered::Acked {
                    accepted: got_accepted,
                    custody: got_custody,
                }),
            ) if accepted == got_accepted && custody.is_none_or(|c| c == got_custody.level) => {
                format!("{what}: acked {got_accepted}")
            }
            (
                Answer::Append { dest, accepted },
                Ok(busbar_ports::export::Delivered::Append {
                    dest: got_dest,
                    accepted: got_accepted,
                    ..
                }),
            ) if accepted == got_accepted && dest.is_none_or(|v| v == *got_dest) => {
                format!("{what}: append {got_accepted}")
            }
            (Answer::Refused { code, text }, Err(e)) => {
                coded(&what, "refused", *code, text.as_deref(), e)?
            }
            (Answer::Failed { code, text, facts }, Err(e)) => {
                let fact = coded(&what, "failed", *code, text.as_deref(), e)?;
                fail_facts(&what, facts, e)?;
                fact
            }
            (_, Ok(answer)) => return Err(format!("{what}: answered {answer:?}")),
            (_, Err(e)) => {
                let (kind, code, text) = error_text(e);
                return Err(format!(
                    "{what}: answered {} {code} `{text}`",
                    kind.unwrap_or("a call error")
                ));
            }
        };
        facts.push(fact);
    }
    facts.extend(observe(&d.observe, &h, &d.instance)?);
    drop(port);
    drop(h);
    Ok(facts)
}

fn query_pairs(url: &str) -> Vec<(String, String)> {
    let query = url.split_once('?').map_or("", |(_, q)| q);
    let query = query.split('#').next().unwrap_or_default();
    query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (percent_decode(k), percent_decode(v))
        })
        .collect()
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < bytes.len() => match (hex_digit(bytes[i + 1]), hex_digit(bytes[i + 2]))
            {
                (Some(hi), Some(lo)) => {
                    out.push((hi << 4) | lo);
                    i += 2;
                }
                _ => out.push(b'%'),
            },
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// RFC 4648 §5 base64url, no padding.
fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(chunk.get(1).copied().unwrap_or(0)) << 8)
            | u32::from(chunk.get(2).copied().unwrap_or(0));
        let take = chunk.len() + 1;
        for k in 0..take {
            out.push(char::from(ALPHABET[((n >> (18 - 6 * k)) & 63) as usize]));
        }
    }
    out
}

/// An auth instance, then each login step in order.
///
/// # Errors
/// What did not hold.
pub fn login(
    source: &Source,
    l: &Login,
    (needs, parked): (FakeNeeds, Option<ParkedFetch>),
    settings: &[u8],
) -> Result<Vec<String>, String> {
    let h = source
        .admit(needs)
        .map_err(|r| format!("the registry refused the image: {r}"))?;
    let port = h
        .open_auth(&l.instance, settings)
        .map_err(|e| format!("open: {e:?}"))?;
    let mut facts = Vec::new();
    let mut state: Option<SecureVec> = None;
    let mut challenges: Vec<(String, String)> = Vec::new();
    // Every BEGIN redirect's query so far, for `fresh`.
    let mut earlier: Vec<Vec<(String, String)>> = Vec::new();
    for (at, step) in l.steps.iter().enumerate() {
        let what = format!("steps[{at}]");
        let input = match &step.action {
            LoginAction::Begin {
                return_to,
                redirect_uri,
                state_key,
                nonce,
                connect,
                scope,
            } => LoginIn::Begin {
                return_to,
                redirect_uri,
                state_key,
                nonce,
                connect: connect.as_deref(),
                scope: scope.as_deref(),
                challenge: None,
                prior_grant: None,
            },
            LoginAction::Complete {
                callback_query,
                state: stated,
                redirect_uri,
                nonce,
                connect,
            } => LoginIn::Complete {
                callback_query,
                state: match (stated, &state) {
                    (Some(bytes), _) => bytes.as_slice(),
                    (None, Some(kept)) => kept.as_ref(),
                    (None, None) => {
                        return Err(format!(
                            "{what}: complete states no `state` and no earlier begin answered one"
                        ))
                    }
                },
                redirect_uri,
                nonce,
                connect: connect.as_deref(),
            },
            LoginAction::Credential { username, password } => {
                LoginIn::Credential { username, password }
            }
        };
        if matches!(step.expect, LoginExpect::Cancelled) {
            facts.push(cancel(
                &h,
                parked.as_ref(),
                &what,
                port.login(call_cx(Duration::from_secs(30)), input),
            )?);
            continue;
        }
        let got = h.block_on(port.login(call_cx(Duration::from_secs(30)), input));
        let fact = match (&step.expect, got) {
            (
                LoginExpect::Redirect {
                    prefix,
                    query,
                    present,
                    absent,
                    fresh,
                },
                Ok(LoginAnswer::Redirect { url, state: kept }),
            ) => {
                let mut bad = Vec::new();
                if prefix.as_deref().is_some_and(|p| !url.starts_with(p)) {
                    bad.push(format!("the URL does not start with {prefix:?}"));
                }
                let pairs = query_pairs(&url);
                for (name, value) in query {
                    if !pairs.iter().any(|(k, v)| k == name && v == value) {
                        bad.push(format!("query {name}={value} is not in the URL"));
                    }
                }
                for name in present {
                    if !pairs.iter().any(|(k, _)| k == name) {
                        bad.push(format!("query {name} is not in the URL"));
                    }
                }
                for name in absent {
                    if pairs.iter().any(|(k, _)| k == name) {
                        bad.push(format!("query {name} is in the URL"));
                    }
                }
                for name in fresh {
                    let value = pairs.iter().find(|(k, _)| k == name).map(|(_, v)| v);
                    match value {
                        None => bad.push(format!("query {name} is not in the URL")),
                        Some(v) => {
                            if earlier
                                .iter()
                                .any(|seen| seen.iter().any(|(k, w)| k == name && w == v))
                            {
                                bad.push(format!("query {name} repeats an earlier BEGIN's value"));
                            }
                        }
                    }
                }
                earlier.push(pairs.clone());
                challenges = pairs;
                state = Some(kept);
                if !bad.is_empty() {
                    return Err(format!("{what}: redirect {url}: {}", bad.join("; ")));
                }
                format!(
                    "{what}: redirect {}",
                    url.split('?').next().unwrap_or_default()
                )
            }
            (LoginExpect::Subject(subject), Ok(LoginAnswer::Identity(identity)))
                if identity.subject() == subject.as_str() =>
            {
                format!("{what}: identity {subject}")
            }
            (LoginExpect::Grant, Ok(LoginAnswer::Grant(_))) => format!("{what}: grant"),
            (LoginExpect::Refused { code, text }, Err(e)) => {
                coded(&what, "refused", *code, text.as_deref(), &e)?
            }
            (LoginExpect::Failed { code, text, facts }, Err(e)) => {
                let fact = coded(&what, "failed", *code, text.as_deref(), &e)?;
                fail_facts(&what, facts, &e)?;
                fact
            }
            (_, Ok(LoginAnswer::Identity(identity))) => {
                return Err(format!(
                    "{what}: answered identity `{}`",
                    identity.subject()
                ))
            }
            (_, Ok(LoginAnswer::Redirect { url, .. })) => {
                return Err(format!("{what}: answered a redirect to {url}"))
            }
            (_, Ok(LoginAnswer::Grant(_))) => return Err(format!("{what}: answered a grant")),
            (_, Err(e)) => {
                let (kind, code, text) = error_text(&e);
                return Err(format!(
                    "{what}: answered {} {code} `{text}`",
                    kind.unwrap_or("a call error")
                ));
            }
        };
        facts.push(fact);
    }
    if l.pkce {
        facts.push(pkce(&h, &challenges)?);
    }
    facts.extend(observe(&l.observe, &h, &l.instance)?);
    drop(port);
    drop(h);
    Ok(facts)
}

/// RFC 7636 S256 between the last BEGIN redirect's `code_challenge` and the `code_verifier` of the FETCH that
/// sent one.
fn pkce(h: &Harness, redirect: &[(String, String)]) -> Result<String, String> {
    let challenge = redirect
        .iter()
        .find(|(k, _)| k == "code_challenge")
        .map(|(_, v)| v.clone())
        .ok_or("pkce: the begin redirect carries no code_challenge")?;
    if redirect
        .iter()
        .find(|(k, _)| k == "code_challenge_method")
        .is_some_and(|(_, v)| v != "S256")
    {
        return Err("pkce: code_challenge_method is not S256".to_owned());
    }
    let fetched = h.needs().fetched();
    let verifier = fetched
        .iter()
        .find_map(|f| {
            let form = String::from_utf8_lossy(f.body.as_ref()).into_owned();
            query_pairs(&format!("?{form}"))
                .into_iter()
                .find(|(k, _)| k == "code_verifier")
                .map(|(_, v)| v)
        })
        .ok_or("pkce: no FETCH sent a code_verifier")?;
    if !(43..=128).contains(&verifier.len()) {
        return Err(format!(
            "pkce: a {}-character code_verifier (RFC 7636 §4.1: 43..=128)",
            verifier.len()
        ));
    }
    let derived = base64url(&busbar_contract::crypto::sha256(verifier.as_bytes()));
    if derived != challenge {
        return Err(
            "pkce: the code_challenge is not the S256 of the code_verifier sent".to_owned(),
        );
    }
    Ok("pkce: S256(code_verifier) is the code_challenge".to_owned())
}

/// The echo: serve the image on the host target, run the built-in client over each connection; then the same
/// against the corrupting mutant, which the client must catch.
///
/// # Errors
/// What did not hold.
pub fn echo(source: &Source, e: &Echo, settings: &[u8]) -> Result<Vec<String>, String> {
    use busbar_plugin_test::native_stream::MessageStreamSubject;
    let Source::Admitted(image) = source else {
        return Err("the echo runs over an admitted image".to_owned());
    };
    let limits = || echo_limits(Duration::from_secs(600));
    let messages: Vec<crate::echo::Message> = e
        .messages
        .iter()
        .map(|m| match m {
            EchoMessage::Text(bytes) => crate::echo::Message {
                binary: false,
                bytes: bytes.clone(),
            },
            EchoMessage::Binary(bytes) => crate::echo::Message {
                binary: true,
                bytes: bytes.clone(),
            },
        })
        .collect();
    let upgrade = crate::echo::Upgrade {
        head: &e.upgrade_head,
        accept_header: &e.accept_header,
        accept: &e.accept,
    };
    let mut facts = Vec::new();
    for mutant in [false, true] {
        let leg = if mutant { "mutant" } else { "subject" };
        let subject = MessageStreamSubject::over_admitted(settings, limits())
            .map_err(|f| format!("{leg}: the host target refused its limits: {f:?}"))?;
        let subject = if mutant { subject.mutant() } else { subject };
        let served = subject
            .serve_admitted((**image).clone())
            .map_err(|f| format!("{leg}: the host target did not start: {f:?}"))?;
        let mut caught = false;
        for connection in 0..e.connections {
            match crate::echo::exchange(
                served.addr(),
                &e.path,
                &upgrade,
                &messages,
                Duration::from_secs(60),
            ) {
                Ok(crate::echo::Outcome::Echoed) => {}
                Ok(crate::echo::Outcome::Mismatch { at, got }) if mutant => {
                    caught = true;
                    facts.push(format!(
                        "mutant: connection {connection} caught message {at} corrupted ({} bytes back)",
                        got.map_or(0, |m| m.bytes.len())
                    ));
                }
                Ok(crate::echo::Outcome::Mismatch { at, got }) => {
                    return Err(format!(
                    "subject: connection {connection}: message {at} did not come back exactly ({})",
                    got.map_or("nothing".to_owned(), |m| format!("{} bytes", m.bytes.len()))
                ))
                }
                Err(why) if mutant => {
                    caught = true;
                    facts.push(format!("mutant: connection {connection} failed: {why}"));
                }
                Err(why) => return Err(format!("subject: connection {connection}: {why}")),
            }
        }
        let report = served.finish();
        match (mutant, report) {
            (false, Ok(report)) => facts.push(format!(
                "subject: {} connections echoed by {} (clean)",
                report.connections, report.canonical_name
            )),
            (false, Err(report)) => {
                return Err(format!(
                    "subject: the host target ended unclean: {:?}",
                    report.first_failure
                ))
            }
            (true, _) if !caught => {
                return Err(
                    "mutant: the client did not catch the corrupted echo: the echo check is blind"
                        .to_owned(),
                )
            }
            (true, _) => {}
        }
    }
    Ok(facts)
}

/// A secret instance, then each resolve in order. `expected` holds each step's expected value with `{canary}`
/// planted (wiped on drop); every answer is released before the observations.
///
/// # Errors
/// What did not hold.
pub fn resolve(
    source: &Source,
    r: &Resolve,
    needs: FakeNeeds,
    settings: &[u8],
    references: &[SecureVec],
    expected: &[Option<SecureVec>],
) -> Result<Vec<String>, String> {
    let h = source
        .admit(needs)
        .map_err(|e| format!("the registry refused the image: {e}"))?;
    let port = h
        .open_secret(&r.instance, settings)
        .map_err(|e| format!("open: {e:?}"))?;
    let mut facts = Vec::new();
    for (at, step) in r.steps.iter().enumerate() {
        let what = format!("steps[{at}]");
        let got = h.block_on(port.resolve(call_cx(Duration::from_secs(30)), &references[at]));
        let fact = match (&step.expect, got) {
            (ResolveExpect::Value(_), Ok(answer)) => {
                let want = expected[at].as_ref().map_or(&[][..], |v| v.as_ref());
                if answer.value.as_ref() != want {
                    return Err(format!(
                        "{what}: resolved {} bytes, not the {} stated (values not shown)",
                        answer.value.len(),
                        want.len()
                    ));
                }
                format!("{what}: resolved the stated {} bytes", want.len())
            }
            (ResolveExpect::Refused { code, text }, Err(e)) => {
                coded(&what, "refused", *code, text.as_deref(), &e)?
            }
            (ResolveExpect::Failed { code, text, facts }, Err(e)) => {
                let fact = coded(&what, "failed", *code, text.as_deref(), &e)?;
                fail_facts(&what, facts, &e)?;
                fact
            }
            (_, Ok(answer)) => {
                return Err(format!(
                    "{what}: resolved {} bytes where a refusal or failure is stated",
                    answer.value.len()
                ))
            }
            (_, Err(e)) => {
                let (kind, code, text) = error_text(&e);
                return Err(format!(
                    "{what}: answered {} {code} `{text}`",
                    kind.unwrap_or("a call error")
                ));
            }
        };
        facts.push(fact);
    }
    facts.extend(observe(&r.observe, &h, &r.instance)?);
    drop(port);
    drop(h);
    Ok(facts)
}

/// The host-target limits the echo serves under (the transport repository's own native target's, so its
/// Autobahn legs see the same bounds).
fn echo_limits(run_timeout: Duration) -> busbar_plugin_test::native_stream::StreamLimits {
    busbar_plugin_test::native_stream::StreamLimits {
        header_bytes: 64 * 1024,
        header_fields: 128,
        stream_count: 64,
        messages: 1024,
        message_bytes: 64 * 1024 * 1024,
        assembly_bytes: 64 * 1024 * 1024,
        queued_bytes: 64 * 1024 * 1024,
        output_records: 1024,
        output_bytes: 64 * 1024 * 1024,
        wire_records: 1024,
        wire_bytes: 64 * 1024 * 1024,
        connections: 16,
        io_timeout: Duration::from_secs(30),
        run_timeout,
    }
}

/// Exercise the admitted transport's client role against a local Autobahn server.
/// # Errors
/// An invalid destination, an admission refusal, or a host exchange failure.
pub fn ws_client(args: &[std::ffi::OsString]) -> Result<(), String> {
    use busbar_plugin_test::native_stream::MessageStreamSubject;

    let [image, address, path] = args else {
        return Err("usage: busbar-plugin-conformance ws-client IMAGE ADDRESS PATH".to_owned());
    };
    let destination = address
        .to_str()
        .and_then(|s| s.parse::<std::net::SocketAddr>().ok())
        .filter(|addr| addr.ip().is_loopback() && addr.port() != 0)
        .ok_or_else(|| "ADDRESS must be a numeric loopback address with a port".to_owned())?;
    let path = path
        .to_str()
        .ok_or_else(|| "PATH must be UTF-8".to_owned())?;
    let settings =
        std::env::var("BUSBAR_CONFORMANCE_WS_SETTINGS").unwrap_or_else(|_| "{}".to_owned());
    let former: Vec<String> = std::env::var("BUSBAR_CONFORMANCE_FORMER_NAMES")
        .unwrap_or_default()
        .split(',')
        .filter(|word| !word.is_empty())
        .map(str::to_owned)
        .collect();
    let admitted = crate::image::admit(Path::new(image), &former).map_err(|err| err.to_string())?;
    let capture = path == "/getCaseCount";
    let response = MessageStreamSubject::over_admitted(
        settings.as_bytes(),
        echo_limits(Duration::from_secs(180)),
    )
    .and_then(|subject| subject.dial_admitted(admitted, destination, path, capture))
    .map_err(|failure| format!("client exchange: {failure:?}"))?;
    if capture {
        let count = response
            .as_deref()
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .and_then(|text| text.parse::<u32>().ok())
            .filter(|count| *count != 0)
            .ok_or_else(|| "Autobahn returned no positive case count".to_owned())?;
        println!("{count}");
    }
    Ok(())
}

/// `busbar-plugin-conformance ws-target <linked|signed-drop-in> IMAGE READY STOP REPORT <normal|mutant>`: the
/// transport repository's former native target (the third-party Autobahn suite's subject and mutant legs) over the
/// image admitted through the loader (trust: this image). It serves the echo on a numeric loopback listener,
/// writes the address to READY, serves until STOP exists (or the first failure, or two hours), then writes REPORT
/// (the same JSON fields the former target wrote). Both modes serve the admitted library and the mode is not
/// read: there is no other image outside the plugin's own build. Settings: `BUSBAR_CONFORMANCE_WS_SETTINGS`
/// (default `{}`); the header's former names: `BUSBAR_CONFORMANCE_FORMER_NAMES` (comma-separated).
///
/// # Errors
/// A usage error, an admission refusal, or an unclean run.
pub fn ws_target(args: &[String]) -> Result<(), String> {
    use busbar_plugin_test::native_stream::MessageStreamSubject;
    // The mode is the caller's label only: one arrival, one admitted library, so it is never read.
    let [_mode, image, ready, stop, report_path, leg] = args else {
        return Err(
            "usage: busbar-plugin-conformance ws-target linked|signed-drop-in IMAGE READY STOP REPORT normal|mutant"
                .to_owned(),
        );
    };
    let mutant = match leg.as_str() {
        "normal" => false,
        "mutant" => true,
        _ => return Err("the leg is normal or mutant".to_owned()),
    };
    let (ready, stop, report_path) = (Path::new(ready), Path::new(stop), Path::new(report_path));
    if ready.exists() || stop.exists() || report_path.exists() {
        return Err("READY, STOP and REPORT must be fresh paths".to_owned());
    }
    let settings =
        std::env::var("BUSBAR_CONFORMANCE_WS_SETTINGS").unwrap_or_else(|_| "{}".to_owned());
    let former: Vec<String> = std::env::var("BUSBAR_CONFORMANCE_FORMER_NAMES")
        .unwrap_or_default()
        .split(',')
        .filter(|w| !w.is_empty())
        .map(str::to_owned)
        .collect();
    let admitted = crate::image::admit(Path::new(image), &former).map_err(|e| e.to_string())?;
    let run_timeout = Duration::from_secs(7200);
    let subject =
        MessageStreamSubject::over_admitted(settings.as_bytes(), echo_limits(run_timeout))
            .map_err(|f| format!("subject: {f:?}"))?;
    let subject = if mutant { subject.mutant() } else { subject };
    let served = subject
        .serve_admitted(admitted)
        .map_err(|f| format!("admission/start: {f:?}"))?;
    let pending = ready.with_extension("pending");
    std::fs::write(&pending, format!("{}\n", served.addr())).map_err(|e| e.to_string())?;
    std::fs::rename(&pending, ready).map_err(|e| e.to_string())?;
    let deadline = std::time::Instant::now() + run_timeout;
    // The harness signals STOP by creating a file; this is the former target's own wait.
    while !stop.exists()
        && served.report().first_failure.is_none()
        && std::time::Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(50));
    }
    let (report, clean) = match served.finish() {
        Ok(report) => (report, true),
        Err(report) => (*report, false),
    };
    let text = |v: Option<&str>| v.map_or("null".to_owned(), crate::node::json_string);
    let json = format!(
        "{{\n  \"subject\": {},\n  \"image\": {},\n  \"canonical_name\": {},\n  \"library_sha256\": {},\n  \"package_sha256\": {},\n  \"connections\": {},\n  \"mutations\": {},\n  \"first_failure\": {},\n  \"joined\": true,\n  \"clean\": {clean}\n}}\n",
        crate::node::json_string(report.subject),
        crate::node::json_string(report.image),
        crate::node::json_string(&report.canonical_name),
        text(report.library_sha256.as_deref()),
        text(report.package_sha256.as_deref()),
        report.connections,
        report.mutations,
        text(report.first_failure.map(|f| format!("{f:?}")).as_deref()),
    );
    std::fs::write(report_path, json).map_err(|e| e.to_string())?;
    if clean {
        Ok(())
    } else {
        Err("native target failed; see report".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_is_rfc_7636_appendix_b() {
        // RFC 7636 Appendix B: the verifier and the S256 challenge it gives.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert_eq!(
            base64url(&busbar_contract::crypto::sha256(verifier.as_bytes())),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn query_pairs_decode() {
        assert_eq!(
            query_pairs("https://x/a?code_challenge=ab%2Bc&x=1+2#f"),
            vec![
                ("code_challenge".to_owned(), "ab+c".to_owned()),
                ("x".to_owned(), "1 2".to_owned())
            ]
        );
    }
}
