// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The cases a plugin's former test-kit tests become (format `busbar.conformance.cases/1`, additions): the R131
//! source scan (`[source]`), file fixtures and the wipe canary (`[[files]]`, `{canary}`, `{file:<name>}`),
//! observations a case asserts on what core saw (`observe`: log lines, undeclared error numbers, scrub
//! registrations, records, settled write-backs, OPEN/FETCH destinations, declared endpoints, the exact bytes of
//! every FETCH request, and the wipe proof), port facts (`port`), export deliveries (`[[deliver]]`), auth logins
//! (`[[login]]`) and the transport message echo (`[[echo]]`). Data only, like the rest of the file.

use super::{
    code, index, join, opt_bool, opt_bytes, opt_str, opt_u32, opt_u64, pairs, req, req_str,
    settings, strings, tables, Error, Needs, Node,
};
use crate::node::error;
use busbar_contract::secure::SecureVec;

/// The top-level keys this module reads.
pub const TOP: [&str; 6] = ["source", "files", "deliver", "login", "echo", "resolve"];

/// The token a secret value or file content states to receive the run's wipe canary.
pub const CANARY: &str = "{canary}";

#[derive(Default)]
pub struct More {
    /// `[source] dir`: the plugin's source tree, relative to the cases file's directory (R131 scan).
    pub source: Option<String>,
    pub files: Vec<FileFixture>,
    pub deliver: Vec<Deliver>,
    pub login: Vec<Login>,
    pub echo: Vec<Echo>,
    pub resolve: Vec<Resolve>,
}

/// A file the runner writes, per case, into the case's own scratch directory before the image is admitted.
/// `{file:<name>}` in settings is replaced with its path, `{dir}` with the directory.
pub struct FileFixture {
    pub name: String,
    /// The bytes; a `{canary}` inside is replaced with the run's wipe canary.
    pub contents: Vec<u8>,
}

/// One expected log line: every stated field must hold; `count` lines must match (default: at least one).
pub struct LogExpect {
    pub level: Option<u32>,
    pub contains: Option<String>,
    pub code: Option<String>,
    pub count: Option<u64>,
}

/// One expected FETCH request (method and URL always; headers and body when stated, exactly).
pub struct FetchExpect {
    pub method: String,
    pub url: String,
    pub headers: Option<Vec<(String, Vec<u8>)>>,
    pub body: Option<Vec<u8>>,
}

/// One RECORD row an observation names: (instance, key, value).
pub type RecordRow = (String, Vec<u8>, Vec<u8>);

/// What a case asserts on what core saw after its calls (each stated field; an absent one is not checked).
#[derive(Default)]
pub struct Observe {
    pub logs: Vec<LogExpect>,
    /// No log line beyond those `logs` names.
    pub only_logs: bool,
    /// How many error numbers the plugin raised that its describe did not declare.
    pub undeclared_errors: Option<u64>,
    /// How many resolved secrets custody registered for scrubbing.
    pub scrub_slots: Option<u64>,
    /// The exact RECORD rows held at the end: (instance, key, value).
    pub records: Option<Vec<RecordRow>>,
    /// Whether the open wrote settled settings back to core.
    pub settled: Option<bool>,
    /// The exact OPEN/FETCH destinations, in order: (`open`|`fetch`, dest or URL). Empty = no network.
    pub seen: Option<Vec<(String, String)>>,
    /// The exact endpoints the plugin's check declared: (`open`|`fetch`, dest, flags if stated).
    pub endpoints: Option<Vec<(String, String, Option<u32>)>>,
    /// The exact FETCH requests, in order.
    pub fetches: Option<Vec<FetchExpect>>,
    /// The wipe proof: after the case and every owner core held are dropped, no copy of the canary is left in
    /// the process's memory (Linux; elsewhere the case fails as not provable).
    pub wipe: bool,
}

impl Observe {
    /// Whether nothing but `wipe` is stated (what a suite or migrate case, whose harness the suite owns, takes).
    pub fn wipe_only(&self) -> bool {
        self.logs.is_empty()
            && !self.only_logs
            && self.undeclared_errors.is_none()
            && self.scrub_slots.is_none()
            && self.records.is_none()
            && self.settled.is_none()
            && self.seen.is_none()
            && self.endpoints.is_none()
            && self.fetches.is_none()
    }
}

/// A suite or migrate case's `observe`: `wipe` only.
pub fn wipe_observe(n: Option<&Node>, at: &str) -> Result<Observe, Error> {
    let o = observe(n, at)?;
    if !o.wipe_only() {
        return Err(error(
            at,
            "a suite or migrate case runs its own harness: only `wipe` applies here",
        ));
    }
    Ok(o)
}

/// Facts of the opened port.
#[derive(Default)]
pub struct PortFacts {
    /// An export port's stream mask, exactly.
    pub streams: Option<u32>,
    /// An auth port's credential header names, exactly, in order.
    pub cred_headers: Option<Vec<String>>,
}

/// The facts a FAILED answer states, each compared when stated.
#[derive(Default)]
pub struct FailFacts {
    /// FACT_RETRY_AFTER_S.
    pub retry_after_s: Option<u64>,
    /// FACT_BACKEND_STATUS.
    pub backend_status: Option<u64>,
}

fn fail_facts(e: &Node, at: &str) -> Result<FailFacts, Error> {
    Ok(FailFacts {
        retry_after_s: opt_u64(e, at, "retry_after_s")?,
        backend_status: opt_u64(e, at, "backend_status")?,
    })
}

pub enum Answer {
    /// `expect = "cancelled"`: the call reaches the parked FETCH (`needs.park`) and is cancelled there.
    Cancelled,
    Acked {
        accepted: u64,
        custody: Option<u32>,
    },
    Append {
        dest: Option<u32>,
        accepted: u64,
    },
    Refused {
        code: u32,
        text: Option<String>,
    },
    Failed {
        code: u32,
        text: Option<String>,
        facts: FailFacts,
    },
}

pub struct DeliverStep {
    pub stream: u32,
    pub delivery: u64,
    pub attempt: u32,
    pub lines: Vec<Vec<u8>>,
    pub expect: Answer,
}

/// An export instance opened with `settings`, then `steps` delivered in order.
pub struct Deliver {
    pub name: String,
    pub instance: String,
    pub settings: SecureVec,
    pub needs: Needs,
    pub steps: Vec<DeliverStep>,
    pub observe: Observe,
}

pub enum LoginAction {
    Begin {
        return_to: String,
        redirect_uri: String,
        state_key: String,
        nonce: String,
        connect: Option<String>,
        scope: Option<String>,
    },
    Complete {
        callback_query: String,
        /// `None` = the STATE the previous BEGIN answered (sealed by core and handed back).
        state: Option<Vec<u8>>,
        redirect_uri: String,
        nonce: String,
        connect: Option<String>,
    },
    Credential {
        username: String,
        password: SecureVec,
    },
}

pub enum LoginExpect {
    /// `expect = "cancelled"`: the step reaches the parked FETCH (`needs.park`) and is cancelled there.
    Cancelled,
    Redirect {
        prefix: Option<String>,
        query: Vec<(String, String)>,
        present: Vec<String>,
        absent: Vec<String>,
        /// Query parameters whose value must differ from the same parameter in every earlier BEGIN redirect of this
        /// login (each BEGIN draws a fresh one, e.g. `code_challenge`, `state`).
        fresh: Vec<String>,
    },
    Subject(String),
    Grant,
    Refused {
        code: u32,
        text: Option<String>,
    },
    Failed {
        code: u32,
        text: Option<String>,
        facts: FailFacts,
    },
}

pub struct LoginStep {
    pub action: LoginAction,
    pub expect: LoginExpect,
}

/// An auth instance opened with `settings`, then each login step in order.
pub struct Login {
    pub name: String,
    pub instance: String,
    pub settings: SecureVec,
    pub needs: Needs,
    pub steps: Vec<LoginStep>,
    /// RFC 7636 S256: the BEGIN redirect's `code_challenge` is the S256 of the `code_verifier` the token FETCH
    /// sent, and that verifier is the plugin's own (not a value core passed).
    pub pkce: bool,
    pub observe: Observe,
}

impl Login {
    /// Whether a step expects the login to complete: the plugin answers an identity (`expect = { subject }`) or a
    /// grant (`expect = "grant"`). A passing case that states one has completed a login.
    pub fn completes(&self) -> bool {
        self.steps
            .iter()
            .any(|s| matches!(s.expect, LoginExpect::Subject(_) | LoginExpect::Grant))
    }
}

pub enum EchoMessage {
    Text(Vec<u8>),
    Binary(Vec<u8>),
}

/// The message echo over the transport's adopted HTTP upgrade (RFC 6455 framing on the wire), with the built-in
/// client, then the same run against the corrupting mutant, which the client must catch. The upgrade's protocol
/// words are the case's: the request head's header lines (`upgrade_head`) and the header the `101` answer must
/// carry (`accept_header`) with its exact value (`accept`).
pub struct Echo {
    pub name: String,
    pub settings: SecureVec,
    pub path: String,
    pub upgrade_head: Vec<String>,
    pub accept_header: String,
    pub accept: String,
    pub messages: Vec<EchoMessage>,
    pub connections: u32,
}

pub fn parse(root: &Node, kind: &str) -> Result<More, Error> {
    let source = match root.get("source") {
        None => None,
        Some(s) => {
            s.only("source", &["dir"])?;
            Some(req_str(s, "source", "dir")?)
        }
    };
    let mut files = Vec::new();
    for (i, f) in tables(root, "", "files")?.iter().enumerate() {
        let at = index("files", i);
        f.only(&at, &["name", "contents"])?;
        let name = req_str(f, &at, "name")?;
        if name.is_empty() || name.contains(['/', '\\']) || name.starts_with('.') {
            return Err(error(&join(&at, "name"), "a plain file name"));
        }
        files.push(FileFixture {
            name,
            contents: req(f, &at, "contents")?.as_bytes(&join(&at, "contents"))?,
        });
    }
    let only_for = |key: &str, want: &str| -> Result<(), Error> {
        if root.get(key).is_some() && kind != want {
            return Err(error(key, format!("`{key}` cases are for kind `{want}`")));
        }
        Ok(())
    };
    only_for("deliver", "export")?;
    only_for("login", "auth")?;
    only_for("echo", "transport")?;
    only_for("resolve", "secret")?;
    let deliver = tables(root, "", "deliver")?
        .iter()
        .enumerate()
        .map(|(i, n)| deliver(n, &index("deliver", i)))
        .collect::<Result<Vec<_>, _>>()?;
    let login = tables(root, "", "login")?
        .iter()
        .enumerate()
        .map(|(i, n)| login(n, &index("login", i)))
        .collect::<Result<Vec<_>, _>>()?;
    let echo = tables(root, "", "echo")?
        .iter()
        .enumerate()
        .map(|(i, n)| echo(n, &index("echo", i)))
        .collect::<Result<Vec<_>, _>>()?;
    let resolve = tables(root, "", "resolve")?
        .iter()
        .enumerate()
        .map(|(i, n)| resolve(n, &index("resolve", i)))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(More {
        source,
        files,
        deliver,
        login,
        echo,
        resolve,
    })
}

/// `deployment`: 16 bytes.
pub fn deployment(n: Option<&Node>, at: &str) -> Result<Option<Vec<u8>>, Error> {
    let Some(n) = n else {
        return Ok(None);
    };
    let bytes = n.as_bytes(at)?;
    if bytes.len() != 16 {
        return Err(error(at, "a deployment id is 16 bytes"));
    }
    Ok(Some(bytes))
}

/// An array of 16-bit tags.
pub fn tags(n: Option<&Node>, at: &str) -> Result<Vec<u16>, Error> {
    let Some(n) = n else {
        return Ok(Vec::new());
    };
    n.as_array(at)?
        .iter()
        .enumerate()
        .map(|(i, t)| {
            let at = index(at, i);
            u16::try_from(t.as_u64(&at)?).map_err(|_| error(&at, "a tag fits 16 bits"))
        })
        .collect()
}

fn level(n: &Node, at: &str) -> Result<u32, Error> {
    match n {
        Node::Str(s) => match s.as_str() {
            "error" => Ok(1),
            "warn" => Ok(2),
            "info" => Ok(3),
            "debug" => Ok(4),
            "trace" => Ok(5),
            other => Err(error(
                at,
                format!("`{other}` is not error|warn|info|debug|trace"),
            )),
        },
        other => u32::try_from(other.as_u64(at)?).map_err(|_| error(at, "a level is 1..=5")),
    }
}

fn op_word(n: &Node, at: &str) -> Result<String, Error> {
    let op = n.as_str(at)?;
    if op != "open" && op != "fetch" {
        return Err(error(at, format!("`{op}` is not open|fetch")));
    }
    Ok(op.to_owned())
}

pub fn observe(n: Option<&Node>, at: &str) -> Result<Observe, Error> {
    let Some(n) = n else {
        return Ok(Observe::default());
    };
    n.only(
        at,
        &[
            "logs",
            "only_logs",
            "undeclared_errors",
            "scrub_slots",
            "records",
            "settled",
            "seen",
            "endpoints",
            "fetches",
            "wipe",
        ],
    )?;
    let mut logs = Vec::new();
    for (i, l) in tables(n, at, "logs")?.iter().enumerate() {
        let l_at = index(&join(at, "logs"), i);
        l.only(&l_at, &["level", "contains", "code", "count"])?;
        logs.push(LogExpect {
            level: l
                .get("level")
                .map(|v| level(v, &join(&l_at, "level")))
                .transpose()?,
            contains: opt_str(l, &l_at, "contains")?,
            code: opt_str(l, &l_at, "code")?,
            count: opt_u64(l, &l_at, "count")?,
        });
    }
    let records = match n.get("records") {
        None => None,
        Some(_) => {
            let mut rows = Vec::new();
            for (i, r) in tables(n, at, "records")?.iter().enumerate() {
                let r_at = index(&join(at, "records"), i);
                r.only(&r_at, &["instance", "key", "value"])?;
                rows.push((
                    req_str(r, &r_at, "instance")?,
                    req(r, &r_at, "key")?.as_bytes(&join(&r_at, "key"))?,
                    req(r, &r_at, "value")?.as_bytes(&join(&r_at, "value"))?,
                ));
            }
            Some(rows)
        }
    };
    let seen = match n.get("seen") {
        None => None,
        Some(_) => {
            let mut rows = Vec::new();
            for (i, s) in tables(n, at, "seen")?.iter().enumerate() {
                let s_at = index(&join(at, "seen"), i);
                s.only(&s_at, &["op", "dest"])?;
                rows.push((
                    op_word(req(s, &s_at, "op")?, &join(&s_at, "op"))?,
                    req_str(s, &s_at, "dest")?,
                ));
            }
            Some(rows)
        }
    };
    let endpoints = match n.get("endpoints") {
        None => None,
        Some(_) => {
            let mut rows = Vec::new();
            for (i, e) in tables(n, at, "endpoints")?.iter().enumerate() {
                let e_at = index(&join(at, "endpoints"), i);
                e.only(&e_at, &["op", "dest", "flags"])?;
                rows.push((
                    op_word(req(e, &e_at, "op")?, &join(&e_at, "op"))?,
                    req_str(e, &e_at, "dest")?,
                    opt_u32(e, &e_at, "flags")?,
                ));
            }
            Some(rows)
        }
    };
    let fetches = match n.get("fetches") {
        None => None,
        Some(_) => {
            let mut rows = Vec::new();
            for (i, f) in tables(n, at, "fetches")?.iter().enumerate() {
                let f_at = index(&join(at, "fetches"), i);
                f.only(&f_at, &["method", "url", "headers", "body"])?;
                rows.push(FetchExpect {
                    method: opt_str(f, &f_at, "method")?.unwrap_or_else(|| "GET".to_owned()),
                    url: req_str(f, &f_at, "url")?,
                    headers: f
                        .get("headers")
                        .map(|_| pairs(f, &f_at, "headers"))
                        .transpose()?,
                    body: f
                        .get("body")
                        .map(|b| b.as_bytes(&join(&f_at, "body")))
                        .transpose()?,
                });
            }
            Some(rows)
        }
    };
    Ok(Observe {
        logs,
        only_logs: opt_bool(n, at, "only_logs")?.unwrap_or(false),
        undeclared_errors: opt_u64(n, at, "undeclared_errors")?,
        scrub_slots: opt_u64(n, at, "scrub_slots")?,
        records,
        settled: opt_bool(n, at, "settled")?,
        seen,
        endpoints,
        fetches,
        wipe: opt_bool(n, at, "wipe")?.unwrap_or(false),
    })
}

pub fn port_facts(n: Option<&Node>, at: &str) -> Result<PortFacts, Error> {
    let Some(n) = n else {
        return Ok(PortFacts::default());
    };
    n.only(at, &["streams", "cred_headers"])?;
    Ok(PortFacts {
        streams: opt_u32(n, at, "streams")?,
        cred_headers: n
            .get("cred_headers")
            .map(|_| strings(n, at, "cred_headers"))
            .transpose()?,
    })
}

fn coded(n: &Node, at: &str, key: &str) -> Result<(u32, Option<String>), Error> {
    Ok((
        code(req(n, at, key)?, &join(at, key))?,
        opt_str(n, at, "text")?,
    ))
}

fn deliver(n: &Node, at: &str) -> Result<Deliver, Error> {
    n.only(
        at,
        &["name", "instance", "settings", "needs", "steps", "observe"],
    )?;
    let mut steps = Vec::new();
    for (i, s) in tables(n, at, "steps")?.iter().enumerate() {
        let s_at = index(&join(at, "steps"), i);
        s.only(&s_at, &["stream", "delivery", "attempt", "lines", "expect"])?;
        let lines = match s.get("lines") {
            None => Vec::new(),
            Some(l) => l
                .as_array(&join(&s_at, "lines"))?
                .iter()
                .enumerate()
                .map(|(k, line)| line.as_bytes(&index(&join(&s_at, "lines"), k)))
                .collect::<Result<Vec<_>, _>>()?,
        };
        let e_at = join(&s_at, "expect");
        let e = req(s, &s_at, "expect")?;
        let expect = if matches!(e, Node::Str(w) if w == "cancelled") {
            Answer::Cancelled
        } else {
            e.only(
                &e_at,
                &[
                    "acked",
                    "custody",
                    "append",
                    "dest",
                    "refused",
                    "failed",
                    "text",
                    "retry_after_s",
                    "backend_status",
                ],
            )?;
            if let Some(a) = e.get("acked") {
                Answer::Acked {
                    accepted: a.as_u64(&join(&e_at, "acked"))?,
                    custody: opt_u32(e, &e_at, "custody")?,
                }
            } else if let Some(a) = e.get("append") {
                Answer::Append {
                    dest: opt_u32(e, &e_at, "dest")?,
                    accepted: a.as_u64(&join(&e_at, "append"))?,
                }
            } else if e.get("refused").is_some() {
                let (code, text) = coded(e, &e_at, "refused")?;
                Answer::Refused { code, text }
            } else if e.get("failed").is_some() {
                let (code, text) = coded(e, &e_at, "failed")?;
                Answer::Failed {
                    code,
                    text,
                    facts: fail_facts(e, &e_at)?,
                }
            } else {
                return Err(error(
                    &e_at,
                    "state one of acked, append, refused, failed (or \"cancelled\")",
                ));
            }
        };
        steps.push(DeliverStep {
            stream: req(s, &s_at, "stream")?
                .as_u64(&join(&s_at, "stream"))
                .and_then(|v| {
                    u32::try_from(v).map_err(|_| error(&join(&s_at, "stream"), "fits 32 bits"))
                })?,
            delivery: opt_u64(s, &s_at, "delivery")?.unwrap_or(1),
            attempt: opt_u32(s, &s_at, "attempt")?.unwrap_or(1),
            lines,
            expect,
        });
    }
    if steps.is_empty() {
        return Err(error(&join(at, "steps"), "state at least one delivery"));
    }
    Ok(Deliver {
        name: req_str(n, at, "name")?,
        instance: opt_str(n, at, "instance")?.unwrap_or_else(|| "conformance".to_owned()),
        settings: SecureVec::from(settings(n, at, "settings")?),
        needs: super::needs(n.get("needs"), &join(at, "needs"))?,
        steps,
        observe: observe(n.get("observe"), &join(at, "observe"))?,
    })
}

fn login(n: &Node, at: &str) -> Result<Login, Error> {
    n.only(
        at,
        &[
            "name", "instance", "settings", "needs", "steps", "pkce", "observe",
        ],
    )?;
    let mut steps = Vec::new();
    for (i, s) in tables(n, at, "steps")?.iter().enumerate() {
        let s_at = index(&join(at, "steps"), i);
        s.only(&s_at, &["begin", "complete", "credential", "expect"])?;
        let action = match (s.get("begin"), s.get("complete"), s.get("credential")) {
            (Some(b), None, None) => {
                let b_at = join(&s_at, "begin");
                b.only(
                    &b_at,
                    &[
                        "return_to",
                        "redirect_uri",
                        "state_key",
                        "nonce",
                        "connect",
                        "scope",
                    ],
                )?;
                LoginAction::Begin {
                    return_to: opt_str(b, &b_at, "return_to")?.unwrap_or_else(|| "/".to_owned()),
                    redirect_uri: req_str(b, &b_at, "redirect_uri")?,
                    state_key: opt_str(b, &b_at, "state_key")?
                        .unwrap_or_else(|| "conformance-state".to_owned()),
                    nonce: opt_str(b, &b_at, "nonce")?
                        .unwrap_or_else(|| "conformance-nonce".to_owned()),
                    connect: opt_str(b, &b_at, "connect")?,
                    scope: opt_str(b, &b_at, "scope")?,
                }
            }
            (None, Some(c), None) => {
                let c_at = join(&s_at, "complete");
                c.only(
                    &c_at,
                    &[
                        "callback_query",
                        "state",
                        "redirect_uri",
                        "nonce",
                        "connect",
                    ],
                )?;
                LoginAction::Complete {
                    callback_query: req_str(c, &c_at, "callback_query")?,
                    state: c
                        .get("state")
                        .map(|v| v.as_bytes(&join(&c_at, "state")))
                        .transpose()?,
                    redirect_uri: req_str(c, &c_at, "redirect_uri")?,
                    nonce: opt_str(c, &c_at, "nonce")?
                        .unwrap_or_else(|| "conformance-nonce".to_owned()),
                    connect: opt_str(c, &c_at, "connect")?,
                }
            }
            (None, None, Some(c)) => {
                let c_at = join(&s_at, "credential");
                c.only(&c_at, &["username", "password"])?;
                LoginAction::Credential {
                    username: req_str(c, &c_at, "username")?,
                    password: SecureVec::from(opt_bytes(c, &c_at, "password")?),
                }
            }
            _ => {
                return Err(error(
                    &s_at,
                    "a step is exactly one of begin, complete, credential",
                ))
            }
        };
        let e_at = join(&s_at, "expect");
        let expect = match req(s, &s_at, "expect")? {
            Node::Str(w) if w == "grant" => LoginExpect::Grant,
            Node::Str(w) if w == "cancelled" => LoginExpect::Cancelled,
            e => {
                e.only(
                    &e_at,
                    &[
                        "redirect",
                        "subject",
                        "refused",
                        "failed",
                        "text",
                        "retry_after_s",
                        "backend_status",
                    ],
                )?;
                if let Some(r) = e.get("redirect") {
                    let r_at = join(&e_at, "redirect");
                    r.only(&r_at, &["prefix", "query", "present", "absent", "fresh"])?;
                    let mut query = Vec::new();
                    for (name, value) in pairs(r, &r_at, "query")? {
                        let value = String::from_utf8(value)
                            .map_err(|_| error(&join(&r_at, "query"), "query values are text"))?;
                        query.push((name, value));
                    }
                    LoginExpect::Redirect {
                        prefix: opt_str(r, &r_at, "prefix")?,
                        query,
                        present: strings(r, &r_at, "present")?,
                        absent: strings(r, &r_at, "absent")?,
                        fresh: strings(r, &r_at, "fresh")?,
                    }
                } else if let Some(subject) = opt_str(e, &e_at, "subject")? {
                    LoginExpect::Subject(subject)
                } else if e.get("refused").is_some() {
                    let (code, text) = coded(e, &e_at, "refused")?;
                    LoginExpect::Refused { code, text }
                } else if e.get("failed").is_some() {
                    let (code, text) = coded(e, &e_at, "failed")?;
                    LoginExpect::Failed {
                        code,
                        text,
                        facts: fail_facts(e, &e_at)?,
                    }
                } else {
                    return Err(error(
                        &e_at,
                        "state one of redirect, subject, refused, failed (or \"grant\")",
                    ));
                }
            }
        };
        steps.push(LoginStep { action, expect });
    }
    if steps.is_empty() {
        return Err(error(&join(at, "steps"), "state at least one login step"));
    }
    Ok(Login {
        name: req_str(n, at, "name")?,
        instance: opt_str(n, at, "instance")?.unwrap_or_else(|| "conformance".to_owned()),
        settings: SecureVec::from(settings(n, at, "settings")?),
        needs: super::needs(n.get("needs"), &join(at, "needs"))?,
        steps,
        pkce: opt_bool(n, at, "pkce")?.unwrap_or(false),
        observe: observe(n.get("observe"), &join(at, "observe"))?,
    })
}

fn echo(n: &Node, at: &str) -> Result<Echo, Error> {
    n.only(
        at,
        &[
            "name",
            "settings",
            "path",
            "upgrade_head",
            "accept_header",
            "accept",
            "messages",
            "connections",
        ],
    )?;
    let head_at = join(at, "upgrade_head");
    if n.get("upgrade_head").is_none() {
        return Err(error(
            &head_at,
            "missing: the upgrade request's header lines (`Name: value`, at least one); the runner sends only these",
        ));
    }
    let upgrade_head = strings(n, at, "upgrade_head")?;
    if upgrade_head.is_empty() {
        return Err(error(&head_at, "state at least one header line"));
    }
    for (i, line) in upgrade_head.iter().enumerate() {
        let line_at = index(&head_at, i);
        let Some((name, _)) = line.split_once(':') else {
            return Err(error(&line_at, "a `Name: value` header line"));
        };
        if line.contains(['\r', '\n']) || !header_name(name) {
            return Err(error(
                &line_at,
                "a `Name: value` header line: a token name, no CR or LF",
            ));
        }
        if name.eq_ignore_ascii_case("host") {
            return Err(error(&line_at, "the runner writes `Host` itself"));
        }
    }
    let Some(accept_header) = opt_str(n, at, "accept_header")? else {
        return Err(error(
            &join(at, "accept_header"),
            "missing: the header name the upgrade's `101` answer must carry",
        ));
    };
    if !header_name(&accept_header) {
        return Err(error(&join(at, "accept_header"), "a header name (a token)"));
    }
    let Some(accept) = opt_str(n, at, "accept")? else {
        return Err(error(
            &join(at, "accept"),
            "missing: the exact value of `accept_header` in the `101` answer",
        ));
    };
    if accept.is_empty() || accept.contains(['\r', '\n']) || accept.trim() != accept {
        return Err(error(
            &join(at, "accept"),
            "a header value: not empty, no CR or LF, no surrounding spaces",
        ));
    }
    let mut messages = Vec::new();
    for (i, m) in tables(n, at, "messages")?.iter().enumerate() {
        let m_at = index(&join(at, "messages"), i);
        m.only(&m_at, &["text", "binary"])?;
        messages.push(match (m.get("text"), m.get("binary")) {
            (Some(t), None) => {
                let bytes = t.as_bytes(&join(&m_at, "text"))?;
                if std::str::from_utf8(&bytes).is_err() {
                    return Err(error(&join(&m_at, "text"), "a text message is UTF-8"));
                }
                EchoMessage::Text(bytes)
            }
            (None, Some(b)) => EchoMessage::Binary(b.as_bytes(&join(&m_at, "binary"))?),
            _ => return Err(error(&m_at, "a message is exactly one of text, binary")),
        });
    }
    if messages.is_empty() {
        return Err(error(&join(at, "messages"), "state at least one message"));
    }
    let connections = opt_u32(n, at, "connections")?.unwrap_or(1);
    if !(1..=16).contains(&connections) {
        return Err(error(&join(at, "connections"), "1..=16"));
    }
    Ok(Echo {
        name: req_str(n, at, "name")?,
        settings: SecureVec::from(settings(n, at, "settings")?),
        path: opt_str(n, at, "path")?.unwrap_or_else(|| "/".to_owned()),
        upgrade_head,
        accept_header,
        accept,
        messages,
        connections,
    })
}

/// An HTTP header name: a nonempty RFC 9110 token.
fn header_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c))
}

pub enum ResolveExpect {
    /// The resolved bytes, exactly (`{canary}` allowed).
    Value(Vec<u8>),
    Refused {
        code: u32,
        text: Option<String>,
    },
    Failed {
        code: u32,
        text: Option<String>,
        facts: FailFacts,
    },
}

pub struct ResolveStep {
    /// The reference bytes the port is given (the SourceReference JSON, e.g. `{"path":"{file:token}"}`).
    pub reference: Vec<u8>,
    pub expect: ResolveExpect,
}

/// A secret instance, then each resolve in order; the answers are released before the observations.
pub struct Resolve {
    pub name: String,
    pub instance: String,
    pub settings: SecureVec,
    pub needs: Needs,
    pub steps: Vec<ResolveStep>,
    pub observe: Observe,
}

fn resolve(n: &Node, at: &str) -> Result<Resolve, Error> {
    n.only(
        at,
        &["name", "instance", "settings", "needs", "steps", "observe"],
    )?;
    let mut steps = Vec::new();
    for (i, s) in tables(n, at, "steps")?.iter().enumerate() {
        let s_at = index(&join(at, "steps"), i);
        s.only(&s_at, &["reference", "expect"])?;
        let e_at = join(&s_at, "expect");
        let e = req(s, &s_at, "expect")?;
        e.only(
            &e_at,
            &[
                "value",
                "refused",
                "failed",
                "text",
                "retry_after_s",
                "backend_status",
            ],
        )?;
        let expect = if let Some(v) = e.get("value") {
            ResolveExpect::Value(v.as_bytes(&join(&e_at, "value"))?)
        } else if e.get("refused").is_some() {
            let (code, text) = coded(e, &e_at, "refused")?;
            ResolveExpect::Refused { code, text }
        } else if e.get("failed").is_some() {
            let (code, text) = coded(e, &e_at, "failed")?;
            ResolveExpect::Failed {
                code,
                text,
                facts: fail_facts(e, &e_at)?,
            }
        } else {
            return Err(error(&e_at, "state one of value, refused, failed"));
        };
        steps.push(ResolveStep {
            reference: req(s, &s_at, "reference")?.as_bytes(&join(&s_at, "reference"))?,
            expect,
        });
    }
    if steps.is_empty() {
        return Err(error(&join(at, "steps"), "state at least one resolve"));
    }
    Ok(Resolve {
        name: req_str(n, at, "name")?,
        instance: opt_str(n, at, "instance")?.unwrap_or_else(|| "conformance".to_owned()),
        settings: SecureVec::from(settings(n, at, "settings")?),
        needs: super::needs(n.get("needs"), &join(at, "needs"))?,
        steps,
        observe: observe(n.get("observe"), &join(at, "observe"))?,
    })
}

#[cfg(test)]
mod tests {
    use crate::cases::parse;

    const ECHO: &str = r#"
format = "busbar.conformance.cases/1"
kind = "transport"

[[transport]]
name = "frames"

[[echo]]
name = "text and binary"
settings = { "limits.request_body_max_bytes" = 1048576 }
upgrade_head = ["Upgrade: websocket", "Connection: Upgrade", "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==", "Sec-WebSocket-Version: 13"]
accept_header = "Sec-WebSocket-Accept"
accept = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
messages = [{ text = "hello" }, { binary = { hex = "00ff" } }]
connections = 2
"#;

    #[test]
    fn resolve_cases_and_wipe_only_observations_parse() {
        let text = r#"
format = "busbar.conformance.cases/1"
kind = "secret"

[[files]]
name = "token"
contents = "{canary}"

[[secret]]
name = "files"
absent = ['{"path":"/nothing"}']
observe = { wipe = true }

[[resolve]]
name = "the file's bytes, then released"
observe = { wipe = true }
[[resolve.steps]]
reference = '{"path":"{file:token}"}'
expect = { value = "{canary}" }
[[resolve.steps]]
reference = '{"path":"/nothing"}'
expect = { refused = "R_NOT_FOUND" }
"#;
        let cases = parse(text, "secret").expect("parses");
        assert!(cases.suites[0].observe.wipe);
        assert_eq!(cases.more.resolve[0].steps.len(), 2);
        let ids: Vec<String> = crate::cases::case_ids(&cases)
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        assert_eq!(ids, ["admit", "suite.0", "resolve.0"]);
        let too_much = text.replacen(
            "observe = { wipe = true }",
            "observe = { wipe = true, scrub_slots = 0 }",
            1,
        );
        assert_eq!(
            parse(&too_much, "secret").err().expect("refused").at,
            "secret[0].observe"
        );
    }

    #[test]
    fn suite_exempt_is_refused_the_kind_suite_is_required() {
        let text = "format = \"busbar.conformance.cases/1\"\nkind = \"export\"\nsuite_exempt = \"no service in CI\"\n\n[[open]]\nname = \"o\"\nexpect = \"ok\"\n";
        let e = parse(text, "export").err().expect("refused");
        assert_eq!(e.at, "suite_exempt");
        assert!(
            e.to_string().contains("the export suite is required"),
            "{e}"
        );
        let auth = "format = \"busbar.conformance.cases/1\"\nkind = \"auth\"\nsuite_exempt = \"login only\"\n\n[[login]]\nname = \"l\"\n[[login.steps]]\ncredential = { username = \"ada\" }\nexpect = { subject = \"ada\" }\n";
        let e = parse(auth, "auth").err().expect("refused");
        assert_eq!(e.at, "suite_exempt");
        assert!(e.to_string().contains("the auth suite is required"), "{e}");
    }

    const LOGIN_ONLY: &str = r#"
format = "busbar.conformance.cases/1"
kind = "auth"

[[login]]
name = "a credential login"
[[login.steps]]
credential = { username = "ada", password = "pw" }
expect = { subject = "ada" }
"#;

    fn ids(text: &str, kind: &str) -> Vec<String> {
        crate::cases::case_ids(&parse(text, kind).expect("parses"))
            .into_iter()
            .map(|(id, _)| id)
            .collect()
    }

    #[test]
    fn an_auth_file_with_no_auth_case_runs_the_login_only_check_in_the_suite_slot() {
        assert_eq!(ids(LOGIN_ONLY, "auth"), ["admit", "login-only", "login.0"]);
        let with_suite = format!("{LOGIN_ONLY}\n[[auth]]\nname = \"verify\"\n");
        assert_eq!(ids(&with_suite, "auth"), ["admit", "suite.0", "login.0"]);
        let export = "format = \"busbar.conformance.cases/1\"\nkind = \"export\"\n\n[[open]]\nname = \"o\"\nexpect = \"ok\"\n";
        assert_eq!(ids(export, "export"), ["admit", "open.0"]);
    }

    #[test]
    fn an_echo_case_parses_for_a_transport_only() {
        let cases = parse(ECHO, "transport").expect("parses");
        let echo = &cases.more.echo[0];
        assert_eq!(echo.messages.len(), 2);
        assert_eq!(echo.connections, 2);
        assert_eq!(echo.path, "/");
        assert_eq!(echo.upgrade_head.len(), 4);
        assert_eq!(
            echo.upgrade_head[2],
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ=="
        );
        assert_eq!(echo.accept_header, "Sec-WebSocket-Accept");
        assert_eq!(echo.accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
        let as_plane = ECHO
            .replace("kind = \"transport\"", "kind = \"plane\"")
            .replace("[[transport]]", "[[plane]]");
        let e = parse(&as_plane, "plane").err().expect("refused");
        assert_eq!(e.at, "echo");
    }

    /// The upgrade's head, answer header and answer value are the case's, never a default: each missing or
    /// malformed one is a case-file error at its key.
    #[test]
    fn an_echo_case_states_its_upgrade_head_and_answer() {
        let drop_line = |key: &str| -> String {
            ECHO.lines()
                .filter(|l| !l.starts_with(&format!("{key} =")))
                .collect::<Vec<_>>()
                .join("\n")
        };
        for key in ["upgrade_head", "accept_header", "accept"] {
            let e = parse(&drop_line(key), "transport").err().expect("refused");
            assert_eq!(e.at, format!("echo[0].{key}"));
            assert!(e.to_string().contains("missing"), "{e}");
        }
        let swap = |from: &str, to: &str| ECHO.replacen(from, to, 1);
        let cases = [
            (
                swap(
                    "upgrade_head = [\"Upgrade: websocket\",",
                    "upgrade_head = [\"Upgrade websocket\",",
                ),
                "echo[0].upgrade_head[0]",
            ),
            (
                swap(
                    "\"Connection: Upgrade\"",
                    "\"Connection: Upgrade\\r\\nX: y\"",
                ),
                "echo[0].upgrade_head[1]",
            ),
            (
                swap("\"Connection: Upgrade\"", "\"Host: elsewhere\""),
                "echo[0].upgrade_head[1]",
            ),
            (
                drop_line("upgrade_head") + "\nupgrade_head = []\n",
                "echo[0].upgrade_head",
            ),
            (
                swap(
                    "accept_header = \"Sec-WebSocket-Accept\"",
                    "accept_header = \"Sec WebSocket Accept\"",
                ),
                "echo[0].accept_header",
            ),
            (
                swap("accept = \"s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\"", "accept = \"\""),
                "echo[0].accept",
            ),
        ];
        for (text, at) in cases {
            let e = parse(&text, "transport").err().expect("refused");
            assert_eq!(e.at, at, "{e}");
        }
    }

    #[test]
    fn observations_and_scenarios_parse_with_their_paths() {
        let text = r#"
format = "busbar.conformance.cases/1"
kind = "export"

[source]
dir = "../.."

[[files]]
name = "token"
contents = "{canary}"

[[export]]
name = "sink"

[[open]]
name = "o"
expect = "ok"
observe = { scrub_slots = 0, wipe = true, logs = [{ level = "warn", code = "BUSBAR-x-0001", count = 1 }] }

[[deliver]]
name = "d"
[[deliver.steps]]
stream = 1
lines = ["a"]
expect = { acked = 1, custody = 1 }
"#;
        let cases = parse(text, "export").expect("parses");
        assert_eq!(cases.more.source.as_deref(), Some("../.."));
        assert_eq!(cases.open[0].observe.scrub_slots, Some(0));
        assert!(cases.open[0].observe.wipe);
        assert_eq!(cases.open[0].observe.logs[0].level, Some(2));
        let ids: Vec<String> = crate::cases::case_ids(&cases)
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        assert_eq!(ids, ["admit", "scan", "open.0", "suite.0", "deliver.0"]);
        let bad = text.replace("scrub_slots", "scrub_slot");
        assert_eq!(
            parse(&bad, "export").err().expect("refused").at,
            "open[0].observe.scrub_slot"
        );
        let login_here = format!("{text}\n[[login]]\nname = \"l\"\n");
        assert_eq!(
            parse(&login_here, "export").err().expect("refused").at,
            "login"
        );
    }
}
