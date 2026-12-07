// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `testing/conformance/cases.toml`, format `busbar.conformance.cases/1`: what a plugin repository states about
//! its own image, as data only. The settings fixtures each case opens with, the outcome or refusal an open must
//! give, the kind suite's inputs (secret references, auth requests, plane requests, transport conns, store
//! settings), migration cases, the scripted answers core's Needs give (`needs`), loopback socket targets and the
//! describe facts the admitted image must state. No plugin code runs from here: the runner drives the image with
//! the engine's own kind suites. Every key is read below; an unknown key is an error naming its path. The
//! reference for the format is `CASES-FORMAT.md` in this crate.

use busbar_contract::secure::SecureVec;

use crate::node::{error, index, join, Error, Node};

pub const FORMAT: &str = "busbar.conformance.cases/1";
pub const KINDS: [&str; 7] = [
    "store",
    "secret",
    "auth",
    "hook",
    "export",
    "plane",
    "transport",
];

/// The default per-case budget, in seconds.
pub const DEFAULT_TIMEOUT_S: u64 = 300;
/// The longest per-case budget a file may state (a day, as the conformance gate allows).
pub const MAX_TIMEOUT_S: u64 = 86_400;

pub struct Cases {
    pub kind: String,
    pub timeout_s: u64,
    pub image: ImageFacts,
    pub describe: Option<Describe>,
    pub open: Vec<Open>,
    pub suites: Vec<Suite>,
    pub migrate: Vec<Migrate>,
    /// The source scan, fixtures and scenario cases (format 1.1 additions, `cases_more.rs`).
    pub more: more::More,
    /// The `{env:NAME}` names the file states (each `BUSBAR_TEST_*`), for substitution and redaction.
    pub env: Vec<String>,
}

/// Facts the runner needs to admit the image the way a pack would sign it.
#[derive(Default)]
pub struct ImageFacts {
    /// The header's `former_names` words, in order (the first is the plugin's alias word). Admission refuses an
    /// image whose header states other words.
    pub former_names: Vec<String>,
    /// The deployment id (16 bytes) core stamps before any case runs, as a booted core would.
    pub deployment: Option<Vec<u8>>,
}

#[derive(Default)]
pub struct Describe {
    pub name: Option<String>,
    pub version: Option<String>,
    pub schema: Option<bool>,
    /// Bits that must be set in the describe's methods word.
    pub methods: Option<u64>,
    /// Bits that must be set in the describe's facts word.
    pub facts: Option<u64>,
    /// Items that must be present: (tag, exact body if stated).
    pub items: Vec<(u16, Option<Vec<u8>>)>,
    /// `methods` and `facts` are the exact words, and no item beyond `items` is stated.
    pub exact: bool,
    /// Tags that must not be stated.
    pub absent_items: Vec<u16>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Call {
    Check,
    Open,
    Both,
}

pub enum OpenExpect {
    Ok,
    /// The plugin refused the settings (REFUSED at open/check).
    Config(Answer),
    /// The plugin failed the open (FAILED).
    Failed(Answer),
    /// Core refused before or around the plugin (binder, schema, registry).
    Refused {
        field: Option<String>,
        text: Option<String>,
    },
}

#[derive(Default)]
pub struct Answer {
    pub code: Option<u32>,
    pub text: Option<String>,
    /// The plugin's declared error code, `BUSBAR-<plugin>-<nnnn>`.
    pub error: Option<String>,
}

pub struct Open {
    pub name: String,
    pub instance: String,
    pub settings: SecureVec,
    pub call: Call,
    pub expect: OpenExpect,
    pub needs: Needs,
    pub observe: more::Observe,
    pub port: more::PortFacts,
}

pub enum Step {
    Expect(Vec<u8>),
    Reply(Vec<u8>),
    Eof,
    Reset,
}

pub struct Fetch {
    pub method: String,
    pub url: String,
    pub status: u16,
    pub headers: Vec<(String, Vec<u8>)>,
    pub body: Vec<u8>,
}

pub struct Record {
    pub plugin: Option<String>,
    pub instance: String,
    pub key: Vec<u8>,
    pub value: Vec<u8>,
}

pub struct SocketLimits {
    pub connect_ms: u64,
    pub io_ms: u64,
    pub live: usize,
    pub idle: usize,
    pub idle_lifetime_ms: u64,
    pub read: usize,
}

pub struct Tls {
    pub server_name: String,
    pub alpn: Vec<String>,
    pub trust_pointer: Option<String>,
    pub roots_pem: Option<String>,
    pub client_pointer: Option<String>,
}

pub struct SocketTarget {
    pub instance: String,
    pub addr: String,
    pub tls: Option<Tls>,
}

pub struct Sockets {
    pub limits: SocketLimits,
    pub targets: Vec<SocketTarget>,
}

/// What core's Needs answer, scripted (the suites' `FakeNeeds`).
#[derive(Default)]
pub struct Needs {
    pub scrubbing: bool,
    pub secrets: Vec<(String, Vec<u8>)>,
    pub fetch: Vec<Fetch>,
    pub conns: Vec<(String, Vec<Step>)>,
    pub grants: Vec<(String, String)>,
    pub rendezvous: Vec<(String, String)>,
    pub issued: Vec<(String, String, Vec<u8>)>,
    pub deny: Vec<String>,
    pub channels: Vec<(String, String, Vec<Step>)>,
    pub trust: Vec<(String, String, u32)>,
    pub records: Vec<Record>,
    pub sockets: Option<Sockets>,
    /// One FETCH (method, URL) that parks until the step that reaches it is cancelled (`cancel` steps).
    pub park: Option<(String, String)>,
    /// The loopback origins (`http(s)://<IP>:<port>`, `{env:BUSBAR_TEST_*}` allowed) whose FETCHes go live, over the
    /// engine's own FETCH transport (`busbar_plugin_test::live_fetch`).
    pub fetch_live: Vec<String>,
}

pub enum AuthExpect {
    IssuedWanted(String),
    KeysStale,
    Subject(String),
    SubjectReplay {
        subject: String,
        key: Vec<u8>,
        ttl_s: u64,
    },
    NotMine,
    Rejected(u32),
    Responded {
        status: Option<u16>,
        fields: Vec<(String, Vec<u8>)>,
    },
}

pub struct AuthCase {
    pub method: String,
    pub path: String,
    pub query: String,
    pub authority: String,
    pub headers: Vec<(String, Vec<u8>)>,
    pub peer: String,
    pub tls_peer_cert: Vec<u8>,
    pub body: Vec<u8>,
    pub now_s: u64,
    pub expect: AuthExpect,
}

pub struct PlaneCase {
    pub route: u32,
    pub flags: u32,
    pub auth: u32,
    pub method: String,
    pub path: String,
    pub query: String,
    pub headers: Vec<(String, Vec<u8>)>,
    pub identity: Vec<u8>,
    pub request_id: u64,
    pub carrier: u64,
    pub work: String,
    pub ticket_record: Vec<u8>,
    pub body: Vec<u8>,
    pub upstream: Vec<Vec<Vec<u8>>>,
    pub lookups: Vec<(Vec<u8>, Vec<u8>)>,
    pub status: u16,
}

pub struct TransportCase {
    pub role: u32,
    pub alpn: String,
    pub input: Vec<Vec<u8>>,
    pub streams: u32,
    pub flags: u32,
    pub head: Vec<u8>,
    pub leftover: Vec<u8>,
    pub dial_head: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Purpose {
    ConvertUnstamped,
    Canonical,
}

pub enum MigrateExpect {
    Settled {
        config: Option<Vec<u8>>,
        core_cfg: Vec<(u32, String, Vec<u8>)>,
    },
    Refused(u32),
}

pub struct MigrateInput {
    pub bag: Vec<u8>,
    pub purpose: Purpose,
    pub legacy: Vec<String>,
    pub expect: MigrateExpect,
}

pub struct Migrate {
    pub name: String,
    pub input: MigrateInput,
    pub needs: Needs,
    /// `observe = { wipe = true }` only.
    pub observe: more::Observe,
}

pub enum SuiteBody {
    Store,
    Hook,
    /// `lines`: the batch the suite delivers; empty when the case states none (the suite's own line).
    Export {
        lines: Vec<Vec<u8>>,
    },
    Secret {
        known: Vec<(Vec<u8>, Vec<u8>)>,
        absent: Vec<Vec<u8>>,
    },
    Auth {
        cases: Vec<AuthCase>,
        migrate: Option<MigrateInput>,
    },
    Plane {
        cases: Vec<PlaneCase>,
    },
    Transport {
        cases: Vec<TransportCase>,
    },
}

/// One run of the kind's suite.
pub struct Suite {
    pub name: String,
    pub settings: SecureVec,
    pub needs: Needs,
    pub body: SuiteBody,
    /// `observe = { wipe = true }` only.
    pub observe: more::Observe,
}

/// The id of the case that stands in the suite slot of an auth file with no `[[auth]]` case: it admits the image and
/// passes only when its describe declares login and no verify.
pub const LOGIN_ONLY: &str = "login-only";

/// Whether this is an auth file with no `[[auth]]` case: its `[[login]]` cases stand for the auth suite, which holds
/// only for an image that declares login and no verify (the `login-only` case) and only when one of them completes a
/// login ([`more::Login::completes`]).
pub fn login_only(cases: &Cases) -> bool {
    cases.kind == "auth" && cases.suites.is_empty()
}

/// The id of every case that states `observe.wipe`, in run order.
pub fn wipe_case_ids(cases: &Cases) -> Vec<String> {
    let mut ids = Vec::new();
    let mut each = |section: &str, wipes: &mut dyn Iterator<Item = bool>| {
        for (n, wipe) in wipes.enumerate() {
            if wipe {
                ids.push(format!("{section}.{n}"));
            }
        }
    };
    each("open", &mut cases.open.iter().map(|c| c.observe.wipe));
    each("suite", &mut cases.suites.iter().map(|c| c.observe.wipe));
    each("migrate", &mut cases.migrate.iter().map(|c| c.observe.wipe));
    each(
        "deliver",
        &mut cases.more.deliver.iter().map(|c| c.observe.wipe),
    );
    each(
        "login",
        &mut cases.more.login.iter().map(|c| c.observe.wipe),
    );
    each(
        "resolve",
        &mut cases.more.resolve.iter().map(|c| c.observe.wipe),
    );
    ids
}

/// The id of each case the runner runs, in order: `admit`, then `describe`, `open.<n>`, `suite.<n>` (or
/// `login-only`) and `migrate.<n>` as the file states them.
pub fn case_ids(cases: &Cases) -> Vec<(String, String)> {
    let mut ids = vec![("admit".to_owned(), "admission".to_owned())];
    if let Some(dir) = &cases.more.source {
        ids.push(("scan".to_owned(), format!("source scan (R131): {dir}")));
    }
    if cases.describe.is_some() {
        ids.push(("describe".to_owned(), "describe facts".to_owned()));
    }
    for (n, open) in cases.open.iter().enumerate() {
        ids.push((format!("open.{n}"), format!("open: {}", open.name)));
    }
    for (n, suite) in cases.suites.iter().enumerate() {
        ids.push((
            format!("suite.{n}"),
            format!("{} suite: {}", cases.kind, suite.name),
        ));
    }
    if login_only(cases) {
        ids.push((
            LOGIN_ONLY.to_owned(),
            "auth suite: the image is login-only (declares login and no verify)".to_owned(),
        ));
    }
    for (n, m) in cases.migrate.iter().enumerate() {
        ids.push((format!("migrate.{n}"), format!("migrate: {}", m.name)));
    }
    for (n, d) in cases.more.deliver.iter().enumerate() {
        ids.push((format!("deliver.{n}"), format!("deliver: {}", d.name)));
    }
    for (n, l) in cases.more.login.iter().enumerate() {
        ids.push((format!("login.{n}"), format!("login: {}", l.name)));
    }
    for (n, e) in cases.more.echo.iter().enumerate() {
        ids.push((format!("echo.{n}"), format!("echo: {}", e.name)));
    }
    for (n, r) in cases.more.resolve.iter().enumerate() {
        ids.push((format!("resolve.{n}"), format!("resolve: {}", r.name)));
    }
    ids
}

/// Parse a cases file for `kind` (the runner's `--kind`).
///
/// # Errors
/// The first error, with its key path.
pub fn parse(text: &str, kind: &str) -> Result<Cases, Error> {
    if !KINDS.contains(&kind) {
        return Err(error(
            "--kind",
            format!("`{kind}` is not a plugin kind ({})", KINDS.join("|")),
        ));
    }
    // `[[jwt]]`: tokens and their JWKS are minted for this run and rendered into the text before it is read (mint.rs).
    let minted = crate::mint::expand(text)?;
    let text = minted.as_deref().unwrap_or(text);
    let env = env_names(text)?;
    let root = crate::node::parse(text)?;
    if root.get("suite_exempt").is_some() {
        let login_only = if kind == "auth" {
            "; an auth image that declares login and no verify meets it with a [[login]] case that completes a login"
        } else {
            ""
        };
        return Err(error(
            "suite_exempt",
            format!(
                "there is no suite exemption: the {kind} suite is required (state a [[{kind}]] case{login_only})"
            ),
        ));
    }
    let mut known = vec![
        "format",
        "kind",
        "timeout_s",
        "image",
        "describe",
        "open",
        "migrate",
    ];
    known.extend(KINDS);
    known.extend(more::TOP);
    known.push(crate::mint::TOP);
    root.only("", &known)?;
    let format = root
        .get("format")
        .ok_or_else(|| error("format", format!("missing: state format = \"{FORMAT}\"")))?
        .as_str("format")?;
    if format != FORMAT {
        return Err(error(
            "format",
            format!("`{format}` is not `{FORMAT}`, the format this runner reads"),
        ));
    }
    if let Some(stated) = opt_str(&root, "", "kind")? {
        if stated != kind {
            return Err(error(
                "kind",
                format!("the file states kind `{stated}`, the runner was asked for `{kind}`"),
            ));
        }
    }
    for other in KINDS {
        if other != kind && root.get(other).is_some() {
            return Err(error(
                other,
                format!("a `{other}` suite case in a file for kind `{kind}`"),
            ));
        }
    }
    let timeout_s = opt_u64(&root, "", "timeout_s")?.unwrap_or(DEFAULT_TIMEOUT_S);
    if !(1..=MAX_TIMEOUT_S).contains(&timeout_s) {
        return Err(error(
            "timeout_s",
            format!("must be 1..={MAX_TIMEOUT_S} seconds"),
        ));
    }
    let image = match root.get("image") {
        None => ImageFacts::default(),
        Some(n) => {
            n.only("image", &["former_names", "deployment"])?;
            ImageFacts {
                former_names: strings(n, "image", "former_names")?,
                deployment: more::deployment(n.get("deployment"), "image.deployment")?,
            }
        }
    };
    let describe = root
        .get("describe")
        .map(|n| describe(n, "describe"))
        .transpose()?;
    let open = tables(&root, "", "open")?
        .iter()
        .enumerate()
        .map(|(i, n)| open_case(n, &index("open", i)))
        .collect::<Result<Vec<_>, _>>()?;
    let suites = tables(&root, "", kind)?
        .iter()
        .enumerate()
        .map(|(i, n)| suite(n, &index(kind, i), kind))
        .collect::<Result<Vec<_>, _>>()?;
    let migrate = tables(&root, "", "migrate")?
        .iter()
        .enumerate()
        .map(|(i, n)| {
            let at = index("migrate", i);
            n.only(
                &at,
                &[
                    "name", "bag", "purpose", "legacy", "expect", "needs", "observe",
                ],
            )?;
            Ok(Migrate {
                name: req_str(n, &at, "name")?,
                input: migrate_input(n, &at)?,
                needs: needs(n.get("needs"), &join(&at, "needs"))?,
                observe: more::wipe_observe(n.get("observe"), &join(&at, "observe"))?,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    Ok(Cases {
        kind: kind.to_owned(),
        timeout_s,
        image,
        describe,
        open,
        suites,
        migrate,
        more: more::parse(&root, kind)?,
        env,
    })
}

/// The prefix every `{env:NAME}` name must carry: only the values a CI leg exports for the runner are readable.
pub const ENV_PREFIX: &str = "BUSBAR_TEST_";

/// Every `{env:NAME}` in `text`, each checked against `^BUSBAR_TEST_[A-Z0-9_]+$`, deduplicated in order.
///
/// # Errors
/// A name outside that pattern, or an unterminated token.
pub fn env_names(text: &str) -> Result<Vec<String>, Error> {
    let mut names: Vec<String> = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find("{env:") {
        let after = &rest[at + 5..];
        let end = after
            .find('}')
            .ok_or_else(|| error("", "an `{env:` token has no closing `}`"))?;
        let name = &after[..end];
        let tail = name.strip_prefix(ENV_PREFIX).unwrap_or_default();
        let allowed = name.starts_with(ENV_PREFIX)
            && !tail.is_empty()
            && tail
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
        if !allowed {
            return Err(error(
                "",
                format!("`{{env:{name}}}`: only {ENV_PREFIX}* names (^BUSBAR_TEST_[A-Z0-9_]+$) may be read"),
            ));
        }
        if !names.iter().any(|n| n == name) {
            names.push(name.to_owned());
        }
        rest = &after[end + 1..];
    }
    Ok(names)
}

fn describe(n: &Node, at: &str) -> Result<Describe, Error> {
    n.only(
        at,
        &[
            "name",
            "version",
            "schema",
            "methods",
            "facts",
            "items",
            "exact",
            "absent_items",
        ],
    )?;
    let mut items = Vec::new();
    for (i, item) in tables(n, at, "items")?.iter().enumerate() {
        let at = index(&join(at, "items"), i);
        item.only(&at, &["tag", "body"])?;
        let tag = req(item, &at, "tag")?.as_u64(&join(&at, "tag"))?;
        let tag = u16::try_from(tag).map_err(|_| error(&join(&at, "tag"), "a tag fits 16 bits"))?;
        let body = item
            .get("body")
            .map(|b| b.as_bytes(&join(&at, "body")))
            .transpose()?;
        items.push((tag, body));
    }
    Ok(Describe {
        name: opt_str(n, at, "name")?,
        version: opt_str(n, at, "version")?,
        schema: opt_bool(n, at, "schema")?,
        methods: opt_u64(n, at, "methods")?,
        facts: opt_u64(n, at, "facts")?,
        items,
        exact: opt_bool(n, at, "exact")?.unwrap_or(false),
        absent_items: more::tags(n.get("absent_items"), &join(at, "absent_items"))?,
    })
}

fn open_case(n: &Node, at: &str) -> Result<Open, Error> {
    n.only(
        at,
        &[
            "name", "instance", "settings", "call", "expect", "code", "text", "error", "field",
            "needs", "observe", "port",
        ],
    )?;
    let call = match opt_str(n, at, "call")?.as_deref() {
        None | Some("both") => Call::Both,
        Some("check") => Call::Check,
        Some("open") => Call::Open,
        Some(other) => {
            return Err(error(
                &join(at, "call"),
                format!("`{other}` is not check|open|both"),
            ))
        }
    };
    let answer = || -> Result<Answer, Error> {
        Ok(Answer {
            code: n
                .get("code")
                .map(|c| code(c, &join(at, "code")))
                .transpose()?,
            text: opt_str(n, at, "text")?,
            error: opt_str(n, at, "error")?,
        })
    };
    let expect = match req_str(n, at, "expect")?.as_str() {
        "ok" => OpenExpect::Ok,
        "config" => OpenExpect::Config(answer()?),
        "failed" => OpenExpect::Failed(answer()?),
        "refused" => OpenExpect::Refused {
            field: opt_str(n, at, "field")?,
            text: opt_str(n, at, "text")?,
        },
        other => {
            return Err(error(
                &join(at, "expect"),
                format!("`{other}` is not ok|config|failed|refused"),
            ))
        }
    };
    let only_for = |key: &str, allowed: bool| -> Result<(), Error> {
        if n.get(key).is_some() && !allowed {
            return Err(error(&join(at, key), "does not apply to this `expect`"));
        }
        Ok(())
    };
    let answered = matches!(expect, OpenExpect::Config(_) | OpenExpect::Failed(_));
    only_for("code", answered)?;
    only_for("error", answered)?;
    only_for("field", matches!(expect, OpenExpect::Refused { .. }))?;
    only_for("text", !matches!(expect, OpenExpect::Ok))?;
    Ok(Open {
        name: req_str(n, at, "name")?,
        instance: opt_str(n, at, "instance")?.unwrap_or_else(|| "conformance".to_owned()),
        settings: SecureVec::from(settings(n, at, "settings")?),
        call,
        expect,
        needs: needs(n.get("needs"), &join(at, "needs"))?,
        observe: more::observe(n.get("observe"), &join(at, "observe"))?,
        port: more::port_facts(n.get("port"), &join(at, "port"))?,
    })
}

fn suite(n: &Node, at: &str, kind: &str) -> Result<Suite, Error> {
    // The transport suite drives scripted conns only: it takes no Needs script.
    let mut known = vec!["name", "settings", "observe"];
    if kind != "transport" {
        known.push("needs");
    }
    match kind {
        "secret" => known.extend(["known", "absent"]),
        "auth" => known.extend(["cases", "migrate"]),
        "plane" | "transport" => known.push("cases"),
        "export" => known.push("lines"),
        _ => {}
    }
    n.only(at, &known)?;
    let body = match kind {
        "store" => SuiteBody::Store,
        "hook" => SuiteBody::Hook,
        "export" => SuiteBody::Export {
            lines: match n.get("lines") {
                None => Vec::new(),
                Some(l) => {
                    let l_at = join(at, "lines");
                    let lines = l
                        .as_array(&l_at)?
                        .iter()
                        .enumerate()
                        .map(|(i, line)| line.as_bytes(&index(&l_at, i)))
                        .collect::<Result<Vec<_>, _>>()?;
                    if lines.is_empty() {
                        return Err(error(
                            &l_at,
                            "state at least one line, or no `lines` for the suite's own",
                        ));
                    }
                    lines
                }
            },
        },
        "secret" => {
            let mut known = Vec::new();
            for (i, k) in tables(n, at, "known")?.iter().enumerate() {
                let at = index(&join(at, "known"), i);
                k.only(&at, &["reference", "value"])?;
                known.push((
                    req(k, &at, "reference")?.as_bytes(&join(&at, "reference"))?,
                    req(k, &at, "value")?.as_bytes(&join(&at, "value"))?,
                ));
            }
            let absent: Vec<Vec<u8>> = match n.get("absent") {
                None => Vec::new(),
                Some(a) => a
                    .as_array(&join(at, "absent"))?
                    .iter()
                    .enumerate()
                    .map(|(i, r)| r.as_bytes(&index(&join(at, "absent"), i)))
                    .collect::<Result<Vec<_>, _>>()?,
            };
            if absent.is_empty() {
                return Err(error(
                    &join(at, "absent"),
                    "state at least one reference, well-formed for this plugin, that names nothing",
                ));
            }
            SuiteBody::Secret { known, absent }
        }
        "auth" => SuiteBody::Auth {
            cases: tables(n, at, "cases")?
                .iter()
                .enumerate()
                .map(|(i, c)| auth_case(c, &index(&join(at, "cases"), i)))
                .collect::<Result<Vec<_>, _>>()?,
            migrate: n
                .get("migrate")
                .map(|m| {
                    let at = join(at, "migrate");
                    m.only(&at, &["bag", "purpose", "legacy", "expect"])?;
                    migrate_input(m, &at)
                })
                .transpose()?,
        },
        "plane" => SuiteBody::Plane {
            cases: tables(n, at, "cases")?
                .iter()
                .enumerate()
                .map(|(i, c)| plane_case(c, &index(&join(at, "cases"), i)))
                .collect::<Result<Vec<_>, _>>()?,
        },
        _ => SuiteBody::Transport {
            cases: tables(n, at, "cases")?
                .iter()
                .enumerate()
                .map(|(i, c)| transport_case(c, &index(&join(at, "cases"), i)))
                .collect::<Result<Vec<_>, _>>()?,
        },
    };
    if matches!(
        &body,
        SuiteBody::Auth {
            migrate: Some(_),
            ..
        }
    ) && n.get("settings").is_some()
    {
        return Err(error(
            &join(at, "settings"),
            "a migrated auth suite runs on the settings its `migrate.bag` settles to; state no `settings`",
        ));
    }
    Ok(Suite {
        name: req_str(n, at, "name")?,
        settings: SecureVec::from(settings(n, at, "settings")?),
        needs: needs(n.get("needs"), &join(at, "needs"))?,
        body,
        observe: more::wipe_observe(n.get("observe"), &join(at, "observe"))?,
    })
}

fn auth_case(n: &Node, at: &str) -> Result<AuthCase, Error> {
    n.only(
        at,
        &[
            "method",
            "path",
            "query",
            "authority",
            "headers",
            "peer",
            "tls_peer_cert",
            "body",
            "now_s",
            "expect",
        ],
    )?;
    let e_at = join(at, "expect");
    let expect = match req(n, at, "expect")? {
        Node::Str(s) => match s.as_str() {
            "not-mine" => AuthExpect::NotMine,
            "keys-stale" => AuthExpect::KeysStale,
            other => {
                return Err(error(
                    &e_at,
                    format!("`{other}` is not not-mine|keys-stale (or a table)"),
                ))
            }
        },
        e => {
            e.only(
                &e_at,
                &[
                    "subject",
                    "replay",
                    "rejected",
                    "issued_wanted",
                    "responded",
                ],
            )?;
            if let Some(subject) = opt_str(e, &e_at, "subject")? {
                match e.get("replay") {
                    None => AuthExpect::Subject(subject),
                    Some(r) => {
                        let r_at = join(&e_at, "replay");
                        r.only(&r_at, &["key", "ttl_s"])?;
                        AuthExpect::SubjectReplay {
                            subject,
                            key: req(r, &r_at, "key")?.as_bytes(&join(&r_at, "key"))?,
                            ttl_s: req(r, &r_at, "ttl_s")?.as_u64(&join(&r_at, "ttl_s"))?,
                        }
                    }
                }
            } else if let Some(c) = e.get("rejected") {
                AuthExpect::Rejected(code(c, &join(&e_at, "rejected"))?)
            } else if let Some(id) = opt_str(e, &e_at, "issued_wanted")? {
                AuthExpect::IssuedWanted(id)
            } else if let Some(r) = e.get("responded") {
                let r_at = join(&e_at, "responded");
                r.only(&r_at, &["status", "fields"])?;
                let status = opt_u64(r, &r_at, "status")?
                    .map(|s| {
                        u16::try_from(s).map_err(|_| error(&join(&r_at, "status"), "not a status"))
                    })
                    .transpose()?;
                AuthExpect::Responded {
                    status,
                    fields: pairs(r, &r_at, "fields")?,
                }
            } else {
                return Err(error(
                    &e_at,
                    "state one of subject, rejected, issued_wanted, responded",
                ));
            }
        }
    };
    Ok(AuthCase {
        method: opt_str(n, at, "method")?.unwrap_or_else(|| "GET".to_owned()),
        path: opt_str(n, at, "path")?.unwrap_or_else(|| "/".to_owned()),
        query: opt_str(n, at, "query")?.unwrap_or_default(),
        authority: opt_str(n, at, "authority")?.unwrap_or_else(|| "example".to_owned()),
        headers: pairs(n, at, "headers")?,
        peer: opt_str(n, at, "peer")?.unwrap_or_default(),
        tls_peer_cert: opt_bytes(n, at, "tls_peer_cert")?,
        body: opt_bytes(n, at, "body")?,
        now_s: opt_u64(n, at, "now_s")?.unwrap_or(1000),
        expect,
    })
}

fn plane_case(n: &Node, at: &str) -> Result<PlaneCase, Error> {
    n.only(
        at,
        &[
            "route",
            "flags",
            "auth",
            "method",
            "path",
            "query",
            "headers",
            "identity",
            "request_id",
            "carrier",
            "work",
            "ticket_record",
            "body",
            "upstream",
            "lookups",
            "status",
        ],
    )?;
    let mut upstream = Vec::new();
    if let Some(u) = n.get("upstream") {
        let u_at = join(at, "upstream");
        for (i, exchange) in u.as_array(&u_at)?.iter().enumerate() {
            let x_at = index(&u_at, i);
            upstream.push(
                exchange
                    .as_array(&x_at)?
                    .iter()
                    .enumerate()
                    .map(|(j, piece)| piece.as_bytes(&index(&x_at, j)))
                    .collect::<Result<Vec<_>, _>>()?,
            );
        }
    }
    let mut lookups = Vec::new();
    if let Some(l) = n.get("lookups") {
        let l_at = join(at, "lookups");
        for (i, pair) in l.as_array(&l_at)?.iter().enumerate() {
            let p_at = index(&l_at, i);
            let [k, v] = pair.as_array(&p_at)? else {
                return Err(error(&p_at, "a lookup is [key, value]"));
            };
            lookups.push((k.as_bytes(&index(&p_at, 0))?, v.as_bytes(&index(&p_at, 1))?));
        }
    }
    let status = req(n, at, "status")?.as_u64(&join(at, "status"))?;
    Ok(PlaneCase {
        route: opt_u32(n, at, "route")?.unwrap_or(0),
        flags: opt_u32(n, at, "flags")?.unwrap_or(0),
        auth: opt_u32(n, at, "auth")?.unwrap_or(0),
        method: opt_str(n, at, "method")?.unwrap_or_else(|| "GET".to_owned()),
        path: opt_str(n, at, "path")?.unwrap_or_else(|| "/".to_owned()),
        query: opt_str(n, at, "query")?.unwrap_or_default(),
        headers: pairs(n, at, "headers")?,
        identity: opt_bytes(n, at, "identity")?,
        request_id: opt_u64(n, at, "request_id")?.unwrap_or(1),
        carrier: opt_u64(n, at, "carrier")?.unwrap_or(0),
        work: opt_str(n, at, "work")?.unwrap_or_default(),
        ticket_record: opt_bytes(n, at, "ticket_record")?,
        body: opt_bytes(n, at, "body")?,
        upstream,
        lookups,
        status: u16::try_from(status).map_err(|_| error(&join(at, "status"), "not a status"))?,
    })
}

fn transport_case(n: &Node, at: &str) -> Result<TransportCase, Error> {
    n.only(
        at,
        &[
            "role",
            "alpn",
            "input",
            "streams",
            "flags",
            "head",
            "leftover",
            "dial_head",
        ],
    )?;
    let r_at = join(at, "role");
    let role = match req(n, at, "role")? {
        Node::Str(s) if s == "client" => busbar_plugin_sdk::transport::ROLE_CLIENT,
        Node::Str(s) if s == "server" => busbar_plugin_sdk::transport::ROLE_SERVER,
        other => u32::try_from(other.as_u64(&r_at)?)
            .map_err(|_| error(&r_at, "client|server or a role number"))?,
    };
    let f_at = join(at, "flags");
    let flags = match n.get("flags") {
        None => 0,
        Some(Node::Str(s)) if s == "upgraded" => busbar_plugin_sdk::transport::CONN_UPGRADED,
        Some(other) => u32::try_from(other.as_u64(&f_at)?)
            .map_err(|_| error(&f_at, "\"upgraded\" or a flags number"))?,
    };
    let input = match n.get("input") {
        None => Vec::new(),
        Some(i) => i
            .as_array(&join(at, "input"))?
            .iter()
            .enumerate()
            .map(|(k, piece)| piece.as_bytes(&index(&join(at, "input"), k)))
            .collect::<Result<Vec<_>, _>>()?,
    };
    Ok(TransportCase {
        role,
        alpn: opt_str(n, at, "alpn")?.unwrap_or_default(),
        input,
        streams: opt_u32(n, at, "streams")?.unwrap_or(0),
        flags,
        head: opt_bytes(n, at, "head")?,
        leftover: opt_bytes(n, at, "leftover")?,
        dial_head: opt_bytes(n, at, "dial_head")?,
    })
}

fn migrate_input(n: &Node, at: &str) -> Result<MigrateInput, Error> {
    let purpose = match opt_str(n, at, "purpose")?.as_deref() {
        None | Some("convert-unstamped") => Purpose::ConvertUnstamped,
        Some("canonical") => Purpose::Canonical,
        Some(other) => {
            return Err(error(
                &join(at, "purpose"),
                format!("`{other}` is not convert-unstamped|canonical"),
            ))
        }
    };
    let e_at = join(at, "expect");
    let e = req(n, at, "expect")?;
    e.only(&e_at, &["settled", "refused"])?;
    let expect = match (e.get("settled"), e.get("refused")) {
        (Some(s), None) => {
            let s_at = join(&e_at, "settled");
            s.only(&s_at, &["config", "core_cfg"])?;
            let config = s
                .get("config")
                .map(|c| settings_node(c, &join(&s_at, "config")))
                .transpose()?;
            let mut core_cfg = Vec::new();
            for (i, row) in tables(s, &s_at, "core_cfg")?.iter().enumerate() {
                let r_at = index(&join(&s_at, "core_cfg"), i);
                row.only(&r_at, &["section", "name", "value"])?;
                let section = req(row, &r_at, "section")?.as_u64(&join(&r_at, "section"))?;
                core_cfg.push((
                    u32::try_from(section)
                        .map_err(|_| error(&join(&r_at, "section"), "a section fits 32 bits"))?,
                    req_str(row, &r_at, "name")?,
                    req(row, &r_at, "value")?.as_bytes(&join(&r_at, "value"))?,
                ));
            }
            MigrateExpect::Settled { config, core_cfg }
        }
        (None, Some(c)) => MigrateExpect::Refused(code(c, &join(&e_at, "refused"))?),
        _ => return Err(error(&e_at, "state exactly one of `settled` or `refused`")),
    };
    Ok(MigrateInput {
        bag: settings(n, at, "bag")?,
        purpose,
        legacy: strings(n, at, "legacy")?,
        expect,
    })
}

fn steps(n: &Node, at: &str) -> Result<Vec<Step>, Error> {
    let mut out = Vec::new();
    for (i, step) in n.as_array(at)?.iter().enumerate() {
        let s_at = index(at, i);
        step.only(&s_at, &["expect", "reply", "eof", "reset"])?;
        let Node::Table(members) = step else {
            return Err(error(&s_at, "a step is a table"));
        };
        let [(key, value)] = members.as_slice() else {
            return Err(error(
                &s_at,
                "a step holds exactly one of expect|reply|eof|reset",
            ));
        };
        let v_at = join(&s_at, key);
        out.push(match key.as_str() {
            "expect" => Step::Expect(value.as_bytes(&v_at)?),
            "reply" => Step::Reply(value.as_bytes(&v_at)?),
            "eof" if value.as_bool(&v_at)? => Step::Eof,
            _ if value.as_bool(&v_at)? => Step::Reset,
            _ => return Err(error(&v_at, "eof and reset are `true` or absent")),
        });
    }
    Ok(out)
}

fn needs(n: Option<&Node>, at: &str) -> Result<Needs, Error> {
    let Some(n) = n else {
        return Ok(Needs::default());
    };
    n.only(
        at,
        &[
            "scrubbing",
            "secrets",
            "fetch",
            "conns",
            "grants",
            "rendezvous",
            "issued",
            "deny",
            "channels",
            "trust",
            "records",
            "sockets",
            "park",
            "fetch_live",
        ],
    )?;
    let mut needs = Needs {
        scrubbing: opt_bool(n, at, "scrubbing")?.unwrap_or(false),
        deny: strings(n, at, "deny")?,
        fetch_live: strings(n, at, "fetch_live")?,
        ..Needs::default()
    };
    for (i, s) in tables(n, at, "secrets")?.iter().enumerate() {
        let s_at = index(&join(at, "secrets"), i);
        s.only(&s_at, &["pointer", "value"])?;
        needs.secrets.push((
            req_str(s, &s_at, "pointer")?,
            req(s, &s_at, "value")?.as_bytes(&join(&s_at, "value"))?,
        ));
    }
    for (i, f) in tables(n, at, "fetch")?.iter().enumerate() {
        let f_at = index(&join(at, "fetch"), i);
        f.only(&f_at, &["method", "url", "status", "headers", "body"])?;
        let status = req(f, &f_at, "status")?.as_u64(&join(&f_at, "status"))?;
        needs.fetch.push(Fetch {
            method: opt_str(f, &f_at, "method")?.unwrap_or_else(|| "GET".to_owned()),
            url: req_str(f, &f_at, "url")?,
            status: u16::try_from(status)
                .map_err(|_| error(&join(&f_at, "status"), "not a status"))?,
            headers: pairs(f, &f_at, "headers")?,
            body: opt_bytes(f, &f_at, "body")?,
        });
    }
    for (i, c) in tables(n, at, "conns")?.iter().enumerate() {
        let c_at = index(&join(at, "conns"), i);
        c.only(&c_at, &["dest", "script"])?;
        needs.conns.push((
            req_str(c, &c_at, "dest")?,
            steps(req(c, &c_at, "script")?, &join(&c_at, "script"))?,
        ));
    }
    for (i, g) in tables(n, at, "grants")?.iter().enumerate() {
        let g_at = index(&join(at, "grants"), i);
        g.only(&g_at, &["subject", "grant"])?;
        needs
            .grants
            .push((req_str(g, &g_at, "subject")?, req_str(g, &g_at, "grant")?));
    }
    for (i, r) in tables(n, at, "rendezvous")?.iter().enumerate() {
        let r_at = index(&join(at, "rendezvous"), i);
        r.only(&r_at, &["offer", "answer"])?;
        needs
            .rendezvous
            .push((req_str(r, &r_at, "offer")?, req_str(r, &r_at, "answer")?));
    }
    for (i, s) in tables(n, at, "issued")?.iter().enumerate() {
        let s_at = index(&join(at, "issued"), i);
        s.only(&s_at, &["kind", "id", "value"])?;
        needs.issued.push((
            req_str(s, &s_at, "kind")?,
            req_str(s, &s_at, "id")?,
            req(s, &s_at, "value")?.as_bytes(&join(&s_at, "value"))?,
        ));
    }
    for (i, c) in tables(n, at, "channels")?.iter().enumerate() {
        let c_at = index(&join(at, "channels"), i);
        c.only(&c_at, &["upstream", "key", "script"])?;
        needs.channels.push((
            req_str(c, &c_at, "upstream")?,
            req_str(c, &c_at, "key")?,
            steps(req(c, &c_at, "script")?, &join(&c_at, "script"))?,
        ));
    }
    for (i, t) in tables(n, at, "trust")?.iter().enumerate() {
        let t_at = index(&join(at, "trust"), i);
        t.only(&t_at, &["party", "item", "verdict"])?;
        let verdict = req(t, &t_at, "verdict")?.as_u64(&join(&t_at, "verdict"))?;
        needs.trust.push((
            req_str(t, &t_at, "party")?,
            req_str(t, &t_at, "item")?,
            u32::try_from(verdict).map_err(|_| error(&join(&t_at, "verdict"), "fits 32 bits"))?,
        ));
    }
    for (i, r) in tables(n, at, "records")?.iter().enumerate() {
        let r_at = index(&join(at, "records"), i);
        r.only(&r_at, &["plugin", "instance", "key", "value"])?;
        needs.records.push(Record {
            plugin: opt_str(r, &r_at, "plugin")?,
            instance: req_str(r, &r_at, "instance")?,
            key: req(r, &r_at, "key")?.as_bytes(&join(&r_at, "key"))?,
            value: req(r, &r_at, "value")?.as_bytes(&join(&r_at, "value"))?,
        });
    }
    if let Some(s) = n.get("sockets") {
        needs.sockets = Some(sockets(s, &join(at, "sockets"))?);
    }
    if let Some(p) = n.get("park") {
        let p_at = join(at, "park");
        p.only(&p_at, &["method", "url"])?;
        needs.park = Some((
            opt_str(p, &p_at, "method")?.unwrap_or_else(|| "GET".to_owned()),
            req_str(p, &p_at, "url")?,
        ));
    }
    Ok(needs)
}

fn sockets(n: &Node, at: &str) -> Result<Sockets, Error> {
    n.only(at, &["limits", "targets"])?;
    let l_at = join(at, "limits");
    let l = req(n, at, "limits")?;
    l.only(
        &l_at,
        &[
            "connect_ms",
            "io_ms",
            "live",
            "idle",
            "idle_lifetime_ms",
            "read",
        ],
    )?;
    let size = |key: &str| -> Result<usize, Error> {
        let v = req(l, &l_at, key)?.as_u64(&join(&l_at, key))?;
        usize::try_from(v).map_err(|_| error(&join(&l_at, key), "too large"))
    };
    let limits = SocketLimits {
        connect_ms: req(l, &l_at, "connect_ms")?.as_u64(&join(&l_at, "connect_ms"))?,
        io_ms: req(l, &l_at, "io_ms")?.as_u64(&join(&l_at, "io_ms"))?,
        live: size("live")?,
        idle: size("idle")?,
        idle_lifetime_ms: req(l, &l_at, "idle_lifetime_ms")?
            .as_u64(&join(&l_at, "idle_lifetime_ms"))?,
        read: size("read")?,
    };
    let mut targets = Vec::new();
    for (i, t) in tables(n, at, "targets")?.iter().enumerate() {
        let t_at = index(&join(at, "targets"), i);
        t.only(&t_at, &["instance", "addr", "tls"])?;
        let tls = match t.get("tls") {
            None => None,
            Some(tls) => {
                let s_at = join(&t_at, "tls");
                tls.only(
                    &s_at,
                    &[
                        "server_name",
                        "alpn",
                        "trust_pointer",
                        "roots_pem",
                        "client_pointer",
                    ],
                )?;
                let trust_pointer = opt_str(tls, &s_at, "trust_pointer")?;
                let roots_pem = opt_str(tls, &s_at, "roots_pem")?;
                if trust_pointer.is_some() == roots_pem.is_some() {
                    return Err(error(
                        &s_at,
                        "state exactly one of trust_pointer (a bound trust anchor) or roots_pem",
                    ));
                }
                Some(Tls {
                    server_name: req_str(tls, &s_at, "server_name")?,
                    alpn: strings(tls, &s_at, "alpn")?,
                    trust_pointer,
                    roots_pem,
                    client_pointer: opt_str(tls, &s_at, "client_pointer")?,
                })
            }
        };
        targets.push(SocketTarget {
            instance: req_str(t, &t_at, "instance")?,
            addr: req_str(t, &t_at, "addr")?,
            tls,
        });
    }
    Ok(Sockets { limits, targets })
}

/// A refusal or failure code: an integer, or the name of an ABI constant.
pub fn code(n: &Node, at: &str) -> Result<u32, Error> {
    match n {
        Node::Str(name) => CODES
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| *v)
            .ok_or_else(|| {
                error(
                    at,
                    format!("`{name}` names no code this runner knows; state the number"),
                )
            }),
        other => u32::try_from(other.as_u64(at)?).map_err(|_| error(at, "a code fits 32 bits")),
    }
}

/// The named codes a cases file may use (busbar-plugin-sdk's REFUSED, FAILED and auth verdict codes).
pub const CODES: [(&str, u32); 30] = {
    use busbar_plugin_sdk::auth as a;
    use busbar_plugin_sdk::fail::{failed as f, refused as r};
    [
        ("R_UNSUPPORTED", r::R_UNSUPPORTED),
        ("R_INVALID", r::R_INVALID),
        ("R_NOT_FOUND", r::R_NOT_FOUND),
        ("R_DENIED", r::R_DENIED),
        ("R_CONFIG", r::R_CONFIG),
        ("R_CONFLICT", r::R_CONFLICT),
        ("R_AUTH_REQUIRED", r::R_AUTH_REQUIRED),
        ("R_BAD_CREDENTIAL", r::R_BAD_CREDENTIAL),
        ("R_EXPIRED", r::R_EXPIRED),
        ("R_RATE_LIMITED", r::R_RATE_LIMITED),
        ("R_BUDGET", r::R_BUDGET),
        ("R_NO_ROUTE", r::R_NO_ROUTE),
        ("R_POLICY", r::R_POLICY),
        ("R_CONNECT_REQUIRED", r::R_CONNECT_REQUIRED),
        ("R_REPLAYED", r::R_REPLAYED),
        ("R_NOT_TRUSTED", r::R_NOT_TRUSTED),
        ("R_VERSION", r::R_VERSION),
        ("F_UNAVAILABLE", f::F_UNAVAILABLE),
        ("F_TIMEOUT", f::F_TIMEOUT),
        ("F_PROTOCOL", f::F_PROTOCOL),
        ("F_INTERNAL", f::F_INTERNAL),
        ("F_LIMIT", f::F_LIMIT),
        ("F_BUSY", f::F_BUSY),
        ("F_UPSTREAM", f::F_UPSTREAM),
        ("NOT_MINE", a::NOT_MINE),
        ("BAD_CREDENTIAL", a::BAD_CREDENTIAL),
        ("EXPIRED", a::EXPIRED),
        ("SECURITY_CHECK", a::SECURITY_CHECK),
        ("KEYS_STALE", a::KEYS_STALE),
        ("OK", 0),
    ]
};

// ---- accessors ------------------------------------------------------------------------------------------

fn req<'n>(n: &'n Node, at: &str, key: &str) -> Result<&'n Node, Error> {
    n.get(key).ok_or_else(|| error(&join(at, key), "missing"))
}

fn req_str(n: &Node, at: &str, key: &str) -> Result<String, Error> {
    Ok(req(n, at, key)?.as_str(&join(at, key))?.to_owned())
}

fn opt_str(n: &Node, at: &str, key: &str) -> Result<Option<String>, Error> {
    n.get(key)
        .map(|v| v.as_str(&join(at, key)).map(str::to_owned))
        .transpose()
}

fn opt_u64(n: &Node, at: &str, key: &str) -> Result<Option<u64>, Error> {
    n.get(key).map(|v| v.as_u64(&join(at, key))).transpose()
}

fn opt_u32(n: &Node, at: &str, key: &str) -> Result<Option<u32>, Error> {
    opt_u64(n, at, key)?
        .map(|v| u32::try_from(v).map_err(|_| error(&join(at, key), "fits 32 bits")))
        .transpose()
}

fn opt_bool(n: &Node, at: &str, key: &str) -> Result<Option<bool>, Error> {
    n.get(key).map(|v| v.as_bool(&join(at, key))).transpose()
}

fn opt_bytes(n: &Node, at: &str, key: &str) -> Result<Vec<u8>, Error> {
    Ok(n.get(key)
        .map(|v| v.as_bytes(&join(at, key)))
        .transpose()?
        .unwrap_or_default())
}

fn strings(n: &Node, at: &str, key: &str) -> Result<Vec<String>, Error> {
    let Some(v) = n.get(key) else {
        return Ok(Vec::new());
    };
    let a_at = join(at, key);
    v.as_array(&a_at)?
        .iter()
        .enumerate()
        .map(|(i, s)| s.as_str(&index(&a_at, i)).map(str::to_owned))
        .collect()
}

/// `[[key]]` / `key = [{..}, ..]`: the tables of an array (empty when absent).
fn tables<'n>(n: &'n Node, at: &str, key: &str) -> Result<&'n [Node], Error> {
    let Some(v) = n.get(key) else {
        return Ok(&[]);
    };
    let a_at = join(at, key);
    let items = v.as_array(&a_at)?;
    for (i, item) in items.iter().enumerate() {
        if !matches!(item, Node::Table(_)) {
            return Err(error(&index(&a_at, i), "must be a table"));
        }
    }
    Ok(items)
}

/// `[[name, value], ..]` pairs of text and bytes.
fn pairs(n: &Node, at: &str, key: &str) -> Result<Vec<(String, Vec<u8>)>, Error> {
    let Some(v) = n.get(key) else {
        return Ok(Vec::new());
    };
    let a_at = join(at, key);
    let mut out = Vec::new();
    for (i, pair) in v.as_array(&a_at)?.iter().enumerate() {
        let p_at = index(&a_at, i);
        let [name, value] = pair.as_array(&p_at)? else {
            return Err(error(&p_at, "a pair is [name, value]"));
        };
        out.push((
            name.as_str(&index(&p_at, 0))?.to_owned(),
            value.as_bytes(&index(&p_at, 1))?,
        ));
    }
    Ok(out)
}

/// A settings bag: absent is `{}`; a string is JSON text, verbatim (so a malformed bag can be stated); any other
/// value is rendered as JSON.
fn settings(n: &Node, at: &str, key: &str) -> Result<Vec<u8>, Error> {
    match n.get(key) {
        None => Ok(b"{}".to_vec()),
        Some(v) => settings_node(v, &join(at, key)),
    }
}

fn settings_node(v: &Node, at: &str) -> Result<Vec<u8>, Error> {
    match v {
        Node::Str(text) => Ok(text.as_bytes().to_vec()),
        other => Ok(other.to_json(at)?.into_bytes()),
    }
}

#[path = "cases_more.rs"]
pub mod more;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_fixtures_mint_a_fresh_bearer_each_run() {
        let source = include_str!("../tests/data/ref-auth-jwt.toml");
        let bearer = || {
            let parsed = parse(source, "auth").expect("mint and read the auth fixture");
            let SuiteBody::Auth { cases, .. } = &parsed.suites[0].body else {
                panic!("expected an auth suite");
            };
            let (_, header) = cases[0]
                .headers
                .iter()
                .find(|(name, _)| name == "authorization")
                .expect("authorization header");
            let token = header.strip_prefix(b"Bearer ").expect("bearer scheme");
            assert_eq!(token.split(|byte| *byte == b'.').count(), 3);
            token.to_vec()
        };
        assert!(bearer() != bearer(), "each run must sign with a fresh key");
    }

    const SECRET: &str = r#"
format = "busbar.conformance.cases/1"
kind = "secret"

[describe]
name = "busbar-secret-env"

[[open]]
name = "a prefix opens"
settings = { prefix = "APP_" }
expect = "ok"

[[open]]
name = "not JSON is refused"
settings = "{ nope"
call = "check"
expect = "config"
code = "R_CONFIG"
text = "settings"

[[secret]]
name = "env"
settings = { prefix = "APP_" }
known = [{ reference = { json = { name = "db" } }, value = "s3cret" }]
absent = ['{"name":"nothing"}']
needs.secrets = [{ pointer = "/token", value = "t" }]
"#;

    #[test]
    fn a_secret_file_parses_into_its_cases() {
        let cases = parse(SECRET, "secret").expect("parses");
        assert_eq!(cases.open.len(), 2);
        assert_eq!(cases.open[0].settings.as_slice(), br#"{"prefix":"APP_"}"#);
        assert_eq!(cases.open[1].settings.as_slice(), b"{ nope");
        assert_eq!(cases.open[1].call, Call::Check);
        assert!(matches!(
            &cases.open[1].expect,
            OpenExpect::Config(Answer { code: Some(5), .. })
        ));
        let SuiteBody::Secret { known, absent } = &cases.suites[0].body else {
            panic!("a secret suite");
        };
        assert_eq!(known[0].0, br#"{"name":"db"}"#);
        assert_eq!(absent[0], br#"{"name":"nothing"}"#);
        assert_eq!(cases.suites[0].needs.secrets[0].0, "/token");
        let ids: Vec<String> = case_ids(&cases).into_iter().map(|(id, _)| id).collect();
        assert_eq!(ids, ["admit", "describe", "open.0", "open.1", "suite.0"]);
    }

    #[test]
    fn a_file_for_another_kind_or_format_is_refused() {
        assert!(parse(SECRET, "store").is_err());
        assert!(parse(&SECRET.replace("cases/1", "cases/2"), "secret").is_err());
        assert!(parse(SECRET, "widget").is_err());
        let stray = SECRET.replace("[[secret]]", "[[store]]");
        assert!(parse(&stray, "secret").is_err());
    }

    #[test]
    fn a_misspelt_key_is_refused_with_its_path() {
        let e = parse(&SECRET.replace("call = ", "cal = "), "secret")
            .err()
            .expect("refused");
        assert_eq!(e.at, "open[1].cal");
    }

    const EXPORT: &str = r#"
format = "busbar.conformance.cases/1"
kind = "export"

[[export]]
name = "a content-only sink"
lines = ['{"schema":"busbar.content.v1"}', { json = { schema = "busbar.content.v1" } }]
"#;

    /// An `[[export]]` case may state the lines the export suite delivers (a content-only sink refuses the suite's
    /// own `{"suite":"line"}`); stated, they are one or more byte strings, and only an export case takes them.
    #[test]
    fn an_export_case_states_the_suite_lines_strictly() {
        let cases = parse(EXPORT, "export").expect("`lines` is an export case key");
        let SuiteBody::Export { lines } = &cases.suites[0].body else {
            panic!("an export suite");
        };
        assert_eq!(lines[0], br#"{"schema":"busbar.content.v1"}"#);
        assert_eq!(lines[1], br#"{"schema":"busbar.content.v1"}"#);
        let row = EXPORT
            .lines()
            .find(|l| l.starts_with("lines"))
            .expect("the lines row");
        let cases = parse(&EXPORT.replace(row, ""), "export").expect("parses");
        assert!(matches!(&cases.suites[0].body, SuiteBody::Export { lines } if lines.is_empty()));
        for (bad, at) in [
            ("lines = []", "export[0].lines"),
            ("lines = [1]", "export[0].lines[0]"),
            ("lines = 'x'", "export[0].lines"),
        ] {
            let e = parse(&EXPORT.replace(row, bad), "export").err();
            assert_eq!(e.expect(bad).at, at, "{bad}");
        }
        let secret = SECRET.replace("absent = [", "lines = ['x']\nabsent = [");
        assert_eq!(
            parse(&secret, "secret").err().expect("refused").at,
            "secret[0].lines"
        );
    }

    #[test]
    fn env_names_are_busbar_test_only() {
        assert_eq!(
            env_names("a = \"{env:BUSBAR_TEST_DB_URL}\" b = \"{env:BUSBAR_TEST_DB_URL}\"")
                .expect("ok"),
            ["BUSBAR_TEST_DB_URL"]
        );
        for bad in [
            "{env:HOME}",
            "{env:BUSBAR_TEST_}",
            "{env:BUSBAR_TEST_lower}",
            "{env:CI_JOB_TOKEN}",
            "{env:BUSBAR_TEST_X",
        ] {
            assert!(env_names(bad).is_err(), "{bad}");
        }
    }
}
