// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE PUBLISHED TRY (forge.example/getting-started/#try), run against the built binary on every
//! engine pipeline, so a release cannot ship a quickstart that does not work. The steps are read
//! from `fixtures/getting-started-try.json`, a shared copy of the marketing site's one
//! source (example-private/marketing `website/src/data/quickstart.mjs` `tryPath`, written by
//! `node ci/scripts/try-path.mjs json`); the marketing qa job `try-path` refuses a promotion whose
//! Try differs from this copy, and runs the same steps verbatim in a shell against the release
//! install. Only the install origin and release environment are bound from the publication; all
//! commands and expected responses remain byte-for-byte identical. Change the page, re-sync this
//! copy, land both.
//!
//! Every command is run as the page prints it: its shell words are read here (quotes, `\` line
//! continuations, `$VAR`, `$(...)`, one `for` loop, pipes into `jq`) and `curl`, `jq` and
//! `./busbar` are carried out against the real binary. A command this reader does not know fails
//! the test, never skips it. Each answer is held to the one the page shows: JSON field by field
//! (every field shown must come back with the shown value; a field the copy names in
//! `check.varies` only with the shown type), text exactly, and a refusal outcome only as the
//! page's own text allows (`also`).
//!
//! What is not the page's, and only this: the provider. CI holds no Anthropic account, so the
//! shipped catalog's `anthropic` entry is pointed at a loopback TLS stand-in answering in
//! Anthropic's Messages shape (`check.upstream`: the completion text and token counts the page
//! shows), and the config gains one `outbound.tls` destination trusting the stand-in's private CA.
//! The listeners move from the page's fixed `:8080`/`:8081` to free ports (tests run in parallel)
//! and every command's URL follows them.

#![cfg(unix)]
#![cfg(all(
    linked_section_pools,
    linked_section_tools,
    linked_section_agents,
    linked_section_decisions,
    linked_section_streams
))]

use crate::common;
use crate::e2e_support;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use busbar_contract::json::{json, JsonContainerTrait as _, JsonValueTrait as _, Value};
use common::upstream;
use e2e_support::{send, Reply};

/// The pinned copy of the published Try.
const TRY: &str = include_str!("fixtures/getting-started-try.json");

/// The port every published command and config names for the data listener.
const PAGE_DATA_PORT: u16 = 8080;
/// The port the published commands name for the admin listener (the engine's default).
const PAGE_ADMIN_PORT: u16 = 8081;

fn the_try() -> Value {
    busbar_contract::json::parse_value(TRY.as_bytes())
        .expect("fixtures/getting-started-try.json is JSON")
}

fn text<'v>(value: &'v Value, what: &str) -> &'v str {
    value
        .as_str()
        .unwrap_or_else(|| panic!("the Try's `{what}` is a string: {value}"))
}

/// One part of the Try, as the page orders it.
struct Step {
    name: String,
    cmd: String,
    out: Option<String>,
    also: Vec<String>,
    serve: bool,
}

fn steps(part: &Value) -> Vec<Step> {
    part["steps"]
        .as_array()
        .expect("a part lists its steps")
        .iter()
        .map(|step| Step {
            name: text(&step["name"], "name").to_owned(),
            cmd: text(&step["cmd"], "cmd").to_owned(),
            out: step.get("out").map(|out| text(out, "out").to_owned()),
            also: step.get("also").map_or_else(Vec::new, |also| {
                also.as_array()
                    .expect("`also` lists outcomes")
                    .iter()
                    .map(|alt| text(alt, "also").to_owned())
                    .collect()
            }),
            serve: step.get("serve").and_then(|serve| serve.as_bool()) == Some(true),
        })
        .collect()
}

/// The JSON kind of a value, as an answer is held to the shown one.
fn kind(value: &Value) -> &'static str {
    if value.is_null() {
        "null"
    } else if value.is_boolean() {
        "boolean"
    } else if value.is_number() {
        "number"
    } else if value.is_str() {
        "string"
    } else if value.as_array().is_some() {
        "array"
    } else {
        "object"
    }
}

fn subset(want: &Value, got: &Value, varies: &[String], at: &str, out: &mut Vec<String>) {
    let at_or_root = if at.is_empty() { "." } else { at };
    if kind(want) != kind(got) {
        out.push(format!(
            "{at_or_root}: expected {} {want}, got {got}",
            kind(want)
        ));
        return;
    }
    if let (Some(want), Some(got)) = (want.as_array(), got.as_array()) {
        if want.len() != got.len() {
            out.push(format!(
                "{at_or_root}: expected {} item(s), got {}",
                want.len(),
                got.len()
            ));
            return;
        }
        for (i, (w, g)) in want.iter().zip(got.iter()).enumerate() {
            subset(w, g, varies, &format!("{at}[{i}]"), out);
        }
        return;
    }
    if let Some(members) = want.as_object() {
        for (key, w) in members.iter() {
            let Some(g) = got.get(key) else {
                out.push(format!("{at}.{key}: missing (got {got})"));
                continue;
            };
            if varies.iter().any(|v| v == key) {
                if kind(w) != kind(g) {
                    out.push(format!("{at}.{key}: expected a {}, got {g}", kind(w)));
                }
                continue;
            }
            subset(w, g, varies, &format!("{at}.{key}"), out);
        }
        return;
    }
    if want != got {
        out.push(format!("{at_or_root}: expected {want}, got {got}"));
    }
}

/// Every difference between the answer the page shows and the one that came back.
fn mismatches(shown: &str, actual: &str, varies: &[String]) -> Vec<String> {
    let trimmed = shown.trim();
    let json_shown = (trimmed.starts_with('{') || trimmed.starts_with('['))
        .then(|| busbar_contract::json::parse_value(trimmed.as_bytes()).ok())
        .flatten();
    let Some(want) = json_shown else {
        return if actual.trim_end() == shown.trim_end() {
            Vec::new()
        } else {
            vec![format!("expected {shown:?}, got {:?}", actual.trim_end())]
        };
    };
    let Ok(got) = busbar_contract::json::parse_value(actual.trim().as_bytes()) else {
        return vec![format!("expected JSON, got {actual:?}")];
    };
    let mut out = Vec::new();
    subset(&want, &got, varies, "", &mut out);
    out
}

fn step_problems(step: &Step, actual: &str, varies: &[String]) -> Vec<String> {
    let Some(shown) = &step.out else {
        return Vec::new();
    };
    let first = mismatches(shown, actual, varies);
    if first.is_empty()
        || step
            .also
            .iter()
            .any(|alt| mismatches(alt, actual, varies).is_empty())
    {
        return Vec::new();
    }
    first
}

/// The node a serve step started. Dropping it stops the process; a failing test prints its log.
struct Served {
    child: Child,
    log: PathBuf,
}

impl Drop for Served {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::thread::panicking() {
            eprintln!(
                "--- the node's log:\n{}",
                std::fs::read_to_string(&self.log).unwrap_or_default()
            );
        }
    }
}

/// One terminal of the page: its variables, and what its commands reached.
struct Shell {
    dir: PathBuf,
    data: u16,
    admin: u16,
    vars: BTreeMap<String, String>,
    /// Every answer `curl` got, in order.
    replies: Vec<Reply>,
    node: Option<Served>,
}

impl Shell {
    fn new(dir: &Path, data: u16, admin: u16) -> Shell {
        Shell {
            dir: dir.to_path_buf(),
            data,
            admin,
            vars: BTreeMap::new(),
            replies: Vec::new(),
            node: None,
        }
    }

    /// Run one published command block; its standard output.
    fn run(&mut self, block: &str) -> String {
        let trimmed = block.trim();
        if let Some(header) = trimmed.strip_prefix("for ") {
            return self.run_for(header, block);
        }
        let mut out = String::new();
        for command in split_commands(block) {
            out.push_str(&self.pipeline(&command));
        }
        out
    }

    /// `for NAME in WORDS; do BODY done`, the one loop the page prints.
    fn run_for(&mut self, header: &str, block: &str) -> String {
        let (head, rest) = header
            .split_once("; do\n")
            .unwrap_or_else(|| panic!("a `for` loop the test does not know: {block}"));
        let (name, list) = head
            .split_once(" in ")
            .unwrap_or_else(|| panic!("a `for` loop without `in`: {block}"));
        let body = rest
            .trim_end()
            .strip_suffix("done")
            .unwrap_or_else(|| panic!("a `for` loop that does not end in `done`: {block}"));
        let mut out = String::new();
        for value in list.split_whitespace() {
            self.vars.insert(name.trim().to_owned(), value.to_owned());
            out.push_str(&self.run(body));
        }
        out
    }

    fn pipeline(&mut self, command: &str) -> String {
        let words = self.words(command);
        let mut input: Option<String> = None;
        for segment in words.split(|word| matches!(word, Word::Pipe)) {
            let args: Vec<String> = segment
                .iter()
                .map(|word| match word {
                    Word::Text(text) => text.clone(),
                    Word::Pipe => unreachable!("split on pipes"),
                })
                .collect();
            if args.is_empty() {
                panic!("an empty pipeline segment in {command:?}");
            }
            input = Some(self.simple(&args, input.as_deref()));
        }
        input.unwrap_or_default()
    }

    fn simple(&mut self, args: &[String], stdin: Option<&str>) -> String {
        let mut env = Vec::new();
        let mut at = 0;
        while let Some((name, value)) = args.get(at).and_then(|word| assignment(word)) {
            env.push((name.to_owned(), value.to_owned()));
            at += 1;
        }
        let Some(program) = args.get(at) else {
            self.vars.extend(env);
            return String::new();
        };
        let rest = &args[at + 1..];
        match program.as_str() {
            "export" => {
                for word in rest {
                    let (name, value) = assignment(word)
                        .unwrap_or_else(|| panic!("`export` of a non-assignment: {word}"));
                    self.vars.insert(name.to_owned(), value.to_owned());
                }
                String::new()
            }
            "curl" => self.curl(rest),
            "jq" => jq(rest, stdin.unwrap_or("")),
            // `printf %s "$X"`: the argument, no newline.
            "printf" if rest.first().map(String::as_str) == Some("%s") => rest[1..].concat(),
            // `openssl dgst -sha256 -r`: the digest of standard input, `<hex> *stdin`.
            "openssl"
                if rest
                    .iter()
                    .map(String::as_str)
                    .eq(["dgst", "-sha256", "-r"]) =>
            {
                format!(
                    "{} *stdin\n",
                    busbar_contract::redacted::sha256_hex(stdin.unwrap_or("").as_bytes())
                )
            }
            // `cut -d<c> -f<n>`: the n-th field of each line.
            "cut" => cut(rest, stdin.unwrap_or("")),
            "./busbar" if rest.is_empty() => {
                self.serve(&env);
                String::new()
            }
            "./busbar" if rest.len() == 1 && rest[0] == "--generate-signing-key" => {
                let out = Command::new(common::boot::exe())
                    .arg("--generate-signing-key")
                    .current_dir(&self.dir)
                    .output()
                    .expect("run busbar --generate-signing-key");
                assert!(
                    out.status.success(),
                    "`./busbar --generate-signing-key` failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
                String::from_utf8(out.stdout).expect("the signing key is text")
            }
            other => panic!("the Try runs a command this test does not know: {other} {rest:?}"),
        }
    }

    /// `BUSBAR_CONFIG=./config.yaml ./busbar`: start the node in this terminal, as the page does,
    /// and wait until it answers `/healthz`.
    fn serve(&mut self, env: &[(String, String)]) {
        assert!(
            self.node.is_none(),
            "the Try starts Busbar twice in one part"
        );
        let log = self.dir.join("busbar.log");
        let out = std::fs::File::create(&log).expect("the node's log");
        let mut command = Command::new(common::boot::exe());
        command
            .current_dir(&self.dir)
            .env_remove("BUSBAR_PROVIDERS")
            .env_remove("BUSBAR_CONFIG")
            .env_remove("BUSBAR_ADMIN_TOKEN")
            .stdin(Stdio::null())
            .stdout(out.try_clone().expect("the node's log, twice"))
            .stderr(out);
        for (name, value) in self.vars.iter().chain(env.iter().map(|(k, v)| (k, v))) {
            command.env(name, value);
        }
        let node = Served {
            child: command.spawn().expect("spawn busbar"),
            log,
        };
        self.node = Some(node);
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let node = self.node.as_mut().expect("the node just started");
            if let Some(status) = node.child.try_wait().expect("try_wait") {
                panic!(
                    "busbar exited before serving ({status:?}):\n{}",
                    std::fs::read_to_string(&node.log).unwrap_or_default()
                );
            }
            if common::boot::healthz_answers(self.data) {
                return;
            }
            assert!(Instant::now() < deadline, "busbar never answered /healthz");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// `curl` with the options the page prints: `-s`, `-X`, `-H`, `-d`, `-o /dev/null`, `-w`.
    fn curl(&mut self, args: &[String]) -> String {
        let mut method: Option<String> = None;
        let mut headers: Vec<(String, String)> = Vec::new();
        let mut data: Option<String> = None;
        let mut discard = false;
        let mut write_out: Option<String> = None;
        let mut url: Option<String> = None;
        let mut it = args.iter();
        while let Some(arg) = it.next() {
            let mut value = || {
                it.next()
                    .unwrap_or_else(|| panic!("curl {arg} without its value"))
                    .clone()
            };
            match arg.as_str() {
                "-s" => {}
                "-X" => method = Some(value()),
                "-H" => {
                    let header = value();
                    let (name, value) = header
                        .split_once(':')
                        .unwrap_or_else(|| panic!("a curl header without a colon: {header}"));
                    headers.push((name.trim().to_owned(), value.trim().to_owned()));
                }
                "-d" => data = Some(value()),
                "-o" => {
                    assert_eq!(
                        value(),
                        "/dev/null",
                        "curl -o names only /dev/null on the page"
                    );
                    discard = true;
                }
                "-w" => write_out = Some(value()),
                flag if flag.starts_with('-') => {
                    panic!("a curl option the test does not know: {flag}")
                }
                _ => url = Some(arg.clone()),
            }
        }
        let url = url.expect("curl names a URL");
        let rest = url
            .strip_prefix("http://")
            .unwrap_or_else(|| panic!("the page's URLs are loopback http: {url}"));
        let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        let (host, port) = authority
            .split_once(':')
            .unwrap_or_else(|| panic!("the page's URLs name a port: {url}"));
        assert!(
            host == "localhost" || host == "127.0.0.1",
            "the page's URLs are loopback: {url}"
        );
        let port = match port.parse::<u16>() {
            Ok(PAGE_DATA_PORT) => self.data,
            Ok(PAGE_ADMIN_PORT) => self.admin,
            _ => panic!("a port the page's config does not listen on: {url}"),
        };
        let method =
            method.unwrap_or_else(|| if data.is_some() { "POST" } else { "GET" }.to_owned());
        let path = if path.is_empty() { "/" } else { path };
        let header_refs: Vec<(&str, &str)> = headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        let reply = send(
            port,
            &method,
            path,
            &header_refs,
            data.as_deref().unwrap_or("").as_bytes(),
        );
        let mut out = if discard { String::new() } else { reply.text() };
        if let Some(format) = write_out {
            out.push_str(
                &format
                    .replace("%{http_code}", &reply.status.to_string())
                    .replace("\\n", "\n"),
            );
        }
        self.replies.push(reply);
        out
    }

    /// One command's words, expanded as `sh` would: quotes removed, `$NAME` and `$(...)`
    /// substituted, `\` line continuations joined.
    fn words(&mut self, command: &str) -> Vec<Word> {
        let chars: Vec<char> = command.chars().collect();
        let mut words = Vec::new();
        let mut current = String::new();
        let mut in_word = false;
        let mut i = 0;
        while i < chars.len() {
            let c = chars[i];
            match c {
                '\\' if chars.get(i + 1) == Some(&'\n') => i += 2,
                '\\' => {
                    if let Some(next) = chars.get(i + 1) {
                        current.push(*next);
                    }
                    in_word = true;
                    i += 2;
                }
                '\'' => {
                    let end = (i + 1..chars.len())
                        .find(|&j| chars[j] == '\'')
                        .unwrap_or_else(|| panic!("an unclosed ' in {command:?}"));
                    current.extend(&chars[i + 1..end]);
                    in_word = true;
                    i = end + 1;
                }
                '"' => {
                    i += 1;
                    loop {
                        let Some(&d) = chars.get(i) else {
                            panic!("an unclosed \" in {command:?}");
                        };
                        match d {
                            '"' => {
                                i += 1;
                                break;
                            }
                            '\\' if matches!(chars.get(i + 1), Some('"' | '\\' | '$' | '`')) => {
                                current.push(chars[i + 1]);
                                i += 2;
                            }
                            '$' => i = self.expand(&chars, i, &mut current),
                            _ => {
                                current.push(d);
                                i += 1;
                            }
                        }
                    }
                    in_word = true;
                }
                '$' => {
                    i = self.expand(&chars, i, &mut current);
                    in_word = true;
                }
                ' ' | '\t' | '\n' => {
                    if in_word {
                        words.push(Word::Text(std::mem::take(&mut current)));
                        in_word = false;
                    }
                    i += 1;
                }
                '|' => {
                    if in_word {
                        words.push(Word::Text(std::mem::take(&mut current)));
                        in_word = false;
                    }
                    words.push(Word::Pipe);
                    i += 1;
                }
                '#' if !in_word => {
                    while i < chars.len() && chars[i] != '\n' {
                        i += 1;
                    }
                }
                _ => {
                    current.push(c);
                    in_word = true;
                    i += 1;
                }
            }
        }
        if in_word {
            words.push(Word::Text(current));
        }
        words
    }

    /// The expansion at `chars[at] == '$'` appended to `out`; the index after it.
    fn expand(&mut self, chars: &[char], at: usize, out: &mut String) -> usize {
        match chars.get(at + 1) {
            Some('(') => {
                let end = closing_paren(chars, at + 1);
                let inner: String = chars[at + 2..end].iter().collect();
                let produced = self.run(&inner);
                out.push_str(produced.trim_end_matches('\n'));
                end + 1
            }
            Some(c) if c.is_ascii_alphabetic() || *c == '_' => {
                let end = (at + 1..chars.len())
                    .find(|&j| !(chars[j].is_ascii_alphanumeric() || chars[j] == '_'))
                    .unwrap_or(chars.len());
                let name: String = chars[at + 1..end].iter().collect();
                let value = self
                    .vars
                    .get(&name)
                    .unwrap_or_else(|| panic!("the Try reads ${name}, which no earlier step set"));
                out.push_str(value);
                end
            }
            _ => {
                out.push('$');
                at + 1
            }
        }
    }
}

enum Word {
    Text(String),
    Pipe,
}

/// `cut -d<c> -f<n>` for the one form the page prints.
fn cut(args: &[String], stdin: &str) -> String {
    let delimiter = args
        .iter()
        .find_map(|arg| arg.strip_prefix("-d"))
        .and_then(|d| d.chars().next())
        .unwrap_or_else(|| panic!("a cut call the test does not know: {args:?}"));
    let field: usize = args
        .iter()
        .find_map(|arg| arg.strip_prefix("-f"))
        .and_then(|n| n.parse().ok())
        .filter(|n| *n >= 1)
        .unwrap_or_else(|| panic!("a cut call the test does not know: {args:?}"));
    assert_eq!(args.len(), 2, "a cut call the test does not know: {args:?}");
    stdin
        .lines()
        .map(|line| format!("{}\n", line.split(delimiter).nth(field - 1).unwrap_or(line)))
        .collect()
}

/// `NAME=VALUE` as a shell assignment word: the name and the value.
fn assignment(word: &str) -> Option<(&str, &str)> {
    word.split_once('=').filter(|(name, _)| {
        !name.is_empty()
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && !name.starts_with(|c: char| c.is_ascii_digit())
    })
}

/// The index of the `)` closing the `(` at `open`, quotes respected.
fn closing_paren(chars: &[char], open: usize) -> usize {
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    for (j, &c) in chars.iter().enumerate().skip(open) {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '\'' | '"') => quote = Some(c),
            (None, '(') => depth += 1,
            (None, ')') => {
                depth -= 1;
                if depth == 0 {
                    return j;
                }
            }
            _ => {}
        }
    }
    panic!("an unclosed $( in {:?}", chars.iter().collect::<String>())
}

/// A block's commands: split on newlines and `;` outside quotes and `$(...)`, `\` continuations
/// joined, comments and blank lines dropped.
fn split_commands(block: &str) -> Vec<String> {
    let chars: Vec<char> = block.chars().collect();
    let mut commands = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut depth = 0usize;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        match (quote, c) {
            (None, '\\') if chars.get(i + 1) == Some(&'\n') => {
                current.push_str("\\\n");
                i += 2;
                continue;
            }
            (Some(q), c) if c == q => quote = None,
            (Some('"'), '\\') => {
                current.push(c);
                if let Some(next) = chars.get(i + 1) {
                    current.push(*next);
                }
                i += 2;
                continue;
            }
            (Some(_), _) => {}
            (None, '\'' | '"') => quote = Some(c),
            (None, '(') => depth += 1,
            (None, ')') => depth = depth.saturating_sub(1),
            (None, '#') if depth == 0 && current.trim().is_empty() => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
                continue;
            }
            (None, '\n' | ';') if depth == 0 => {
                if !current.trim().is_empty() {
                    commands.push(std::mem::take(&mut current));
                }
                current.clear();
                i += 1;
                continue;
            }
            _ => {}
        }
        current.push(c);
        i += 1;
    }
    if !current.trim().is_empty() {
        commands.push(current);
    }
    commands
}

/// `jq [-r] FILTER` for the filters the page prints: `.`, `.name`, `.a[0].b`.
fn jq(args: &[String], stdin: &str) -> String {
    let (raw, filter) = match args {
        [flag, filter] if flag == "-r" => (true, filter.as_str()),
        [filter] => (false, filter.as_str()),
        _ => panic!("a jq call the test does not know: {args:?}"),
    };
    let Ok(document) = busbar_contract::json::parse_value(stdin.trim().as_bytes()) else {
        // jq prints nothing on stdout for input it cannot parse.
        return String::new();
    };
    let path = filter
        .strip_prefix('.')
        .unwrap_or_else(|| panic!("a jq filter the test does not know: {filter}"));
    let mut at = document;
    let mut rest = path;
    while !rest.is_empty() {
        let rest_now = rest.strip_prefix('.').unwrap_or(rest);
        if let Some(index) = rest_now.strip_prefix('[') {
            let (n, after) = index
                .split_once(']')
                .unwrap_or_else(|| panic!("a jq filter the test does not know: {filter}"));
            let n: usize = n
                .parse()
                .unwrap_or_else(|_| panic!("a jq index the test does not know: {filter}"));
            at = at.get(n).cloned().unwrap_or_default();
            rest = after;
        } else {
            let end = rest_now.find(['.', '[']).unwrap_or(rest_now.len());
            let key = &rest_now[..end];
            assert!(
                !key.is_empty() && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'),
                "a jq filter the test does not know: {filter}"
            );
            at = at.get(key).cloned().unwrap_or_default();
            rest = &rest_now[end..];
        }
    }
    match at.as_str() {
        Some(s) if raw => format!("{s}\n"),
        _ => format!(
            "{}\n",
            busbar_contract::json::to_string_pretty(&at).expect("a JSON value prints")
        ),
    }
}

/// A scratch directory for one part: the page's working directory.
fn workdir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "busbar-try-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos())
    ));
    std::fs::create_dir_all(&dir).expect("the part's directory");
    dir
}

/// The shipped catalog, its `anthropic` entry pointed at the stand-in.
fn catalog(stand_in: &str) -> String {
    let shipped =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../providers.yaml"))
            .expect("the shipped providers.yaml");
    let start = shipped
        .find("\nanthropic:\n")
        .expect("the shipped catalog has an `anthropic` entry")
        + 1;
    // The entry runs to the next top-level key (a line starting with neither space nor `#`).
    let body = start + "anthropic:\n".len();
    let mut end = shipped.len();
    let mut offset = body;
    for line in shipped[body..].split_inclusive('\n') {
        if line.starts_with(|c: char| !c.is_whitespace() && c != '#') {
            end = offset;
            break;
        }
        offset += line.len();
    }
    let entry = &shipped[start..end];
    let line = entry
        .lines()
        .find(|line| line.starts_with("  base_url:"))
        .expect("the shipped `anthropic` entry states its base_url");
    let pointed = entry.replacen(line, &format!("  base_url: {stand_in}"), 1);
    format!("{}{pointed}{}", &shipped[..start], &shipped[end..])
}

/// The part's config as the page writes it, on this run's ports, trusting the stand-in.
fn config(page: &str, data: u16, admin: u16, ca_pem: &str) -> String {
    let listen = format!("listen: \"127.0.0.1:{PAGE_DATA_PORT}\"");
    assert!(
        page.contains(&listen),
        "the Try's config listens on :{PAGE_DATA_PORT}"
    );
    let ca = busbar_contract::json::to_string(ca_pem).expect("a YAML-compatible PEM string");
    // The stand-in is loopback and the catalog's (the page writes no base_url): the operator consents.
    let provider = "providers:\n  anthropic:\n";
    assert!(
        page.contains(provider),
        "the Try's config names the anthropic provider"
    );
    let page = page.replacen(provider, &format!("{provider}    allow_private: true\n"), 1);
    format!(
        "{}\nadmin_listen: \"127.0.0.1:{admin}\"\n\
         outbound:\n  tls:\n    destinations:\n      - match: \"127.0.0.1\"\n        trust_anchors: [{ca}]\n",
        page.replacen(&listen, &format!("listen: \"127.0.0.1:{data}\""), 1)
    )
}

/// The stand-in Anthropic for one part: every message call is answered with the scripted message.
fn stand_in(answer: &Value) -> upstream::Responder {
    let message = json!({
        "id": "msg_try_path",
        "type": "message",
        "role": "assistant",
        "model": text(&answer["model"], "check.upstream.model"),
        "content": [{ "type": "text", "text": text(&answer["text"], "check.upstream.text") }],
        "stop_reason": "end_turn",
        "stop_sequence": null,
        "usage": {
            "input_tokens": answer["input_tokens"].as_u64().expect("input_tokens"),
            "output_tokens": answer["output_tokens"].as_u64().expect("output_tokens"),
        },
    });
    let body = busbar_contract::json::parse_foreign(
        &busbar_contract::json::to_vec(&message).expect("the message is JSON"),
    )
    .expect("the message reads as the responder's body");
    upstream::Responder::start_tls(BTreeMap::from([(
        String::new(),
        upstream::Answer::Http { status: 200, body },
    )]))
}

/// The provider calls the stand-in received (every chat body counts under `""`).
fn provider_calls(stand_in: &upstream::Responder) -> usize {
    stand_in.received().get("").copied().unwrap_or(0)
}

/// Run one part of the Try: write its config, start Busbar from the first terminal, run every
/// other step in the second, and hold each answer to the page's. The two terminals and the
/// stand-in, for the part's own assertions.
fn run_part(
    name: &str,
    first: &mut Option<Shell>,
) -> (Shell, Vec<(Step, String)>, upstream::Responder) {
    let the_try = the_try();
    let part = &the_try[name];
    let varies: Vec<String> = the_try["check"]["varies"]
        .as_array()
        .expect("check.varies")
        .iter()
        .map(|v| text(v, "check.varies").to_owned())
        .collect();
    let provider = stand_in(&the_try["check"]["upstream"][name]);
    let dir = workdir(name);
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    std::fs::write(dir.join("providers.yaml"), catalog(&provider.url())).expect("providers.yaml");
    std::fs::write(
        dir.join("config.yaml"),
        config(
            text(&part["config"], "config"),
            data,
            admin,
            provider.ca_pem.as_deref().expect("the stand-in is TLS"),
        ),
    )
    .expect("config.yaml");

    // The first terminal keeps what it exported in an earlier part (the page: "ANTHROPIC_KEY is
    // still exported from step 3"); it serves this part's node on this part's ports.
    let mut serving = first.take().map_or_else(
        || Shell::new(&dir, data, admin),
        |earlier| Shell {
            vars: earlier.vars,
            ..Shell::new(&dir, data, admin)
        },
    );
    let mut second = Shell::new(&dir, data, admin);
    let mut answered = Vec::new();
    let mut problems = Vec::new();
    for step in steps(part) {
        if step.serve {
            serving.run(&step.cmd);
            continue;
        }
        let out = second.run(&step.cmd);
        for problem in step_problems(&step, &out, &varies) {
            problems.push(format!("{name} {}: {problem}", step.name));
        }
        answered.push((step, out));
    }
    assert!(serving.node.is_some(), "{name}: no step started Busbar");
    assert!(
        problems.is_empty(),
        "the published Try does not answer as the page shows:\n  {}\nthe node's log:\n{}",
        problems.join("\n  "),
        std::fs::read_to_string(dir.join("busbar.log")).unwrap_or_default()
    );
    second.node = serving.node.take();
    *first = Some(serving);
    (second, answered, provider)
}

#[test]
fn the_published_try_installer_keeps_stage_and_release_binding() {
    // The marketing gate binds only these publication slots, then compares every byte of the
    // complete fixture with the page. A concrete host here would silently pin one stage forever.
    let published = the_try();
    assert_eq!(
        text(&published["install"], "install"),
        "curl -fsSL {{downloadOrigin}}/install.sh | {{releaseEnvironment}}sh"
    );
}

#[test]
fn the_published_try_part_1_serves_a_first_request_as_the_page_shows() {
    let mut first = None;
    let (second, _, provider) = run_part("part1", &mut first);
    assert_eq!(
        provider_calls(&provider),
        1,
        "the one published request reached the provider once"
    );
    drop(second);
}

#[test]
fn the_published_try_part_2_meters_and_refuses_as_the_page_shows() {
    // Part 2 restarts the node from the terminal part 1 left, as the page does.
    let mut first = None;
    let (part1, _, _) = run_part("part1", &mut first);
    drop(part1);
    let (second, answered, provider) = run_part("part2", &mut first);
    let loop_out = answered
        .iter()
        .find(|(step, _)| step.name == "deny-loop")
        .map(|(_, out)| out.clone())
        .expect("part 2 breaks the limit");
    let served_in_loop = loop_out.matches("HTTP 200").count();
    // Money and the page's claim: a refused request never reaches the provider.
    assert_eq!(
        provider_calls(&provider),
        1 + served_in_loop,
        "only the governed request and the loop's served ones reached the provider: {loop_out}"
    );
    let refused: Vec<&Reply> = second
        .replies
        .iter()
        .filter(|reply| reply.status == 429)
        .collect();
    assert!(!refused.is_empty(), "the limit refused a request");
    for reply in refused {
        let seconds: u64 = reply
            .header("retry-after")
            .unwrap_or_else(|| panic!("a 429 states Retry-After: {:?}", reply.headers))
            .parse()
            .expect("Retry-After is whole seconds");
        assert!(seconds >= 1, "Retry-After is at least one second");
    }
}
