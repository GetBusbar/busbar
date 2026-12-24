// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//! Running a scenario: docker services, mocks, boot, setup, then per case a c=1 latency probe
//! (through the gateway and straight to the mock), a warmed-up load window with RSS sampling and
//! CPU accounting, and a post-load RSS reading.

use crate::capacity;
use crate::driver::{self, pct_us, Outcome, Plan, Proto, Shape};
use crate::gateway::{self, BootSpec, Gateway};
use crate::mock::Mock;
use crate::procstat;
use crate::scenario::{self, CaseSpec, DockerService, Listener, ReqSpec, Scenario, Step};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

/// Phase lengths.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Windows {
    pub idle_s: f64,
    pub probe_s: f64,
    pub warmup_s: f64,
    pub measure_s: f64,
    pub post_s: f64,
}

impl Windows {
    pub fn short() -> Self {
        Self {
            idle_s: 1.0,
            probe_s: 0.7,
            warmup_s: 1.0,
            measure_s: 3.0,
            post_s: 1.0,
        }
    }
    pub fn long() -> Self {
        Self {
            idle_s: 10.0,
            probe_s: 5.0,
            warmup_s: 5.0,
            measure_s: 60.0,
            post_s: 30.0,
        }
    }
}

pub struct Env {
    pub bin: PathBuf,
    pub version: (u32, u32, u32),
    pub windows: Windows,
    pub plugins_dir: Option<PathBuf>,
    pub work_root: PathBuf,
    pub mock_threads: usize,
    pub rt: tokio::runtime::Runtime,
    pub keep_work: bool,
    pub drain: bool,
    pub pressure: bool,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Pcts {
    pub p50: f64,
    pub p90: f64,
    pub p99: f64,
    pub p999: f64,
    pub max: f64,
}

impl Pcts {
    fn of(h: &hdrhistogram::Histogram<u64>) -> Self {
        Self {
            p50: pct_us(h, 0.50),
            p90: pct_us(h, 0.90),
            p99: pct_us(h, 0.99),
            p999: pct_us(h, 0.999),
            max: if h.is_empty() {
                0.0
            } else {
                h.max() as f64 / 1000.0
            },
        }
    }
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Rss {
    pub idle_mib: f64,
    pub steady_mib: f64,
    pub peak_mib: f64,
    pub post_mib: f64,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct BackgroundResult {
    pub rps: f64,
    pub ok: u64,
    pub latency_us: Pcts,
    pub errors: BTreeMap<String, u64>,
    pub status_samples: BTreeMap<u16, String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct CaseResult {
    pub scenario: String,
    pub group: String,
    pub case: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub shape: String,
    pub proto: String,
    pub rps: f64,
    pub ok: u64,
    /// Answered bodies checked against the case's `contains:` (every one), and those missing it.
    pub body_total: u64,
    pub body_miss: u64,
    pub errors: BTreeMap<String, u64>,
    pub status_samples: BTreeMap<u16, String>,
    /// The gateway ran out of room ([`capacity`]): the case failed and the run ends with it.
    pub saturated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub drain: Option<crate::drain::Report>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_drain: Option<crate::failure_drain::Evidence>,
    /// Under load, microseconds.
    pub latency_us: Pcts,
    /// Time to first body chunk under load (streamed answers), microseconds.
    pub first_byte_us: Pcts,
    /// c=1 through the gateway.
    pub probe_gateway_us: Pcts,
    /// c=1 straight to the mock (the same upstream request).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub probe_direct_us: Option<Pcts>,
    /// Gateway minus upstream at c=1: p50, p99.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub added_p50_us: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub added_p99_us: Option<f64>,
    /// Gateway process CPU time over the load window / requests served in it, background included.
    /// None when CPU was not measured (no sampler on this platform, sampler thread failed, or
    /// the case was skipped or failed).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_us_per_req: Option<f64>,
    /// The hammer's own CPU (driver + mocks) per request over the same window.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hammer_cpu_us_per_req: Option<f64>,
    pub rss: Rss,
    /// (mean rps of the last third of the windows - first third) / first third, percent.
    pub drift_pct: Option<f64>,
    pub windows_rps: Vec<u64>,
    pub boot_ms: f64,
    pub threads: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub background: Option<BackgroundResult>,
    pub mock_hits: Value,
}

fn mib(b: u64) -> f64 {
    b as f64 / (1024.0 * 1024.0)
}

fn skipped(s: &Scenario, why: String) -> CaseResult {
    CaseResult {
        scenario: s.name.clone(),
        group: s.group.clone(),
        case: "-".into(),
        status: "skipped".into(),
        note: Some(why),
        ..Default::default()
    }
}

fn failed(s: &Scenario, case: &str, why: String) -> CaseResult {
    CaseResult {
        scenario: s.name.clone(),
        group: s.group.clone(),
        case: case.into(),
        status: "failed".into(),
        note: Some(why),
        ..Default::default()
    }
}

/// Running docker containers and the shell steps that run before they are removed (a bind
/// mount the container filled with files the hammer's user cannot delete), removed on drop.
struct Containers(Vec<String>, Vec<ShellStep>);

impl Drop for Containers {
    fn drop(&mut self) {
        for step in &self.1 {
            if let Err(e) = run_sh(step, &std::env::temp_dir(), Duration::from_secs(30)) {
                eprintln!("docker cleanup: {e}");
            }
        }
        for id in &self.0 {
            match gateway::bounded_output(
                Command::new("docker").args(["rm", "-f", id]),
                Duration::from_secs(15),
            ) {
                Ok(out) if out.status.success() => {}
                Ok(out) => eprintln!(
                    "docker cleanup {id}: {}",
                    String::from_utf8_lossy(&out.stderr)
                ),
                Err(e) => eprintln!("docker cleanup {id}: {e}"),
            }
        }
    }
}

/// The prefix of the environment variable that carries placeholder `{K}` into a shell step.
const SHELL_VAR_PREFIX: &str = "HAMMER_VAR_";

/// One scenario shell step: the scenario file's own text (a reviewed repository file) with each
/// known `{K}` placeholder replaced by a reference to the environment variable `HAMMER_VAR_K`,
/// and the values in that environment. No value is ever spliced into the text `sh` parses, so
/// whatever a port, path, container name or captured output holds, the shell expands it as data.
struct ShellStep {
    script: String,
    env: BTreeMap<String, String>,
}

impl ShellStep {
    fn new(template: &str, vars: &BTreeMap<String, String>) -> ShellStep {
        let is_name =
            |k: &str| !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        let mut script = String::with_capacity(template.len());
        let mut env = BTreeMap::new();
        let mut rest = template;
        while let Some(open) = rest.find('{') {
            script.push_str(&rest[..open]);
            let after = &rest[open + 1..];
            let key = after
                .find('}')
                .map(|close| &after[..close])
                .filter(|k| is_name(k));
            match key.and_then(|k| vars.get_key_value(k)) {
                Some((k, v)) => {
                    let name = format!("{SHELL_VAR_PREFIX}{k}");
                    script.push_str("${");
                    script.push_str(&name);
                    script.push('}');
                    env.insert(name, v.clone());
                    rest = &after[k.len() + 1..];
                }
                None => {
                    script.push('{');
                    rest = after;
                }
            }
        }
        script.push_str(rest);
        ShellStep { script, env }
    }

    fn script(&self) -> &str {
        &self.script
    }
}

/// The environment variable that carries a step's script to `sh`, whose command line is constant.
const SHELL_STEP_VAR: &str = "HAMMER_STEP";

/// Run a scenario shell step in the work dir and return its trimmed stdout. `sh`'s command line is
/// the constant `-c 'eval "$HAMMER_STEP"'`: the step's own repository text arrives in `HAMMER_STEP`
/// and each placeholder value in its own variable, so nothing the hammer computes becomes an
/// argument or shell text.
fn run_sh(step: &ShellStep, cwd: &Path, limit: Duration) -> Result<String, String> {
    let mut c = Command::new("sh");
    c.args(["-c", "eval \"$HAMMER_STEP\""])
        .env(SHELL_STEP_VAR, step.script())
        .envs(&step.env)
        .current_dir(cwd);
    let out = gateway::bounded_output(&mut c, limit).map_err(|e| format!("sh: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "`{}` ({}): {}",
            step.script().lines().next().unwrap_or(""),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// The `docker run` argument list of one service: detached, named, published on loopback (the
/// same port in and out when `same_port` chose `host`), env, options, image, image arguments.
/// Placeholders in env, options and arguments are filled from `vars`.
fn docker_run_args(
    svc: &DockerService,
    vars: &BTreeMap<String, String>,
    name: &str,
    host: Option<u16>,
) -> Vec<String> {
    let mut a: Vec<String> = ["run", "-d", "--name", name, "-p"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    a.push(match host {
        Some(p) => format!("127.0.0.1:{p}:{p}"),
        None => format!("127.0.0.1::{}", svc.port),
    });
    for (k, v) in &svc.env {
        a.push("-e".into());
        a.push(format!("{k}={}", scenario::fill(v, vars)));
    }
    a.extend(svc.opts.iter().map(|o| scenario::fill(o, vars)));
    a.push(svc.image.clone());
    a.extend(svc.args.iter().map(|o| scenario::fill(o, vars)));
    a
}

fn start_docker(
    s: &Scenario,
    vars: &mut BTreeMap<String, String>,
    work: &Path,
) -> Result<Containers, String> {
    let mut started = Containers(Vec::new(), Vec::new());
    for svc in &s.docker {
        let limit = Duration::from_secs(svc.timeout_secs);
        for cmd in &svc.pre {
            run_sh(&ShellStep::new(cmd, vars), work, limit).map_err(|e| format!("pre: {e}"))?;
        }
        // Register a unique name before launch, so a timed-out client cannot orphan its container.
        let mut nonce = [0u8; 16];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut nonce)
            .map_err(|_| "container name: system RNG failed".to_string())?;
        let id = format!("hammer-{}-{}", std::process::id(), hex(&nonce));
        vars.insert(format!("{}_CONTAINER", svc.var), id.clone());
        if let Some(stem) = svc.var.strip_suffix("_PORT") {
            vars.insert(format!("{stem}_CONTAINER"), id.clone());
        }
        let same = if svc.same_port {
            let held = gateway::Ports::reserve(1)?;
            let p = held.ports[0];
            held.release();
            vars.insert(svc.var.clone(), p.to_string());
            Some(p)
        } else {
            None
        };
        // Docker options must precede the image and its arguments.
        let mut launch = Command::new("docker");
        launch.args(docker_run_args(svc, vars, &id, same));
        started.0.push(id.clone());
        let out = gateway::bounded_output(&mut launch, limit.max(Duration::from_secs(90)))
            .map_err(|e| format!("docker: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "docker run {}: {}",
                svc.image,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        // Before the readiness wait: a container that never gets ready may have written files too.
        for cmd in &svc.cleanup {
            started.1.push(ShellStep::new(cmd, vars));
        }
        let port = match same {
            Some(p) => p,
            None => {
                let port_out = gateway::bounded_output(
                    Command::new("docker").args(["port", &id, &svc.port.to_string()]),
                    Duration::from_secs(10),
                )
                .map_err(|e| e.to_string())?;
                if !port_out.status.success() {
                    return Err(format!(
                        "docker port {id}: {}",
                        String::from_utf8_lossy(&port_out.stderr)
                    ));
                }
                let text = String::from_utf8_lossy(&port_out.stdout);
                let port = text
                    .lines()
                    .next()
                    .and_then(|l| l.rsplit(':').next())
                    .and_then(|p| p.trim().parse::<u16>().ok())
                    .ok_or(format!("docker port {}: {text}", svc.image))?;
                vars.insert(svc.var.clone(), port.to_string());
                port
            }
        };
        let deadline = Instant::now() + limit;
        loop {
            let ready = match &svc.ready_log {
                Some(needle) => log_ready(
                    gateway::bounded_output(
                        Command::new("docker").args(["logs", "--tail", "200", &id]),
                        deadline
                            .saturating_duration_since(Instant::now())
                            .min(Duration::from_secs(5)),
                    ),
                    needle,
                    svc.ready_count,
                )?,
                // Docker's port proxy can accept before the service listens: the `init` of a service
                // with no `ready_log` waits for an answer itself.
                None => std::net::TcpStream::connect_timeout(
                    &SocketAddr::from(([127, 0, 0, 1], port)),
                    deadline
                        .saturating_duration_since(Instant::now())
                        .min(Duration::from_secs(1)),
                )
                .is_ok(),
            };
            if ready {
                break;
            }
            if Instant::now() > deadline {
                return Err(format!(
                    "{} not ready after {} s",
                    svc.image,
                    limit.as_secs()
                ));
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        for cmd in &svc.init {
            run_sh(&ShellStep::new(cmd, vars), work, limit).map_err(|e| format!("init: {e}"))?;
        }
        for (name, cmd) in &svc.capture_json {
            let text = run_sh(&ShellStep::new(cmd, vars), work, limit)
                .map_err(|e| format!("capture {name}: {e}"))?;
            let json = serde_json::to_string(&text).map_err(|e| format!("capture {name}: {e}"))?;
            vars.insert(name.clone(), json);
        }
    }
    Ok(started)
}

/// Whether a container's `docker logs` output carries `needle` at least `count` times.
fn log_ready(
    logs: std::io::Result<std::process::Output>,
    needle: &str,
    count: usize,
) -> Result<bool, String> {
    let o = logs.map_err(|e| format!("docker logs: {e}"))?;
    if !o.status.success() {
        return Err(format!(
            "docker logs ({}): {}",
            o.status,
            String::from_utf8_lossy(&o.stderr).trim()
        ));
    }
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    Ok(all.matches(needle).count() >= count)
}

/// The entries of the plugin tarball directory `dir`.
fn tarballs(dir: &Path) -> Result<Vec<std::fs::DirEntry>, String> {
    std::fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{}: {e}", dir.display()))
}

/// Whether `file` is a tarball of plugin `want`: `<want>.tar.gz` or `<want>-[v]<version>*.tar.gz`
/// (never another plugin whose name starts with `want`).
fn is_tarball_of(file: &str, want: &str) -> bool {
    file.strip_suffix(".tar.gz")
        .and_then(|n| n.strip_prefix(want))
        .is_some_and(|rest| {
            let version = rest.strip_prefix('-').unwrap_or("");
            let version = version.strip_prefix('v').unwrap_or(version);
            rest.is_empty() || version.starts_with(|c: char| c.is_ascii_digit())
        })
}

/// The one tarball of plugin `want` among `entries`. Several are an error: `read_dir` order would
/// choose which one is measured.
fn tarball_of<'e>(
    entries: &'e [std::fs::DirEntry],
    want: &str,
) -> Result<Option<&'e std::fs::DirEntry>, String> {
    let mut hits: Vec<(String, &std::fs::DirEntry)> = entries
        .iter()
        .map(|e| (e.file_name().to_string_lossy().into_owned(), e))
        .filter(|(file, _)| is_tarball_of(file, want))
        .collect();
    if hits.len() > 1 {
        hits.sort_by(|a, b| a.0.cmp(&b.0));
        let files: Vec<String> = hits.into_iter().map(|(file, _)| file).collect();
        return Err(format!(
            "plugin {want}: several tarballs in --plugins-dir: {}",
            files.join(", ")
        ));
    }
    Ok(hits.pop().map(|(_, e)| e))
}

/// Why a scenario loading the dynamic plugins `plugins` is skipped, if it is: a missing input, never a failure.
/// No `--plugins-dir` at all, or a plugin whose tarball is not in it (an H-bundle run packs only some plugins).
/// An unreadable `--plugins-dir`, or several tarballs of one plugin in it, is an error.
fn plugins_skip(plugins: &[String], plugins_dir: Option<&Path>) -> Result<Option<String>, String> {
    if plugins.is_empty() {
        return Ok(None);
    }
    let Some(dir) = plugins_dir else {
        return Ok(Some("needs --plugins-dir for dynamic plugins".to_owned()));
    };
    let entries = tarballs(dir)?;
    for want in plugins {
        if tarball_of(&entries, want)?.is_none() {
            return Ok(Some(format!("plugin {want} not in --plugins-dir")));
        }
    }
    Ok(None)
}

fn stage_plugins(s: &Scenario, env: &Env, work: &Path) -> Result<(), String> {
    if s.plugins.is_empty() {
        return Ok(());
    }
    let dir = env.plugins_dir.as_ref().ok_or_else(|| {
        format!(
            "needs dynamic plugins {:?}: pass --plugins-dir with their tarballs",
            s.plugins
        )
    })?;
    let dest = work.join("plugins");
    std::fs::create_dir_all(&dest).map_err(|e| e.to_string())?;
    let entries = tarballs(dir)?;
    for want in &s.plugins {
        let hit = tarball_of(&entries, want)?
            .ok_or_else(|| format!("plugin {want} not in {}", dir.display()))?;
        std::fs::copy(hit.path(), dest.join(hit.file_name())).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn admin_bearer() -> Result<String, String> {
    let mut b = [0u8; 16];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut b)
        .map_err(|_| "admin bearer: system RNG fill failed".to_string())?;
    Ok(format!("hammer-admin-{}", hex(&b)))
}

/// The SHA-256 of the admin bearer, lower-case hex: 1.6 states the operator credential as its
/// digest (`{ADMIN_BEARER_SHA256}` in a scenario).
fn sha256_hex(text: &str) -> String {
    hex(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, text.as_bytes()).as_ref())
}

/// The `POST /api/v1/admin/keys` body of a `mint_key` step. Each `allow` entry is a plane root term,
/// granted every item of that kind (`allowed_<term>: ["*"]`), or `<term>=<a> <b>`, granted exactly
/// those items (a plane that needs two kinds for one action names both in its one list).
/// `audience` binds the key to one plane's audience.
fn mint_body(
    save_as: &str,
    group: &str,
    allow: &[String],
    audience: Option<&str>,
    issue: &[String],
) -> Result<String, String> {
    // Every word is checked to be plain (no quote, backslash or control character), so the body is
    // written as text.
    let plain = |w: &str| {
        !w.is_empty()
            && w.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'*'))
    };
    if !plain(save_as) || !plain(group) {
        return Err(format!("mint_key: bad name or group {save_as:?} {group:?}"));
    }
    let mut body = format!("{{\"name\":\"hammer-{save_as}\",\"group\":\"{group}\"");
    for grant in allow {
        let (term, items) = match grant.split_once('=') {
            Some((term, items)) => (term.trim(), items.split_whitespace().collect::<Vec<_>>()),
            None => (grant.trim(), vec!["*"]),
        };
        if !plain(term)
            || term.contains('*')
            || items.is_empty()
            || !items.iter().all(|&i| plain(i))
        {
            return Err(format!(
                "mint_key: bad grant {grant:?} (want `<term>` or `<term>=<a> <b>`)"
            ));
        }
        let list: Vec<String> = items.iter().map(|i| format!("\"{i}\"")).collect();
        body.push_str(&format!(",\"allowed_{term}\":[{}]", list.join(",")));
    }
    if let Some(aud) = audience {
        if aud.is_empty() || aud.chars().any(|c| c == '"' || c == '\\' || c.is_control()) {
            return Err(format!("mint_key: bad audience {aud:?}"));
        }
        body.push_str(&format!(",\"audience\":\"{aud}\""));
    }
    if !issue.is_empty() {
        if !issue.iter().all(|k| plain(k.as_str())) {
            return Err(format!("mint_key: bad issue kinds {issue:?}"));
        }
        let kinds: Vec<String> = issue.iter().map(|k| format!("\"{k}\"")).collect();
        body.push_str(&format!(",\"issue\":[{}]", kinds.join(",")));
    }
    body.push('}');
    Ok(body)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Hosted browser sign-in once: the begin (`GET /auth/token?method=<method>`: a 302 whose Location
/// carries core's `state`, and the login cookie), then the provider's return with the `code`,
/// that `state` and the cookie. The return must answer `expect`.
fn hosted_login(gw: SocketAddr, method: &str, code: &str, expect: u16) -> Result<(), String> {
    let begin = gateway::call(
        gw,
        "GET",
        &format!("/auth/token?method={}", pct_encode(method)),
        &[],
        b"",
    )?;
    if begin.status != 302 {
        return Err(format!(
            "begin: {} (want 302) {}",
            begin.status,
            begin.text()
        ));
    }
    let location = begin.header("location").ok_or("begin: no Location")?;
    let state = query_param(location, "state")
        .ok_or_else(|| format!("begin: no state in the Location {location}"))?;
    let cookie = cookie_header(&begin);
    if cookie.is_empty() {
        return Err("begin: no login cookie set".into());
    }
    let back = gateway::call(
        gw,
        "GET",
        &format!(
            "/auth/token?code={}&state={}",
            pct_encode(code),
            pct_encode(&state)
        ),
        &[("cookie".to_string(), cookie)],
        b"",
    )?;
    if back.status != expect {
        return Err(format!(
            "return: {} (want {expect}) {}",
            back.status,
            back.text()
        ));
    }
    Ok(())
}

/// The `Cookie` header a browser sends back for a response's `Set-Cookie` lines (names and values
/// only).
fn cookie_header(resp: &gateway::Resp) -> String {
    resp.header_all("set-cookie")
        .filter_map(|c| c.split(';').next())
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .collect::<Vec<_>>()
        .join("; ")
}

/// The percent-decoded value of query parameter `name` of `url`.
fn query_param(url: &str, name: &str) -> Option<String> {
    let query = url.split_once('?')?.1;
    let query = query.split('#').next().unwrap_or(query);
    query.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        (k == name).then(|| pct_decode(v))
    })
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hexval = |c: u8| char::from(c).to_digit(16);
        if b[i] == b'%'
            && i + 2 < b.len()
            && hexval(b[i + 1]).is_some()
            && hexval(b[i + 2]).is_some()
        {
            let hi = hexval(b[i + 1]).unwrap_or(0);
            let lo = hexval(b[i + 2]).unwrap_or(0);
            out.push(u8::try_from(hi * 16 + lo).unwrap_or(b'?'));
            i += 3;
        } else if b[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A query value, percent-encoded (everything but the unreserved set).
fn pct_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(char::from(b));
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// The audience-bound bearer: the minted key's `sub`, `exp`, `kid` (and `g`) plus `a: <aud>`,
/// signed with the node's ed25519 key (the oracle's `audience_token`).
fn audience_token(signing_key_hex: &str, plain: &str, aud: &str) -> Result<String, String> {
    use base64::Engine as _;
    let e = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let seed: Vec<u8> = (0..32)
        .map(|i| u8::from_str_radix(&signing_key_hex[2 * i..2 * i + 2], 16))
        .collect::<Result<_, _>>()
        .map_err(|e| e.to_string())?;
    let rest = plain
        .strip_prefix("bbk_")
        .ok_or("the minted key is not a bbk_ key")?;
    let claims: Value = serde_json::from_slice(
        &e.decode(rest.split('.').next().unwrap_or("").trim_end_matches('='))
            .map_err(|x| x.to_string())?,
    )
    .map_err(|x| x.to_string())?;
    let mut out = serde_json::Map::new();
    for k in ["sub", "exp", "kid"] {
        out.insert(
            k.to_owned(),
            claims
                .get(k)
                .cloned()
                .ok_or(format!("the minted key carries no `{k}`"))?,
        );
    }
    out.insert("a".to_owned(), Value::from(aud));
    if let Some(g) = claims.get("g") {
        out.insert("g".to_owned(), g.clone());
    }
    let body = serde_json::to_vec(&Value::from(out)).map_err(|x| x.to_string())?;
    let kp = aws_lc_rs::signature::Ed25519KeyPair::from_seed_unchecked(&seed)
        .map_err(|x| x.to_string())?;
    Ok(format!(
        "bbk_{}.{}",
        e.encode(&body),
        e.encode(kp.sign(&body).as_ref())
    ))
}

fn service_account(token_uri: &str) -> Result<String, String> {
    let out = Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
        ])
        .output()
        .map_err(|e| format!("openssl: {e}"))?;
    if !out.status.success() {
        return Err("openssl genpkey failed".into());
    }
    let pem = String::from_utf8_lossy(&out.stdout).into_owned();
    Ok(
        serde_json::json!({"type": "service_account", "project_id": "hammer",
        "private_key_id": "hammer", "private_key": pem,
        "client_email": "hammer\x40hammer.iam.gserviceaccount.com", "token_uri": token_uri})
        .to_string(),
    )
}

fn addr_of(l: Listener, gw: (SocketAddr, SocketAddr), mock: SocketAddr) -> SocketAddr {
    match l {
        Listener::Data => gw.0,
        Listener::Admin => gw.1,
        Listener::Mock => mock,
    }
}

fn run_steps(
    steps: &[Step],
    vars: &mut BTreeMap<String, String>,
    gw: (SocketAddr, SocketAddr),
    mock: SocketAddr,
    signing: &str,
) -> Result<(), String> {
    for step in steps {
        match step {
            Step::SleepMs(ms) => std::thread::sleep(Duration::from_millis(*ms)),
            Step::MintKey {
                save_as,
                group,
                allow,
                audience,
                issue,
                save_issued,
            } => {
                let audience = audience.as_deref().map(|a| scenario::fill(a, vars));
                let body = mint_body(save_as, group, allow, audience.as_deref(), issue)?;
                let r = gateway::call(
                    gw.1,
                    "POST",
                    "/api/v1/admin/keys",
                    &[
                        (
                            "authorization".into(),
                            format!("Bearer {}", vars["ADMIN_BEARER"]),
                        ),
                        ("content-type".into(), "application/json".into()),
                    ],
                    body.as_bytes(),
                )?;
                if r.status != 200 && r.status != 201 {
                    return Err(format!("mint_key: {} {}", r.status, r.text()));
                }
                let v: Value = serde_json::from_slice(&r.body).map_err(|e| e.to_string())?;
                let token = v
                    .get("token")
                    .and_then(|t| t.as_str())
                    .ok_or(format!("mint_key: no token in {}", r.text()))?;
                vars.insert(save_as.clone(), token.into());
                for (var, field) in save_issued {
                    let got = v
                        .get("issued")
                        .and_then(|i| i.get(0usize))
                        .and_then(|c| c.get(field.as_str()))
                        .and_then(|x| x.as_str())
                        .ok_or(format!(
                            "mint_key: no issued credential `{field}` in the answer"
                        ))?;
                    vars.insert(var.clone(), got.into());
                }
            }
            Step::HostedLogin {
                method,
                code,
                repeat,
                expect,
            } => {
                let method = scenario::fill(method, vars);
                let code = scenario::fill(code, vars);
                for n in 0..*repeat {
                    hosted_login(gw.0, &method, &code, *expect)
                        .map_err(|e| format!("hosted_login #{n}: {e}"))?;
                }
            }
            Step::AudienceToken { save_as, from, aud } => {
                let t = audience_token(
                    signing,
                    &scenario::fill(from, vars),
                    &scenario::fill(aud, vars),
                )?;
                vars.insert(save_as.clone(), t);
            }
            Step::RsaServiceAccount { save_as, token_uri } => {
                let sa = service_account(&scenario::fill(token_uri, vars))?;
                vars.insert(save_as.clone(), sa);
            }
            Step::Http {
                listener,
                method,
                path,
                headers,
                body,
                expect,
                save,
            } => {
                let mut h: Vec<(String, String)> = headers
                    .iter()
                    .map(|(k, v)| (k.clone(), scenario::fill(v, vars)))
                    .collect();
                if *listener == Listener::Admin
                    && !h
                        .iter()
                        .any(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                {
                    h.push((
                        "authorization".into(),
                        format!("Bearer {}", vars["ADMIN_BEARER"]),
                    ));
                }
                if !body.is_empty()
                    && !h
                        .iter()
                        .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                {
                    h.push(("content-type".into(), "application/json".into()));
                }
                let p = scenario::fill(path, vars);
                let r = gateway::call(
                    addr_of(*listener, gw, mock),
                    method,
                    &p,
                    &h,
                    scenario::fill(body, vars).as_bytes(),
                )?;
                if r.status != *expect {
                    return Err(format!(
                        "{method} {p}: {} (want {expect}) {}",
                        r.status,
                        r.text()
                    ));
                }
                if !save.is_empty() {
                    let v: Value = serde_json::from_slice(&r.body).map_err(|e| e.to_string())?;
                    for (var, field) in save {
                        let got = v
                            .get(field)
                            .map(|x| x.as_str().map_or(x.to_string(), str::to_string))
                            .ok_or(format!("{p}: no `{field}` in {}", r.text()))?;
                        vars.insert(var.clone(), got);
                    }
                }
            }
        }
    }
    Ok(())
}

fn reqs(
    specs: &[ReqSpec],
    vars: &BTreeMap<String, String>,
) -> Result<(Listener, Vec<driver::Req>), String> {
    if specs.is_empty() {
        return Err("a case needs at least one request".into());
    }
    let l = specs.first().map_or(Listener::Data, |r| r.listener);
    let mut out = Vec::new();
    for r in specs {
        if r.listener != l {
            return Err("one case's requests must share a listener".into());
        }
        let mut req = scenario::to_req(r, vars)?;
        if l == Listener::Admin
            && !req
                .headers
                .iter()
                .any(|(k, _)| k == http::header::AUTHORIZATION)
        {
            req.headers.push((
                http::header::AUTHORIZATION,
                http::HeaderValue::from_str(&format!("Bearer {}", vars["ADMIN_BEARER"]))
                    .map_err(|e| e.to_string())?,
            ));
        }
        out.push(req);
    }
    Ok((l, out))
}

/// A latency probe uses one connection without changing an open workload's
/// offered rate (admin mutation budgets apply during probes too).
fn probe_shape(shape: Shape) -> Shape {
    match shape {
        Shape::Open { rate, .. } => Shape::Open {
            rate,
            connections: 1,
        },
        Shape::Closed { .. } => Shape::Closed { concurrency: 1 },
    }
}

fn plan(
    addr: SocketAddr,
    proto: Proto,
    reqs: Vec<driver::Req>,
    shape: Shape,
    warmup: f64,
    measure: f64,
) -> Plan {
    Plan {
        addr,
        proto,
        reqs,
        shape,
        start: Instant::now() + Duration::from_millis(50),
        warmup: Duration::from_secs_f64(warmup),
        measure: Duration::from_secs_f64(measure),
        timeout: Duration::from_secs(30),
        h2_inflight: 64,
    }
}

fn drift(windows: &[u64]) -> Option<f64> {
    if windows.len() < 3 {
        return None;
    }
    let third = windows.len() / 3;
    let mean = |w: &[u64]| w.iter().map(|&n| n as f64).sum::<f64>() / w.len().max(1) as f64;
    let first = mean(&windows[..third]);
    let last = mean(&windows[windows.len() - third..]);
    if first <= 0.0 {
        return None;
    }
    Some((last - first) / first * 100.0)
}

fn median(mut v: Vec<u64>) -> u64 {
    if v.is_empty() {
        return 0;
    }
    v.sort();
    v[v.len() / 2]
}

/// Own only the fresh directory this invocation created, including setup-error paths.
struct ScenarioWork {
    path: PathBuf,
    keep: bool,
}
impl Drop for ScenarioWork {
    fn drop(&mut self) {
        if !self.keep {
            if let Err(e) = std::fs::remove_dir_all(&self.path) {
                eprintln!("scenario work retained at {}: {e}", self.path.display());
            }
        }
    }
}

/// Run one scenario; one result per case (or one skipped/failed row).
pub fn run_scenario(env: &Env, s: &Scenario, log: &mut dyn FnMut(&str)) -> Vec<CaseResult> {
    if let Err(e) = scenario::validate_work_paths(s) {
        return vec![failed(s, "-", e)];
    }
    let v16 = env.version >= (1, 6, 0);
    let min = s
        .min_version
        .as_deref()
        .map_or((0, 0, 0), scenario::parse_version);
    if env.version < min {
        return vec![skipped(
            s,
            format!("needs busbar >= {}", s.min_version.as_deref().unwrap_or("")),
        )];
    }
    let (config_t, providers_t) = if v16 {
        (s.config.clone(), s.providers.clone().unwrap_or_default())
    } else {
        match &s.config_1_5 {
            Some(c) => (
                c.clone(),
                s.providers_1_5
                    .clone()
                    .or_else(|| s.providers.clone())
                    .unwrap_or_default(),
            ),
            None => {
                return vec![skipped(
                    s,
                    format!(
                        "no 1.5 config: busbar {}.{}.{} has no such plane/kind",
                        env.version.0, env.version.1, env.version.2
                    ),
                )]
            }
        }
    };
    let mut cases = s.cases.clone();
    for m in &s.matrix {
        match scenario::expand_matrix(m) {
            Ok(c) => cases.extend(c),
            Err(e) => return vec![failed(s, "-", e)],
        }
    }

    if cases.is_empty() {
        return vec![failed(s, "-", "scenario defines no cases".into())];
    }
    if env.drain {
        if !matches!(s.name.as_str(), "llm-openai-hot" | "plane-mcp") {
            return vec![failed(
                s,
                "-",
                "--drain requires llm-openai-hot or plane-mcp".into(),
            )];
        }
        cases.truncate(1);
    }
    match plugins_skip(&s.plugins, env.plugins_dir.as_deref()) {
        Ok(Some(why)) => return vec![skipped(s, why)],
        Ok(None) => {}
        Err(e) => return vec![failed(s, "-", e)],
    }
    let work = env.work_root.join(&s.name);
    if let Err(e) = std::fs::create_dir(&work) {
        return vec![failed(s, "-", e.to_string())];
    }
    let _work = ScenarioWork {
        path: work.clone(),
        keep: env.keep_work,
    };
    if let Err(e) = stage_plugins(s, env, &work) {
        return vec![failed(s, "-", e)];
    }
    let mut mock_config = s.mock.clone();
    let mut vars = match s.auth_fixture_vars(&mut mock_config) {
        Ok(vars) => vars,
        Err(e) => return vec![failed(s, "-", e)],
    };
    vars.insert("WORK".into(), work_var(&work));
    let _containers = match start_docker(s, &mut vars, &work) {
        Ok(c) => c,
        Err(e) => return vec![failed(s, "-", format!("docker: {e}"))],
    };
    let mock = match Mock::start(mock_config, env.mock_threads) {
        Ok(m) => m,
        Err(e) => return vec![failed(s, "-", format!("mock: {e}"))],
    };
    // listen, admin, FREE_PORT_A, FREE_PORT_B: held until the gateway is spawned.
    let ports = match gateway::Ports::reserve(4) {
        Ok(p) => p,
        Err(e) => return vec![failed(s, "-", e)],
    };
    let listen: SocketAddr = ([127, 0, 0, 1], ports.ports[0]).into();
    let admin: SocketAddr = ([127, 0, 0, 1], ports.ports[1]).into();
    let signing = match gateway::signing_key(&env.bin) {
        Ok(k) => k,
        Err(e) => return vec![failed(s, "-", e)],
    };
    if let Err(e) = std::fs::write(work.join("signing.key"), &signing) {
        return vec![failed(s, "-", format!("signing.key: {e}"))];
    }
    let bearer = match admin_bearer() {
        Ok(t) => t,
        Err(e) => return vec![failed(s, "-", e)],
    };
    vars.insert("LISTEN".into(), listen.to_string());
    vars.insert("ADMIN".into(), admin.to_string());
    vars.insert("MOCK".into(), mock.base());
    vars.insert("MOCK_ADDR".into(), mock.addr.to_string());
    // The mock base as the identity domain a hosted code-forge provider names grants by (unpadded
    // base64url of the API base): a role binding for a signed-in user is keyed by it.
    vars.insert("MOCK_B64URL".into(), {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mock.base().as_bytes())
    });
    vars.insert(
        "MOCK_TLS".into(),
        format!("https://127.0.0.1:{}", mock.tls_addr.port()),
    );
    vars.insert("MOCK_SPKI".into(), mock.spki_pin.clone());
    // The CA-rooted TLS listener, by NAME: a plugin FETCH must verify the certificate, and the engine
    // takes a CA (never a leaf) as an `outbound.tls.trust_anchors` entry.
    vars.insert(
        "MOCK_TLS_NAME".into(),
        format!("https://localhost:{}", mock.tls_ca_addr.port()),
    );
    vars.insert(
        "MOCK_TLS_HOST".into(),
        format!("localhost:{}", mock.tls_ca_addr.port()),
    );
    // The CONNECT proxy for `HTTPS_PROXY`: every tunnel ends at the CA-rooted listener, so a fixed vendor host
    // (login.microsoftonline.com, accounts.google.com, ...) reaches the mock.
    vars.insert(
        "MOCK_PROXY".into(),
        format!("http://127.0.0.1:{}", mock.proxy_addr.port()),
    );
    vars.insert(
        "MOCK_CA_ROOT_PEM_JSON".into(),
        serde_json::to_string(&mock.ca_root_pem).unwrap_or_default(),
    );
    vars.insert(
        "MOCK_CA_PEM_JSON".into(),
        serde_json::to_string(&mock.cert_pem).unwrap_or_default(),
    );
    // The far ends' own variables (`far-ends.yaml`), the signing key's included.
    vars.extend(mock.vars.iter().cloned());
    vars.insert("ADMIN_BEARER_SHA256".into(), sha256_hex(&bearer));
    vars.insert("ADMIN_BEARER".into(), bearer);
    vars.insert("FREE_PORT_A".into(), ports.ports[2].to_string());
    vars.insert("FREE_PORT_B".into(), ports.ports[3].to_string());

    // Steps that must run before boot (a service account the config's env needs).
    let (pre, post): (Vec<Step>, Vec<Step>) = s
        .setup
        .iter()
        .cloned()
        .partition(|st| matches!(st, Step::RsaServiceAccount { .. }));
    if let Err(e) = run_steps(&pre, &mut vars, (listen, admin), mock.addr, &signing) {
        return vec![failed(s, "-", format!("setup: {e}"))];
    }

    for (rel, content) in &s.files {
        let p = work.join(rel);
        if let Some(parent) = p.parent() {
            if let Err(e) = std::fs::create_dir_all(parent) {
                return vec![failed(s, "-", format!("files: {}: {e}", parent.display()))];
            }
        }
        if let Err(e) = std::fs::write(&p, scenario::fill(content, &vars)) {
            return vec![failed(s, "-", format!("files: {}: {e}", p.display()))];
        }
    }

    let mut genv: Vec<(String, String)> = vec![
        ("HAMMER_SIGNING_KEY".into(), signing.clone()),
        ("HAMMER_UPSTREAM_KEY".into(), "hammer-upstream-key".into()),
        ("BUSBAR_STATE_FILE".into(), String::new()),
    ];
    for (k, v) in &s.env {
        genv.push((k.clone(), scenario::fill(v, &vars)));
    }
    ports.release();
    let mut gw = match Gateway::boot(BootSpec {
        bin: &env.bin,
        work: work.clone(),
        config: scenario::fill(&config_t, &vars),
        providers: scenario::fill(&providers_t, &vars),
        env: genv,
        listen,
        admin,
        v16,
    }) {
        Ok(g) => g,
        Err(e) => return vec![failed(s, "-", format!("boot: {e}"))],
    };
    log(&format!(
        "  booted pid {} in {:.0} ms",
        gw.pid,
        gw.boot.as_secs_f64() * 1000.0
    ));
    if let Err(e) = run_steps(&post, &mut vars, (listen, admin), mock.addr, &signing) {
        let tail = gw.log_tail(15);
        return vec![failed(s, "-", format!("setup: {e}\n{tail}"))];
    }

    std::thread::sleep(Duration::from_secs_f64(env.windows.idle_s));
    let idle = procstat::read(gw.pid).map_or(0, |r| r.rss);
    let origin = Instant::now();
    let sampler = procstat::Sampler::start(gw.pid, origin, Duration::from_millis(100));

    let mut results = Vec::new();
    for c in &cases {
        log(&format!("  case {}", c.name));
        let r = run_case(env, s, c, &vars, &mut gw, &mock, &sampler, origin, idle);
        let (dead, full) = (r.status == "failed", r.saturated);
        results.push(r);
        if full || (dead && !gw.alive()) {
            break;
        }
    }
    drop(sampler);
    gw.stop();
    results
}

fn run_case(
    env: &Env,
    s: &Scenario,
    c: &CaseSpec,
    vars: &BTreeMap<String, String>,
    gw: &mut Gateway,
    mock: &Mock,
    sampler: &procstat::Sampler,
    origin: Instant,
    idle_rss: u64,
) -> CaseResult {
    let w = env.windows;
    let gwa = (gw.listen, gw.admin);
    let (listener, main_reqs) = match reqs(&c.requests, vars) {
        Ok(x) => x,
        Err(e) => return failed(s, &c.name, e),
    };
    let target = addr_of(listener, gwa, mock.addr);
    if env.drain {
        let log = gw.log_path();
        let report = match crate::drain::run(
            &env.rt,
            crate::drain::Spec {
                target,
                admin: gw.admin,
                bearer: &vars["ADMIN_BEARER"],
                proto: c.proto,
                requests: main_reqs,
                log: &log,
                require_plane: s.name == "plane-mcp",
                pressure: env.pressure,
            },
        ) {
            Ok(report) => report,
            Err(error) => {
                let saturated = error.contains("capacity 503");
                return CaseResult {
                    saturated,
                    ..failed(s, &c.name, error)
                };
            }
        };
        let ok = report.continuous.ok + report.burst.ok;
        let mut errors = report.continuous.errors.clone();
        let mut status_samples = report.continuous.status_samples.clone();
        for (&status, sample) in &report.burst.status_samples {
            status_samples
                .entry(status)
                .or_insert_with(|| sample.clone());
        }
        for (cause, count) in &report.burst.errors {
            *errors.entry(cause.clone()).or_default() += count;
        }
        return CaseResult {
            scenario: s.name.clone(),
            group: s.group.clone(),
            case: c.name.clone(),
            status: if report.failures.is_empty() {
                "ok"
            } else {
                "failed"
            }
            .into(),
            note: (!report.failures.is_empty()).then(|| report.failures.join("; ")),
            shape: if report.pressure {
                "100/s continuous + 80000/s open-loop pressure".into()
            } else {
                format!("100/s continuous + c={} burst", report.burst_concurrency)
            },
            proto: format!("{:?}", c.proto).to_lowercase(),
            ok,
            rps: ok as f64 / report.duration() as f64,
            body_total: report.continuous.body_total + report.burst.body_total,
            body_miss: report.continuous.body_miss + report.burst.body_miss,
            errors,
            status_samples,
            saturated: report.saturated,
            windows_rps: report.continuous.windows_rps.clone(),
            drain: Some(report),
            ..Default::default()
        };
    }
    let shape = c.shape.shape();
    let hits_before = mock.stats.snapshot();
    let case_from = origin.elapsed();

    let failure_observer =
        crate::failure_drain::Observer::start(gw.admin, vars["ADMIN_BEARER"].clone());
    // c=1 probes: through the gateway, then straight to the mock.
    let (probe, probe_error) = env.rt.block_on(driver::run_observed(
        plan(
            target,
            c.proto,
            main_reqs.clone(),
            probe_shape(shape),
            0.2,
            w.probe_s,
        ),
        Some(failure_observer.signal()),
    ));
    if let Some(why) = capacity::saturated(&[&probe.errors], &gw.log_path()) {
        let failure_drain = failure_observer.finish(probe.status_samples.contains_key(&503));
        return CaseResult {
            errors: probe.errors,
            status_samples: probe.status_samples,
            first_error: probe_error,
            failure_drain,
            saturated: true,
            ..failed(s, &c.name, why)
        };
    }
    let direct = match &c.direct {
        Some(d) => match reqs(std::slice::from_ref(d), vars) {
            Ok((_, dreq)) => Some(
                env.rt
                    .block_on(driver::run(plan(
                        mock.addr,
                        c.proto,
                        dreq,
                        Shape::Closed { concurrency: 1 },
                        0.2,
                        w.probe_s,
                    )))
                    .0,
            ),
            Err(e) => return failed(s, &c.name, e),
        },
        None => None,
    };

    // The load window, with an optional background load beside it.
    let main = plan(target, c.proto, main_reqs, shape, w.warmup_s, w.measure_s);
    let bg = match &c.background {
        Some(b) => match reqs(&b.requests, vars) {
            Ok((l, r)) => Some(plan(
                addr_of(l, gwa, mock.addr),
                Proto::H1,
                r,
                b.shape.shape(),
                w.warmup_s,
                w.measure_s,
            )),
            Err(e) => return failed(s, &c.name, e),
        },
        None => None,
    };
    let (m_start, m_end) = (main.measure_start(), main.end());
    let pid = gw.pid;
    let cpu = std::thread::Builder::new()
        .name("hammer-cpu".into())
        .spawn(move || {
            std::thread::sleep(m_start.saturating_duration_since(Instant::now()));
            let a = (procstat::read(pid), procstat::self_cpu_ns());
            std::thread::sleep(m_end.saturating_duration_since(Instant::now()));
            let b = (procstat::read(pid), procstat::self_cpu_ns());
            (a, b)
        });
    let main_failure = failure_observer.signal();
    let bg_failure = failure_observer.signal();
    let ((out, first_error), bg_out) = env.rt.block_on(async move {
        let bgf = async move {
            match bg {
                Some(p) => Some(driver::run_observed(p, Some(bg_failure)).await.0),
                None => None,
            }
        };
        tokio::join!(driver::run_observed(main, Some(main_failure)), bgf)
    });
    let saw_503 = probe.status_samples.contains_key(&503)
        || out.status_samples.contains_key(&503)
        || bg_out
            .as_ref()
            .is_some_and(|out| out.status_samples.contains_key(&503));
    let failure_drain = failure_observer.finish(saw_503);
    // A sampler thread that failed means CPU was not measured, not that it was zero.
    let (cpu_a, cpu_b) = match cpu {
        Ok(cpu) => cpu.join().map_or((None, None), |(a, b)| (Some(a), Some(b))),
        Err(e) => {
            eprintln!("CPU sampling unavailable: {e}");
            (None, None)
        }
    };
    let load_from = m_start.saturating_duration_since(origin);
    let load_to = m_end.saturating_duration_since(origin);
    let mid = load_from + (load_to - load_from) / 2;
    let steady = median(sampler.between(mid, load_to));
    std::thread::sleep(
        (m_end + Duration::from_millis(200)).saturating_duration_since(Instant::now()),
    );
    let peak = sampler
        .between(case_from, load_to + Duration::from_millis(200))
        .into_iter()
        .max()
        .unwrap_or(0);
    std::thread::sleep(Duration::from_secs_f64(w.post_s));
    let post_r = procstat::read(gw.pid);
    let alive = gw.alive();

    // The CPU of the window is spent on the background requests too; those that go straight to the
    // mock cost the gateway nothing.
    let bg_ok = bg_out.as_ref().map(|b| b.ok);
    let bg_first = c.background.as_ref().and_then(|b| b.requests.first());
    let bg_on_mock = bg_first.is_some_and(|r| r.listener == Listener::Mock);
    let gateway_served = served(out.ok, bg_ok.filter(|_| !bg_on_mock));
    let hammer_served = served(out.ok, bg_ok);
    let cpu_us = match (cpu_a.and_then(|a| a.0), cpu_b.and_then(|b| b.0)) {
        (Some(a), Some(b)) => {
            Some(b.cpu_ns.saturating_sub(a.cpu_ns) as f64 / 1000.0 / gateway_served)
        }
        _ => None,
    };
    // Only when both c=1 probes completed requests inside their windows.
    let added = direct
        .as_ref()
        .filter(|d| !d.latency.is_empty() && !probe.latency.is_empty())
        .map(|d| {
            (
                pct_us(&probe.latency, 0.5) - pct_us(&d.latency, 0.5),
                pct_us(&probe.latency, 0.99) - pct_us(&d.latency, 0.99),
            )
        });
    let mut hits = serde_json::Map::new();
    let after = mock.stats.snapshot();
    if let (Some(after), Some(before)) = (after.as_object(), hits_before.as_object()) {
        for (k, v) in after {
            if v.is_string() {
                hits.insert(k.clone(), v.clone());
                continue;
            }
            let d = v.as_u64().unwrap_or(0) - before.get(k).and_then(|b| b.as_u64()).unwrap_or(0);
            if d > 0 {
                hits.insert(k.clone(), Value::from(d));
            }
        }
    }
    let (total_body_miss, total_body_total) = aggregate_body_checks(&[
        (out.body_miss, out.body_total),
        (probe.body_miss, probe.body_total),
        direct
            .as_ref()
            .map_or((0, 0), |d| (d.body_miss, d.body_total)),
        bg_out
            .as_ref()
            .map_or((0, 0), |b| (b.body_miss, b.body_total)),
    ]);
    let bg_dead = dead_background(bg_out.as_ref());
    let errors = merged_errors(&out, &probe, direct.as_ref());
    let mut status_samples = out.status_samples.clone();
    for phase in [Some(&probe), direct.as_ref(), bg_out.as_ref()]
        .into_iter()
        .flatten()
    {
        for (&status, sample) in &phase.status_samples {
            status_samples
                .entry(status)
                .or_insert_with(|| sample.clone());
        }
    }
    let mut causes = vec![&errors];
    causes.extend(bg_out.as_ref().map(|b| &b.errors));
    let full = capacity::saturated(&causes, &gw.log_path());
    let saturated = full.is_some();
    let status = case_status(
        alive && !saturated && bg_dead.is_none(),
        out.ok,
        total_body_miss,
    );
    let note = if !alive {
        Some(format!("gateway died:\n{}", gw.log_tail(15)))
    } else if saturated {
        full
    } else if out.ok == 0 {
        Some("no request succeeded".to_string())
    } else if bg_dead.is_some() {
        bg_dead
    } else if total_body_miss > 0 {
        Some(format!(
            "body_miss {}: answers without the expected `contains:` marker",
            body_miss_text(total_body_miss, total_body_total)
        ))
    } else {
        None
    };
    CaseResult {
        scenario: s.name.clone(),
        group: s.group.clone(),
        case: c.name.clone(),
        status: status.into(),
        note,
        shape: shape.describe(),
        proto: format!("{:?}", c.proto).to_lowercase(),
        rps: out.rps(),
        ok: out.ok,
        body_total: total_body_total,
        body_miss: total_body_miss,
        errors,
        status_samples,
        saturated,
        drain: None,
        first_error,
        failure_drain,
        latency_us: Pcts::of(&out.latency),
        first_byte_us: Pcts::of(&out.first_byte),
        probe_gateway_us: Pcts::of(&probe.latency),
        probe_direct_us: direct.as_ref().map(|d| Pcts::of(&d.latency)),
        added_p50_us: added.map(|a| a.0),
        added_p99_us: added.map(|a| a.1),
        cpu_us_per_req: cpu_us,
        hammer_cpu_us_per_req: cpu_a
            .zip(cpu_b)
            .map(|(a, b)| b.1.saturating_sub(a.1) as f64 / 1000.0 / hammer_served),
        rss: Rss {
            idle_mib: mib(idle_rss),
            steady_mib: mib(steady),
            peak_mib: mib(peak),
            post_mib: mib(post_r.map_or(0, |r| r.rss)),
        },
        drift_pct: drift(&out.windows),
        windows_rps: out.windows.clone(),
        boot_ms: gw.boot.as_secs_f64() * 1000.0,
        threads: post_r.map_or(0, |r| r.threads),
        background: bg_out.map(|b| BackgroundResult {
            rps: b.rps(),
            ok: b.ok,
            latency_us: Pcts::of(&b.latency),
            errors: b.errors.clone(),
            status_samples: b.status_samples,
        }),
        mock_hits: Value::from(hits),
    }
}

/// The requests a window's CPU time is divided by: the main load's and the background's (at least 1).
fn served(main_ok: u64, background_ok: Option<u64>) -> f64 {
    (main_ok + background_ok.unwrap_or(0)).max(1) as f64
}

/// Sums checked-body `(miss, total)` pairs across main load, gateway probe, direct probe, and background load.
fn aggregate_body_checks(parts: &[(u64, u64)]) -> (u64, u64) {
    parts
        .iter()
        .fold((0, 0), |(miss, total), &(m, t)| (miss + m, total + t))
}

/// Why a background load fails its case: none of its requests succeeded. Some errors beside
/// successes stay report-only, as the main load's do.
fn dead_background(bg: Option<&Outcome>) -> Option<String> {
    bg.filter(|b| b.ok == 0)
        .map(|b| format!("no background request succeeded: {:?}", b.errors))
}

/// A case is FAILED when the gateway died (or the background load beside it, see
/// [`dead_background`]), nothing succeeded, or any checked body missed its `contains:` marker.
fn case_status(alive: bool, ok: u64, body_miss: u64) -> &'static str {
    if !alive || ok == 0 || body_miss > 0 {
        "failed"
    } else {
        "ok"
    }
}

/// `n/total`: checked bodies that missed their `contains:` marker, of all checked.
pub fn body_miss_text(miss: u64, total: u64) -> String {
    format!("{miss}/{total}")
}

fn merged_errors(
    load: &Outcome,
    probe: &Outcome,
    direct: Option<&Outcome>,
) -> BTreeMap<String, u64> {
    let mut m = load.errors.clone();
    for (k, v) in &probe.errors {
        *m.entry(format!("probe {k}")).or_insert(0) += v;
    }
    for (k, v) in direct.into_iter().flat_map(|d| &d.errors) {
        *m.entry(format!("direct {k}")).or_insert(0) += v;
    }
    m
}

/// The `{WORK}` value for scenario configs. Scenarios put it inside double-quoted YAML, where a
/// Windows `\b` or `\w` is an escape; Windows accepts forward slashes, so use them. Filesystem
/// calls keep the `PathBuf`.
fn work_var(p: &Path) -> String {
    p.display().to_string().replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn an_open_workload_probe_keeps_its_offered_rate() {
        let Shape::Open { rate, connections } = probe_shape(Shape::Open {
            rate: 40.0,
            connections: 8,
        }) else {
            panic!("an open probe stays open")
        };
        assert_eq!((rate, connections), (40.0, 1));
        assert!(matches!(
            probe_shape(Shape::Closed { concurrency: 128 }),
            Shape::Closed { concurrency: 1 }
        ));
    }

    #[test]
    fn admin_fixture_traffic_fits_the_real_mutation_budget() {
        let scenario = scenario::load(&scenario::scenarios_dir(), "admin-ops").unwrap();
        let check = |shape: Shape, requests: &[ReqSpec]| {
            let Shape::Open { rate, .. } = shape else {
                panic!("admin mutations need an offered rate")
            };
            let total: u32 = requests.iter().map(|r| r.weight).sum();
            let mutations: u32 = requests
                .iter()
                .filter(|r| r.method != "GET")
                .map(|r| r.weight)
                .sum();
            assert!(
                mutations > 0,
                "the fixture must still exercise real mutations"
            );
            // Reserve half of the real 60/min CRUD budget for setup and adjacent cases.
            assert!(rate * 60.0 * f64::from(mutations) / f64::from(total) <= 30.0);
            assert!(requests
                .iter()
                .filter(|r| r.method == "POST")
                .all(|r| r.expect == 201));
        };
        check(scenario.cases[0].shape.shape(), &scenario.cases[0].requests);
        let bg = scenario.cases[1].background.as_ref().unwrap();
        check(bg.shape.shape(), &bg.requests);
    }

    /// A Windows work dir (`C:\b\work\auth`) filled into a double-quoted YAML scalar would read
    /// `\b` as a backspace and `\w` as a bad escape; `{WORK}` must carry forward slashes.
    #[test]
    fn work_var_is_yaml_safe_on_windows_paths() {
        let v = work_var(Path::new(r"C:\b\work\auth"));
        assert_eq!(v, "C:/b/work/auth");
        let mut vars = BTreeMap::new();
        vars.insert("WORK".to_string(), v);
        let text = scenario::fill(r#"signing_key: { file: "{WORK}/signing.key" }"#, &vars);
        let parsed: BTreeMap<String, BTreeMap<String, String>> =
            scenario::yaml(&text).expect("filled config parses as YAML");
        assert_eq!(parsed["signing_key"]["file"], "C:/b/work/auth/signing.key");
    }

    /// codeaudit r1 error-handling-5: a failed system RNG fill must never be discarded, or the
    /// admin token degrades to `hammer-admin-` plus 32 zeros.
    #[test]
    fn rng_fill_result_is_never_discarded() {
        let src = include_str!("run.rs");
        assert!(!src
            .lines()
            .any(|l| l.trim_start().starts_with("let _ =") && l.contains("SecureRandom::fill")));
    }

    /// An empty request list would make the driver's `seq % n` divide by zero in every worker,
    /// and the swallowed panics would read as a clean 0-rps run. It must be rejected up front.
    #[test]
    fn a_case_with_no_requests_is_rejected_before_the_driver() {
        assert!(reqs(&[], &BTreeMap::new()).is_err());
    }

    /// codeaudit r1 error-handling-7: a CPU reading that was never taken (sampler missing,
    /// thread failed, skipped/failed case) is absent from the report, not a real-looking 0.0.
    #[test]
    fn unmeasured_cpu_is_absent_not_zero() {
        let v = serde_json::to_value(CaseResult::default()).unwrap();
        assert!(v.get("cpu_us_per_req").is_none(), "{v}");
        assert!(v.get("hammer_cpu_us_per_req").is_none(), "{v}");
    }

    /// SELFTEST (design doc for the issuer, §3.4, §4): a case with `contains:` checks EVERY body, not one
    /// in 97, and fails on any miss. A local far end answers one body in a hundred without the
    /// marker; every answered body is checked, the misses are counted as `body_miss n/total`, and
    /// the case is FAILED.
    #[test]
    fn a_contains_case_where_one_body_in_a_hundred_misses_is_failed() {
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::Arc;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            let served = Arc::new(AtomicU64::new(0));
            tokio::spawn(async move {
                while let Ok((s, _)) = l.accept().await {
                    let served = Arc::clone(&served);
                    tokio::spawn(async move {
                        let svc = hyper::service::service_fn(move |_req| {
                            let n = served.fetch_add(1, Ordering::Relaxed);
                            let body: &'static [u8] = if n % 100 == 99 {
                                b"nothing to see"
                            } else {
                                b"ok marker"
                            };
                            async move {
                                Ok::<_, std::convert::Infallible>(http::Response::new(
                                    http_body_util::Full::new(bytes::Bytes::from_static(body)),
                                ))
                            }
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(hyper_util::rt::TokioIo::new(s), svc)
                            .await;
                    });
                }
            });
            let req = driver::Req {
                method: http::Method::GET,
                path: "/".into(),
                headers: Vec::new(),
                body: bytes::Bytes::new(),
                expect_status: 200,
                expect_contains: Some(b"marker".to_vec()),
                form_begin: None,
                weight: 1,
                sign: None,
            };
            let p = plan(
                addr,
                Proto::H1,
                vec![req],
                Shape::Closed { concurrency: 4 },
                0.0,
                1.0,
            );
            let (out, _) = driver::run(p).await;
            assert!(out.ok >= 200, "enough answers to hold misses: {}", out.ok);
            assert!(out.body_miss >= 1, "the misses are seen: {out:?}");
            assert_eq!(
                out.body_total,
                out.ok + out.body_miss,
                "every answered body is checked"
            );
            assert_eq!(case_status(true, out.ok, out.body_miss), "failed");
            assert_eq!(case_status(true, out.ok, 0), "ok");
            assert_eq!(
                body_miss_text(out.body_miss, out.body_total),
                format!("{}/{}", out.body_miss, out.body_total)
            );
        });
    }

    #[test]
    fn direct_probe_body_miss_fails_case_verdict() {
        let (miss, total) = aggregate_body_checks(&[(0, 100), (0, 10), (1, 10), (0, 0)]);
        assert_eq!((miss, total), (1, 120));
        assert_eq!(
            case_status(true, 100, miss),
            "failed",
            "direct probe body_miss must fail the case verdict"
        );
    }

    fn outcome(ok: u64, errors: &[(&str, u64)]) -> Outcome {
        Outcome {
            status_samples: BTreeMap::new(),
            latency: driver::hist(),
            first_byte: driver::hist(),
            ok,
            errors: errors.iter().map(|(k, v)| ((*k).to_owned(), *v)).collect(),
            windows: Vec::new(),
            completed_windows: Vec::new(),
            measured: Duration::ZERO,
            body_total: 0,
            body_miss: 0,
        }
    }

    #[test]
    fn direct_probe_errors_are_reported() {
        let (load, probe) = (outcome(1, &[("io", 1)]), outcome(1, &[("timeout", 2)]));
        let direct = outcome(0, &[("status 503", 3)]);
        let without = outcome(0, &[("io", 1), ("probe timeout", 2)]).errors;
        assert_eq!(merged_errors(&load, &probe, None), without);
        let mut with = without;
        with.insert("direct status 503".to_owned(), 3);
        assert_eq!(merged_errors(&load, &probe, Some(&direct)), with);
    }

    #[test]
    fn a_background_load_with_no_success_is_named_with_its_errors() {
        let why = dead_background(Some(&outcome(0, &[("status 401", 9)]))).expect("a dead load");
        assert!(why.contains("status 401"), "{why}");
        assert!(dead_background(Some(&outcome(1, &[("io", 1)]))).is_none());
        assert!(dead_background(None).is_none());
    }

    #[test]
    fn cpu_per_request_counts_the_background_requests() {
        assert_eq!(served(100, Some(50)), 150.0);
        assert_eq!(served(100, None), 100.0);
        assert_eq!(served(0, None), 1.0);
    }

    fn service(yaml: &str) -> DockerService {
        scenario::yaml(yaml).unwrap()
    }

    /// The run line puts every docker option before the image, fills placeholders in env, options
    /// and image arguments, and publishes the same port in and out for a `same_port` service.
    #[test]
    fn docker_run_args_order_and_placeholders() {
        let svc = service(
            "{ var: MG_PORT, image: img, port: 1, same_port: true, env: { A: \"x-{WORK}\" }, \
             opts: [\"--platform\", \"linux/amd64\", \"-v\", \"{WORK}/t:/tls:ro\"], \
             args: [\"--port\", \"{MG_PORT}\"] }",
        );
        let mut vars = BTreeMap::new();
        vars.insert("WORK".to_string(), "/w".to_string());
        vars.insert("MG_PORT".to_string(), "4242".to_string());
        let a = docker_run_args(&svc, &vars, "n", Some(4242));
        assert_eq!(
            a,
            [
                "run",
                "-d",
                "--name",
                "n",
                "-p",
                "127.0.0.1:4242:4242",
                "-e",
                "A=x-/w",
                "--platform",
                "linux/amd64",
                "-v",
                "/w/t:/tls:ro",
                "img",
                "--port",
                "4242"
            ]
        );
        let plain = service("{ var: P, image: img, port: 5432 }");
        let a = docker_run_args(&plain, &vars, "n", None);
        assert_eq!(a[5], "127.0.0.1::5432");
        assert_eq!(a.last().unwrap(), "img");
    }

    /// The new fields default so the existing one-line `docker:` entries stay as they were.
    #[test]
    fn docker_service_defaults_are_the_old_behaviour() {
        let svc = service("{ var: P, image: img, port: 1 }");
        assert!(!svc.same_port);
        assert!(svc.opts.is_empty() && svc.pre.is_empty() && svc.init.is_empty());
        assert!(svc.capture_json.is_empty() && svc.cleanup.is_empty());
        assert_eq!(svc.timeout_secs, 90);
    }

    /// A step's stdout is returned trimmed, a failing step is an error that names its stderr.
    #[cfg(unix)]
    #[test]
    fn run_sh_returns_trimmed_stdout_and_reports_failure() {
        let d = std::env::temp_dir();
        let none = BTreeMap::new();
        assert_eq!(
            run_sh(
                &ShellStep::new("printf 'a\\nb\\n\\n'", &none),
                &d,
                Duration::from_secs(5)
            )
            .unwrap(),
            "a\nb"
        );
        let e = run_sh(
            &ShellStep::new("echo nope >&2; exit 3", &none),
            &d,
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert!(e.contains("nope"), "{e}");
    }

    /// Aikido 1366352978 (command injection at `sh -c`): a placeholder's value reaches the shell
    /// as an environment variable the step's text names, never as shell text, so a port, path,
    /// container name or captured value that holds shell syntax is printed back as data.
    #[cfg(unix)]
    #[test]
    fn a_placeholder_value_is_data_not_shell_text() {
        let d = std::env::temp_dir();
        for value in [
            "$(echo injected)",
            "`echo injected`",
            "x\"; echo injected; \"",
            "x'; echo injected; '",
            "a\nb ${HOME} {WORK}",
        ] {
            let mut vars = BTreeMap::new();
            vars.insert("V".to_string(), value.to_string());
            vars.insert("WORK".to_string(), "/w".to_string());
            let step = ShellStep::new("printf '%s' \"{V}\"", &vars);
            assert!(!step.script().contains(value), "{value:?} is in the script");
            let out = run_sh(&step, &d, Duration::from_secs(5)).unwrap();
            assert_eq!(out, value.trim(), "{value:?}");
        }
        // Text in braces that is not a known placeholder (a JSON object) stays as written.
        let mut vars = BTreeMap::new();
        vars.insert("P".to_string(), "4242".to_string());
        let step = ShellStep::new("printf '%s' '{_id:0}' \"127.0.0.1:{P}\"", &vars);
        assert_eq!(
            run_sh(&step, &d, Duration::from_secs(5)).unwrap(),
            "{_id:0}127.0.0.1:4242"
        );
    }

    /// Inside single quotes `sh` expands nothing, so a placeholder written there would reach the
    /// command as the literal `${HAMMER_VAR_K}`: no scenario's shell step may put one there.
    #[test]
    fn no_scenario_shell_step_puts_a_placeholder_inside_single_quotes() {
        let dir = scenario::scenarios_dir();
        for name in scenario::all_names(&dir).unwrap() {
            let s = scenario::load(&dir, &name).unwrap();
            for svc in &s.docker {
                let steps = svc
                    .pre
                    .iter()
                    .chain(&svc.init)
                    .chain(&svc.cleanup)
                    .chain(svc.capture_json.values());
                for step in steps {
                    let mut quoted = false;
                    let mut double = false;
                    let mut held = String::new();
                    for c in step.chars() {
                        match c {
                            '\'' if !double => {
                                quoted = !quoted;
                                held.clear();
                            }
                            '"' if !quoted => double = !double,
                            _ if quoted => held.push(c),
                            _ => {}
                        }
                        if quoted && c == '}' {
                            let open = held.rfind('{').map(|i| &held[i + 1..held.len() - 1]);
                            let placeholder = open.is_some_and(|k| {
                                !k.is_empty()
                                    && k.bytes().all(|b| {
                                        b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'
                                    })
                            });
                            assert!(
                                !placeholder,
                                "{name}: placeholder inside single quotes in {step:?}"
                            );
                        }
                    }
                }
            }
        }
    }

    /// A captured multi-line PEM is saved as a JSON string a YAML flow scalar reads back whole.
    #[cfg(unix)]
    #[test]
    fn captured_pem_round_trips_through_a_yaml_flow_scalar() {
        let pem = run_sh(
            &ShellStep::new(
                "printf -- '-----BEGIN CERTIFICATE-----\\nAAAA\\n-----END CERTIFICATE-----\\n'",
                &BTreeMap::new(),
            ),
            &std::env::temp_dir(),
            Duration::from_secs(5),
        )
        .unwrap();
        let mut vars = BTreeMap::new();
        vars.insert("CA_JSON".to_string(), serde_json::to_string(&pem).unwrap());
        let text = scenario::fill("{ tls_ca: {CA_JSON} }", &vars);
        let parsed: BTreeMap<String, String> = scenario::yaml(&text).unwrap();
        assert_eq!(parsed["tls_ca"], pem);
    }

    /// `docker logs` that cannot run, or that fails (the container is gone), is an error the
    /// scenario reports, not "not ready yet" until the 90 s deadline.
    #[cfg(unix)]
    #[test]
    fn a_docker_logs_failure_is_an_error_not_a_not_ready() {
        use std::os::unix::process::ExitStatusExt as _;
        use std::process::{ExitStatus, Output};
        assert!(log_ready(Err(std::io::Error::other("no docker")), "ready", 1).is_err());
        let failed = Output {
            status: ExitStatus::from_raw(1 << 8),
            stdout: Vec::new(),
            stderr: b"Error response from daemon: No such container: x".to_vec(),
        };
        assert!(log_ready(Ok(failed), "ready", 1).is_err());
        let ok = Output {
            status: ExitStatus::from_raw(0),
            stdout: b"ready\n".to_vec(),
            stderr: b"ready\n".to_vec(),
        };
        assert_eq!(log_ready(Ok(ok), "ready", 2), Ok(true));
    }

    #[test]
    fn drift_compares_the_last_third_to_the_first() {
        assert_eq!(drift(&[100, 100, 100, 50, 50, 50]), Some(-50.0));
        assert_eq!(drift(&[10, 10]), None);
        assert_eq!(drift(&[0, 0, 0, 10, 10, 10]), None);
        assert_eq!(drift(&[10, 10, 10]), Some(0.0));
    }

    #[test]
    fn an_audience_token_is_resigned_over_the_key_claims() {
        use base64::Engine as _;
        let e = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let claims = e.encode(br#"{"sub":"k1","exp":9,"kid":"x","g":"grp"}"#);
        let t = audience_token(
            &"11".repeat(32),
            &format!("bbk_{claims}.sig"),
            "http://a/plane-a",
        )
        .unwrap();
        use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _, UnparsedPublicKey, ED25519};
        let (b64, sig) = t.trim_start_matches("bbk_").split_once('.').unwrap();
        let body = e.decode(b64).unwrap();
        let kp = Ed25519KeyPair::from_seed_unchecked(&[0x11; 32]).unwrap();
        UnparsedPublicKey::new(&ED25519, kp.public_key().as_ref())
            .verify(&body, &e.decode(sig).unwrap())
            .expect("re-signed with the deployment signing key over the new claims");
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["a"], "http://a/plane-a");
        assert_eq!(v["g"], "grp");
        assert_eq!(v["sub"], "k1");
    }

    #[test]
    fn contains_docs_do_not_claim_sampling() {
        for src in [include_str!("scenario.rs"), include_str!("mock/shaped.rs")] {
            assert!(!src.contains("sampled answer") && !src.contains("checks sampled bodies"));
        }
    }

    #[test]
    fn case_setup_never_discards_a_work_dir_write_error() {
        let src = include_str!("run.rs");
        let body = src
            .split("fn run_scenario")
            .nth(1)
            .unwrap()
            .split("\n}\n")
            .next()
            .unwrap();
        for bad in [
            "let _ = std::fs::write(",
            "let _ = std::fs::create_dir_all(",
        ] {
            assert!(
                !body.contains(bad),
                "run_scenario discards a setup write error: {bad}"
            );
        }
    }

    #[test]
    fn the_state_of_an_authorize_redirect_is_read_percent_decoded() {
        let url =
            "http://127.0.0.1:9/authorize?client_id=c&state=ab%2Bcd%3D%3D&redirect_uri=x#frag";
        assert_eq!(query_param(url, "state").as_deref(), Some("ab+cd=="));
        assert_eq!(query_param(url, "client_id").as_deref(), Some("c"));
        assert_eq!(query_param(url, "nonce"), None);
        assert_eq!(query_param("http://x/no-query", "state"), None);
        assert_eq!(pct_decode("a%2"), "a%2");
        assert_eq!(pct_decode("a+b%41"), "a bA");
    }

    #[test]
    fn a_query_value_round_trips_through_encode_and_decode() {
        for v in ["plain", "a b+c=d&e/f?g%h", "state_-.~09"] {
            assert_eq!(pct_decode(&pct_encode(v)), v);
        }
        assert_eq!(pct_encode("a b"), "a%20b");
    }

    #[test]
    fn the_login_cookie_is_every_set_cookie_name_and_value() {
        let r = gateway::Resp {
            status: 302,
            headers: vec![
                (
                    "set-cookie".into(),
                    "bb_login=abc.def; Path=/; HttpOnly".into(),
                ),
                ("location".into(), "http://x".into()),
                ("set-cookie".into(), "other=1".into()),
            ],
            body: Vec::new(),
        };
        assert_eq!(cookie_header(&r), "bb_login=abc.def; other=1");
    }

    #[test]
    fn a_mint_that_issues_a_credential_names_its_kinds_and_refuses_odd_words() {
        let body = mint_body(
            "k",
            "bench",
            &["pools".to_string()],
            None,
            &["sigv4".to_string()],
        )
        .unwrap();
        assert!(body.contains(",\"allowed_pools\":[\"*\"]"), "{body}");
        assert!(body.ends_with(",\"issue\":[\"sigv4\"]}"), "{body}");
        assert!(mint_body("k", "bench", &[], None, &["a\"b".to_string()]).is_err());
        assert!(!mint_body("k", "bench", &[], None, &[])
            .unwrap()
            .contains("issue"));
    }

    /// A scenario that loads a plugin whose tarball is not in `--plugins-dir` (an H-bundle run packs only some) is
    /// SKIPPED with that reason, like a missing `--plugins-dir`: it is written to skipped.tsv and the run does not
    /// fail on it. A scenario whose plugins are all packed, or that loads none, is not skipped.
    #[test]
    fn a_scenario_naming_an_unpacked_plugin_is_skipped_with_its_reason() {
        let dir = std::env::temp_dir().join(format!("hammer-packs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("busbar-store-sqlite-1.6.0-x86_64.tar.gz"), b"").unwrap();
        let wants = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
        let unpacked = plugins_skip(
            &wants(&["busbar-store-sqlite", "busbar-store-postgres"]),
            Some(dir.as_path()),
        );
        let packed = plugins_skip(&wants(&["busbar-store-sqlite"]), Some(dir.as_path()));
        let none = plugins_skip(&[], None);
        let no_dir = plugins_skip(&wants(&["busbar-store-sqlite"]), None);
        let _ = std::fs::remove_dir_all(&dir);
        let why = unpacked
            .unwrap()
            .expect("an unpacked plugin skips the scenario");
        assert_eq!(why, "plugin busbar-store-postgres not in --plugins-dir");
        assert_eq!(packed, Ok(None));
        assert_eq!(none, Ok(None));
        assert_eq!(
            no_dir,
            Ok(Some("needs --plugins-dir for dynamic plugins".to_owned()))
        );
        let results = [CaseResult {
            scenario: "store-postgres".into(),
            case: "-".into(),
            status: "skipped".into(),
            note: Some(why),
            ..Default::default()
        }];
        assert_eq!(
            crate::pgo_tsv::skipped(&results),
            "scenario\twhy\nstore-postgres\tplugin busbar-store-postgres not in --plugins-dir\n"
        );
        assert!(crate::failed_cases(&results).is_empty());
    }

    /// The text of this file's top-level function `name`.
    fn fix1_body(name: &str) -> &'static str {
        let src = include_str!("run.rs");
        let at = src.find(&format!("\nfn {name}(")).unwrap();
        src[at..].split("\n}\n").next().unwrap()
    }

    /// A container that runs is cleaned up even when its port or its readiness never comes.
    #[test]
    fn fix1_cleanup_is_registered_before_the_readiness_wait() {
        let body = fix1_body("start_docker");
        let at = |needle: &str| body.find(needle).unwrap();
        assert!(at("&svc.cleanup") < at("[\"port\", &id"));
        assert!(at("&svc.cleanup") < at("svc.ready_log"));
    }

    /// The background load and the direct probe count in the case's CPU, verdict and errors.
    #[test]
    fn fix1_a_case_reports_its_background_and_direct_loads() {
        let body = fix1_body("run_case");
        assert!(!body.contains("out.ok.max(1)"));
        assert!(body.contains("dead_background(bg_out.as_ref())"));
        assert!(body.contains("merged_errors(&out, &probe, direct.as_ref())"));
    }

    /// Another plugin whose name starts the same is not the plugin, and two versions are an error.
    #[test]
    fn fix1_a_plugin_is_exactly_one_tarball() {
        let root = std::env::temp_dir().join(format!("hammer-exact-{}", std::process::id()));
        let skip = |case: &str, files: &[&str]| {
            let dir = root.join(case);
            std::fs::create_dir_all(&dir).unwrap();
            for f in files {
                std::fs::write(dir.join(f), b"").unwrap();
            }
            plugins_skip(&["busbar-store-sqlite".to_owned()], Some(dir.as_path()))
        };
        let versions = [
            "busbar-store-sqlite-1.5.0-x86_64.tar.gz",
            "busbar-store-sqlite-1.6.0-x86_64.tar.gz",
        ];
        let other = skip("other", &["busbar-store-sqlite-extra-1.6.0-x86_64.tar.gz"]);
        let two = skip("two", &versions);
        std::fs::remove_dir_all(&root).unwrap();
        let why = other.unwrap().expect("the plugin is not packed");
        assert!(why.contains("busbar-store-sqlite not in"), "{why}");
        let e = two.unwrap_err();
        assert!(versions.iter().all(|v| e.contains(v)), "{e}");
    }
}
