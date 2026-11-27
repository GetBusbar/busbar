// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! One case, run in its own process (the parent re-runs this binary per case, so a case's panic, abort or
//! hang never takes another case with it, and each harness's process-wide sinks see only its own case). The
//! image is admitted through the loader ([`crate::image::admit`]), then the case drives it through the engine's
//! own kind suites (`busbar_plugin_test::suites::on`) or the harness. A suite that finds a fault panics with its
//! message, as it does in the engine's own tests; an open or describe expectation that does not hold is an
//! `Err`. Either way the case fails.

use std::path::Path;
use std::time::Duration;

use busbar_plugin_loader::instance::OpenError;
use busbar_plugin_sdk::types::{Bytes, Str};
use busbar_plugin_test::fake_needs::{ConnScript, FakeNeeds};
use busbar_plugin_test::suites::harness::{InstanceLimits, OpenPurpose};
use busbar_plugin_test::suites::{self, on, AuthIn, Pair, PlaneIn, Source};

use crate::cases::{
    self, Answer, AuthExpect, Call, Cases, Migrate, MigrateExpect, MigrateInput, Needs, Open,
    OpenExpect, Purpose, Step, Suite, SuiteBody,
};

/// Run case `id` of `cases` against the image at `image`. `Ok` holds the facts worth reporting.
///
/// # Errors
/// What did not hold.
pub fn case(cases: &Cases, id: &str, image: &Path) -> Result<Vec<String>, String> {
    let admitted =
        crate::image::admit(image, &cases.image.former_names).map_err(|e| e.to_string())?;
    let identity = admitted.identity().to_owned();
    let kind = busbar_plugin_loader::admit::kind_word(admitted.kind());
    if kind != cases.kind {
        return Err(format!(
            "the image `{identity}` is a {kind} plugin; the run was asked for kind `{}`",
            cases.kind
        ));
    }
    let source = Source::Admitted(admitted);
    let (section, n) = id.split_once('.').unwrap_or((id, ""));
    let at = |list_len: usize| -> Result<usize, String> {
        n.parse::<usize>()
            .ok()
            .filter(|i| *i < list_len)
            .ok_or_else(|| format!("no case `{id}` in the cases file"))
    };
    match section {
        "admit" => admit_facts(image, &source, &identity),
        "describe" => describe(cases, image, &source, &identity),
        "open" => open(&source, &cases.open[at(cases.open.len())?], &identity),
        "suite" => suite(&source, &cases.suites[at(cases.suites.len())?], &identity),
        "migrate" => migrate(&source, &cases.migrate[at(cases.migrate.len())?], &identity),
        _ => Err(format!("no case `{id}` in the cases file")),
    }
}

fn admit_facts(image: &Path, source: &Source, identity: &str) -> Result<Vec<String>, String> {
    let bytes = std::fs::read(image).map_err(|e| format!("{}: {e}", image.display()))?;
    let stamped = crate::image::stamped(&bytes).map_err(|e| e.to_string())?;
    // Admission into a registry runs describe, the name checks and the error book.
    let harness = source
        .admit(FakeNeeds::new())
        .map_err(|r| format!("the registry refused the image: {r}"))?;
    Ok(vec![
        format!("name {identity}"),
        format!("version {}", stamped.version),
        format!("kind {} (contract {})", stamped.kind, stamped.kind_abi),
        format!(
            "described {}",
            harness.registry().described(identity).is_some()
        ),
    ])
}

fn describe(
    cases: &Cases,
    image: &Path,
    source: &Source,
    identity: &str,
) -> Result<Vec<String>, String> {
    let Some(want) = &cases.describe else {
        return Err("the cases file states no [describe]".to_owned());
    };
    let bytes = std::fs::read(image).map_err(|e| format!("{}: {e}", image.display()))?;
    let stamped = crate::image::stamped(&bytes).map_err(|e| e.to_string())?;
    let harness = source
        .admit(FakeNeeds::new())
        .map_err(|r| format!("the registry refused the image: {r}"))?;
    let described = harness
        .registry()
        .described(identity)
        .ok_or_else(|| format!("the registry holds no describe for `{identity}`"))?;
    let mut wrong = Vec::new();
    if let Some(name) = &want.name {
        if name != identity {
            wrong.push(format!(
                "name: the image is `{identity}`, the file states `{name}`"
            ));
        }
    }
    if let Some(version) = &want.version {
        if *version != stamped.version {
            wrong.push(format!(
                "version: the image is `{}`, the file states `{version}`",
                stamped.version
            ));
        }
    }
    if let Some(schema) = want.schema {
        if described.schema.is_some() != schema {
            wrong.push(format!(
                "schema: the describe {} a D_SCHEMA",
                if schema { "states no" } else { "states" }
            ));
        }
    }
    if let Some(bits) = want.methods {
        if described.methods & bits != bits {
            wrong.push(format!(
                "methods: {:#x} lacks bits {:#x}",
                described.methods,
                bits & !described.methods
            ));
        }
    }
    if let Some(bits) = want.facts {
        if described.facts & bits != bits {
            wrong.push(format!(
                "facts: {:#x} lacks bits {:#x}",
                described.facts,
                bits & !described.facts
            ));
        }
    }
    for (tag, body) in &want.items {
        let found = described
            .items
            .iter()
            .any(|(t, b)| t == tag && body.as_ref().is_none_or(|want| want == b));
        if !found {
            wrong.push(match body {
                None => format!("item {tag:#x}: absent"),
                Some(b) => format!("item {tag:#x}: no item with body {}", shown(b)),
            });
        }
    }
    if wrong.is_empty() {
        Ok(vec![format!(
            "name {identity}, version {}, methods {:#x}, facts {:#x}, {} items",
            stamped.version,
            described.methods,
            described.facts,
            described.items.len()
        )])
    } else {
        Err(wrong.join("; "))
    }
}

fn open(source: &Source, case: &Open, identity: &str) -> Result<Vec<String>, String> {
    let harness = source
        .admit(fake_needs(&case.needs, identity)?)
        .map_err(|r| format!("the registry refused the image: {r}"))?;
    let calls: &[&str] = match case.call {
        Call::Check => &["check"],
        Call::Open => &["open"],
        Call::Both => &["check", "open"],
    };
    let mut facts = Vec::new();
    for call in calls {
        let got = if *call == "check" {
            harness.check(&case.instance, &case.settings)
        } else {
            harness.open(&case.instance, &case.settings).map(drop)
        };
        facts.push(judge(call, &case.expect, got)?);
    }
    Ok(facts)
}

fn judge(call: &str, expect: &OpenExpect, got: Result<(), OpenError>) -> Result<String, String> {
    let error = match got {
        Ok(()) => {
            return match expect {
                OpenExpect::Ok => Ok(format!("{call}: ok")),
                _ => Err(format!(
                    "{call}: the settings were accepted; the file expects {}",
                    expected(expect)
                )),
            }
        }
        Err(error) => error,
    };
    match (expect, &error) {
        (OpenExpect::Config(want), OpenError::Config { code, text, error })
        | (OpenExpect::Failed(want), OpenError::Failed { code, text, error }) => {
            answer(call, want, *code, text, error.map(|e| e.to_string()))
        }
        (OpenExpect::Refused { field, text }, OpenError::Refused { refusal, .. }) => {
            let shown = refusal.to_string();
            if field.as_deref().is_some_and(|f| f != refusal.field) {
                return Err(format!(
                    "{call}: core refused at `{}`, the file expects `{}` ({shown})",
                    refusal.field,
                    field.as_deref().unwrap_or_default()
                ));
            }
            if text.as_deref().is_some_and(|t| !shown.contains(t)) {
                return Err(format!(
                    "{call}: core's refusal `{shown}` does not contain `{}`",
                    text.as_deref().unwrap_or_default()
                ));
            }
            Ok(format!("{call}: refused by core ({shown})"))
        }
        _ => Err(format!(
            "{call}: the file expects {}, the open answered {error:?}",
            expected(expect)
        )),
    }
}

fn answer(
    call: &str,
    want: &Answer,
    code: u32,
    text: &str,
    error: Option<String>,
) -> Result<String, String> {
    if want.code.is_some_and(|c| c != code) {
        return Err(format!(
            "{call}: code {code}, the file expects {} (text `{text}`)",
            want.code.unwrap_or_default()
        ));
    }
    if want.text.as_deref().is_some_and(|t| !text.contains(t)) {
        return Err(format!(
            "{call}: text `{text}` does not contain `{}`",
            want.text.as_deref().unwrap_or_default()
        ));
    }
    if want.error.is_some() && want.error != error {
        return Err(format!(
            "{call}: error code {}, the file expects {}",
            error.as_deref().unwrap_or("none"),
            want.error.as_deref().unwrap_or_default()
        ));
    }
    Ok(format!("{call}: code {code} `{text}`"))
}

fn expected(expect: &OpenExpect) -> &'static str {
    match expect {
        OpenExpect::Ok => "ok",
        OpenExpect::Config(_) => "a config refusal from the plugin",
        OpenExpect::Failed(_) => "a failure from the plugin",
        OpenExpect::Refused { .. } => "a refusal by core",
    }
}

fn suite(source: &Source, suite: &Suite, identity: &str) -> Result<Vec<String>, String> {
    let settings = suite.settings.as_slice();
    let needs = fake_needs(&suite.needs, identity)?;
    match &suite.body {
        SuiteBody::Store => on::store(source, settings, needs),
        SuiteBody::Hook => on::hook(source, settings, needs),
        SuiteBody::Export => on::export(source, settings, needs),
        SuiteBody::Secret { known, absent } => {
            let known: Vec<(&[u8], &[u8])> = known
                .iter()
                .map(|(r, v)| (r.as_slice(), v.as_slice()))
                .collect();
            let absent: Vec<&[u8]> = absent.iter().map(Vec::as_slice).collect();
            on::secret(source, settings, needs, &known, &absent);
        }
        SuiteBody::Auth { cases, migrate } => {
            let headers: Vec<Vec<Pair<'_>>> = cases.iter().map(|c| pairs(&c.headers)).collect();
            let fields: Vec<Vec<(&str, &[u8])>> = cases
                .iter()
                .map(|c| match &c.expect {
                    AuthExpect::Responded { fields, .. } => fields
                        .iter()
                        .map(|(n, v)| (n.as_str(), v.as_slice()))
                        .collect(),
                    _ => Vec::new(),
                })
                .collect();
            let auth_cases: Vec<suites::AuthCase<'_>> = cases
                .iter()
                .zip(&headers)
                .zip(&fields)
                .map(|((c, headers), fields)| suites::AuthCase {
                    req: AuthIn {
                        method: &c.method,
                        path: &c.path,
                        query: &c.query,
                        authority: &c.authority,
                        headers,
                        peer: &c.peer,
                        tls_peer_cert: &c.tls_peer_cert,
                        body: &c.body,
                        now_s: c.now_s,
                    },
                    expect: auth_expect(&c.expect, fields),
                })
                .collect();
            match migrate {
                None => on::auth(source, settings, needs, &auth_cases),
                Some(m) => {
                    let legacy: Vec<&str> = m.legacy.iter().map(String::as_str).collect();
                    let core_cfg = core_cfg(&m.expect);
                    on::auth_migrated(
                        source,
                        migrate_case(m),
                        &legacy,
                        needs,
                        migrate_expect(&m.expect, &core_cfg),
                        &auth_cases,
                    );
                }
            }
        }
        SuiteBody::Plane { cases } => {
            let headers: Vec<Vec<Pair<'_>>> = cases.iter().map(|c| pairs(&c.headers)).collect();
            let pieces: Vec<Vec<Vec<&[u8]>>> = cases
                .iter()
                .map(|c| {
                    c.upstream
                        .iter()
                        .map(|x| x.iter().map(Vec::as_slice).collect())
                        .collect()
                })
                .collect();
            let exchanges: Vec<Vec<&[&[u8]]>> = pieces
                .iter()
                .map(|c| c.iter().map(Vec::as_slice).collect())
                .collect();
            let lookups: Vec<Vec<(&[u8], &[u8])>> = cases
                .iter()
                .map(|c| {
                    c.lookups
                        .iter()
                        .map(|(k, v)| (k.as_slice(), v.as_slice()))
                        .collect()
                })
                .collect();
            let plane_cases: Vec<suites::PlaneCase<'_>> = cases
                .iter()
                .enumerate()
                .map(|(i, c)| suites::PlaneCase {
                    req: PlaneIn {
                        route: c.route,
                        flags: c.flags,
                        auth: c.auth,
                        method: &c.method,
                        path: &c.path,
                        query: &c.query,
                        headers: &headers[i],
                        identity: &c.identity,
                        request_id: c.request_id,
                        carrier: c.carrier,
                        work: &c.work,
                        ticket_record: &c.ticket_record,
                    },
                    body: &c.body,
                    upstream: &exchanges[i],
                    lookups: &lookups[i],
                    expect_status: c.status,
                })
                .collect();
            on::plane(source, settings, needs, &plane_cases);
        }
        SuiteBody::Transport { cases } => {
            let inputs: Vec<Vec<&[u8]>> = cases
                .iter()
                .map(|c| c.input.iter().map(Vec::as_slice).collect())
                .collect();
            let conn_cases: Vec<suites::TransportConnCase<'_>> = cases
                .iter()
                .zip(&inputs)
                .map(|(c, input)| {
                    suites::TransportConnCase::new(suites::TransportCase {
                        role: c.role,
                        alpn: &c.alpn,
                        input,
                        expect_streams: c.streams,
                    })
                    .flags(c.flags)
                    .head(&c.head)
                    .leftover(&c.leftover)
                    .dial_head(&c.dial_head)
                })
                .collect();
            on::transport(source, settings, &conn_cases);
        }
    }
    Ok(Vec::new())
}

fn migrate(source: &Source, case: &Migrate, identity: &str) -> Result<Vec<String>, String> {
    let needs = fake_needs(&case.needs, identity)?;
    let legacy: Vec<&str> = case.input.legacy.iter().map(String::as_str).collect();
    let core_cfg = core_cfg(&case.input.expect);
    on::migrate(
        source,
        migrate_case(&case.input),
        &legacy,
        needs,
        migrate_expect(&case.input.expect, &core_cfg),
    );
    Ok(Vec::new())
}

fn migrate_case(input: &MigrateInput) -> suites::MigrateCase<'_> {
    suites::MigrateCase {
        bag: &input.bag,
        purpose: match input.purpose {
            Purpose::ConvertUnstamped => OpenPurpose::ConvertUnstamped,
            Purpose::Canonical => OpenPurpose::Canonical,
        },
        limits: InstanceLimits::default(),
    }
}

fn core_cfg(expect: &MigrateExpect) -> Vec<(u32, &str, &[u8])> {
    match expect {
        MigrateExpect::Settled { core_cfg, .. } => core_cfg
            .iter()
            .map(|(section, name, value)| (*section, name.as_str(), value.as_slice()))
            .collect(),
        MigrateExpect::Refused(_) => Vec::new(),
    }
}

fn migrate_expect<'a>(
    expect: &'a MigrateExpect,
    core_cfg: &'a [(u32, &'a str, &'a [u8])],
) -> suites::MigrateExpect<'a> {
    match expect {
        MigrateExpect::Settled { config, .. } => suites::MigrateExpect::Settled {
            config: config.as_deref(),
            core_cfg,
        },
        MigrateExpect::Refused(code) => suites::MigrateExpect::Refused(*code),
    }
}

fn auth_expect<'a>(
    expect: &'a AuthExpect,
    fields: &'a [(&'a str, &'a [u8])],
) -> suites::Expect<'a> {
    match expect {
        AuthExpect::IssuedWanted(id) => suites::Expect::IssuedWanted(id),
        AuthExpect::KeysStale => suites::Expect::KeysStale,
        AuthExpect::Subject(subject) => suites::Expect::Subject(subject),
        AuthExpect::SubjectReplay {
            subject,
            key,
            ttl_s,
        } => suites::Expect::SubjectReplay {
            subject,
            key,
            ttl_s: *ttl_s,
        },
        AuthExpect::NotMine => suites::Expect::NotMine,
        AuthExpect::Rejected(code) => suites::Expect::Rejected(*code),
        AuthExpect::Responded { status, .. } => suites::Expect::Responded {
            status: *status,
            fields,
        },
    }
}

fn pairs(pairs: &[(String, Vec<u8>)]) -> Vec<Pair<'_>> {
    pairs
        .iter()
        .map(|(name, value)| Pair {
            name: Str::new(name),
            value: Bytes::new(value),
        })
        .collect()
}

fn script(steps: &[Step]) -> ConnScript {
    steps.iter().fold(ConnScript::new(), |s, step| match step {
        Step::Expect(b) => s.expect(b),
        Step::Reply(b) => s.reply(b),
        Step::Eof => s.eof(),
        Step::Reset => s.reset(),
    })
}

/// The scripted Needs of a case as the suites' `FakeNeeds`.
fn fake_needs(needs: &Needs, identity: &str) -> Result<FakeNeeds, String> {
    let mut fake = FakeNeeds::new();
    if needs.scrubbing {
        fake = fake.scrubbing();
    }
    for (pointer, value) in &needs.secrets {
        fake.secret(pointer, value);
    }
    for f in &needs.fetch {
        let headers: Vec<(&str, &[u8])> = f
            .headers
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_slice()))
            .collect();
        fake.fetch(&f.method, &f.url, f.status, &headers, &f.body);
    }
    for (dest, steps) in &needs.conns {
        fake.conn(dest, script(steps));
    }
    for (subject, grant) in &needs.grants {
        fake.grant(subject, grant);
    }
    for (offer, answer) in &needs.rendezvous {
        fake.rendezvous(offer, answer);
    }
    for (kind, id, value) in &needs.issued {
        fake.issued(kind, id, value);
    }
    for dest in &needs.deny {
        fake.deny(dest);
    }
    for (upstream, key, steps) in &needs.channels {
        fake.channel(upstream, key, script(steps));
    }
    for (party, item, verdict) in &needs.trust {
        fake.trust(party, item, *verdict);
    }
    for r in &needs.records {
        fake.seed_record(
            r.plugin.as_deref().unwrap_or(identity),
            &r.instance,
            &r.key,
            &r.value,
        );
    }
    if let Some(sockets) = &needs.sockets {
        fake = fake
            .with_sockets(socket_targets(sockets)?)
            .map_err(|e| format!("needs.sockets: {e}"))?;
    }
    Ok(fake)
}

fn socket_targets(
    s: &cases::Sockets,
) -> Result<busbar_plugin_test::sockets::SocketTargets, String> {
    use busbar_plugin_test::sockets::{
        ClientSource, Limits, Security, SocketTargets, TlsProfile, TrustSource,
    };
    let l = &s.limits;
    let mut targets = SocketTargets::new(Limits {
        connect: Duration::from_millis(l.connect_ms),
        io: Duration::from_millis(l.io_ms),
        live: l.live,
        idle: l.idle,
        idle_lifetime: Duration::from_millis(l.idle_lifetime_ms),
        read: l.read,
    })
    .map_err(|e| format!("needs.sockets.limits: {e}"))?;
    for t in &s.targets {
        let addr: std::net::SocketAddr = t
            .addr
            .parse()
            .map_err(|e| format!("needs.sockets target `{}`: {e}", t.addr))?;
        let security = match &t.tls {
            None => Security::Plaintext,
            Some(tls) => Security::Tls(TlsProfile {
                server_name: tls.server_name.clone(),
                alpn: tls.alpn.clone(),
                trust: match (&tls.trust_pointer, &tls.roots_pem) {
                    (Some(pointer), _) => TrustSource::Bound {
                        pointer: pointer.clone(),
                    },
                    (None, roots) => TrustSource::Explicit {
                        roots_pem: roots.clone().unwrap_or_default(),
                    },
                },
                client: tls.client_pointer.as_ref().map(|pointer| ClientSource {
                    pointer: pointer.clone(),
                }),
            }),
        };
        targets
            .allow(&t.instance, addr, security)
            .map_err(|e| format!("needs.sockets target `{}`: {e}", t.addr))?;
    }
    Ok(targets)
}

/// Bytes for a message: text when printable UTF-8, else hex.
fn shown(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(text) if !text.chars().any(char::is_control) => format!("`{text}`"),
        _ => format!("hex {}", hex::encode(bytes)),
    }
}
