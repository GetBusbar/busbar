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

use busbar_contract::secure::SecureVec;
use busbar_plugin_loader::instance::OpenError;
use busbar_plugin_sdk::types::{Bytes, Str};
use busbar_plugin_test::fake_needs::{ConnScript, FakeNeeds, ParkedFetch};
use busbar_plugin_test::suites::harness::{InstanceLimits, OpenPurpose};
use busbar_plugin_test::suites::{self, on, AuthIn, Pair, PlaneIn, Source};

use busbar_plugin_test::canary_scan::WipeProof;

use crate::cases::more::{Observe, ResolveExpect, CANARY};
use crate::cases::{
    self, Answer, AuthExpect, Call, Cases, Migrate, MigrateExpect, MigrateInput, Needs, Open,
    OpenExpect, Purpose, Step, Suite, SuiteBody,
};
use crate::scenario::Fixtures;

/// Run case `id` of `cases` against the image at `image`. `Ok` holds the facts worth reporting. With
/// `wipe_proved_elsewhere` (never on Linux) a wipe observation is deferred to the Linux leg: it is not run, the
/// facts say so, and every other assertion of the case still runs.
///
/// # Errors
/// What did not hold.
pub fn case(
    cases: &Cases,
    id: &str,
    image: &Path,
    cases_file: &Path,
    wipe_proved_elsewhere: bool,
) -> Result<Vec<String>, String> {
    let (section, n) = id.split_once('.').unwrap_or((id, ""));
    let at = |list_len: usize| -> Result<usize, String> {
        n.parse::<usize>()
            .ok()
            .filter(|i| *i < list_len)
            .ok_or_else(|| format!("no case `{id}` in the cases file"))
    };
    if section == "scan" {
        let dir = cases
            .more
            .source
            .as_deref()
            .ok_or_else(|| "the cases file states no [source]".to_owned())?;
        return crate::scenario::scan(cases_file, dir);
    }
    // The case's observations, its Needs, and every byte template the runner plants `{canary}` into.
    let mut planted: Vec<&[u8]> = Vec::new();
    let (observe, needs): (Option<&Observe>, Option<&Needs>) = match section {
        "open" => {
            let c = &cases.open[at(cases.open.len())?];
            planted.push(&c.settings);
            (Some(&c.observe), Some(&c.needs))
        }
        "deliver" => {
            let c = &cases.more.deliver[at(cases.more.deliver.len())?];
            planted.push(&c.settings);
            (Some(&c.observe), Some(&c.needs))
        }
        "login" => {
            let c = &cases.more.login[at(cases.more.login.len())?];
            planted.push(&c.settings);
            (Some(&c.observe), Some(&c.needs))
        }
        "suite" => {
            let c = &cases.suites[at(cases.suites.len())?];
            planted.push(&c.settings);
            if let SuiteBody::Transport { cases: conns } = &c.body {
                planted.extend(conns.iter().flat_map(|t| t.input.iter().map(Vec::as_slice)));
            }
            (Some(&c.observe), Some(&c.needs))
        }
        "migrate" => {
            let c = &cases.migrate[at(cases.migrate.len())?];
            planted.push(&c.input.bag);
            (Some(&c.observe), Some(&c.needs))
        }
        "resolve" => {
            let c = &cases.more.resolve[at(cases.more.resolve.len())?];
            planted.push(&c.settings);
            for s in &c.steps {
                planted.push(&s.reference);
                if let ResolveExpect::Value(v) = &s.expect {
                    planted.push(v);
                }
            }
            (Some(&c.observe), Some(&c.needs))
        }
        "echo" => {
            planted.push(&cases.more.echo[at(cases.more.echo.len())?].settings);
            (None, None)
        }
        _ => (None, None),
    };
    let names_canary = |bytes: &[u8]| bytes.windows(CANARY.len()).any(|w| w == CANARY.as_bytes());
    let wipe = observe.is_some_and(|o| o.wipe);
    let canary_used = needs.is_some_and(|n| {
        n.secrets
            .iter()
            .any(|(_, value)| value.as_slice() == CANARY.as_bytes())
            || n.fetch.iter().any(|f| names_canary(&f.body))
    }) || planted.iter().any(|b| names_canary(b))
        || cases.more.files.iter().any(|f| names_canary(&f.contents));
    if wipe_proved_elsewhere && cfg!(target_os = "linux") {
        return Err(
            "--wipe-proved-elsewhere is refused on Linux: this leg proves every wipe observation"
                .to_owned(),
        );
    }
    // Off Linux the wipe proof cannot run: it fails the case, unless the run defers it to the Linux leg.
    let deferred = wipe && !cfg!(target_os = "linux") && wipe_proved_elsewhere;
    if wipe && !cfg!(target_os = "linux") && !deferred {
        return Err(
            "the wipe proof reads this process's memory through /proc/self/mem: run this case with the Linux runner \
             (on this platform it cannot be proven, so it is not passed; --wipe-proved-elsewhere defers it to the \
             Linux leg)"
                .to_owned(),
        );
    }
    if wipe && !canary_used {
        return Err(format!(
            "observe.wipe needs a secret or file stating {CANARY} for the runner to plant"
        ));
    }
    // The proof first: its scan files and its controls exist before the image is opened.
    let proof = (wipe || canary_used).then(WipeProof::text);
    let facts = {
        let canary = proof.as_ref().map(WipeProof::text_payload);
        let fixtures = Fixtures::create(&cases.more.files, canary.as_ref())?;
        // The kind is the stamp's, read before admission: an image of another kind is named as such, not
        // refused on the `former_names` the file states for the kind it asked for.
        let bytes = std::fs::read(image).map_err(|e| format!("{}: {e}", image.display()))?;
        let stamped = crate::image::stamped(&bytes).map_err(|e| e.to_string())?;
        drop(bytes);
        if !stamped.kind.is_empty() && stamped.kind != cases.kind {
            return Err(format!(
                "the image `{}` is a {} plugin; the run was asked for kind `{}`",
                stamped.name, stamped.kind, cases.kind
            ));
        }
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
        if let Some(id) = &cases.image.deployment {
            let id: [u8; 16] = id
                .as_slice()
                .try_into()
                .map_err(|_| "a deployment id is 16 bytes".to_owned())?;
            busbar_plugin_sdk::host_side::host_vt::set_deployment(id);
        }
        let source = Source::Admitted(Box::new(admitted));
        let ctx = Ctx {
            identity: &identity,
            fixtures: &fixtures,
            canary: canary.as_ref().map(|c| c.as_str().as_bytes()),
        };
        match section {
            "admit" => admit_facts(image, &source, &identity),
            "describe" => describe(cases, image, &source, &identity),
            cases::LOGIN_ONLY if cases::login_only(cases) => login_only(&source, &identity),
            "open" => open(&source, &cases.open[at(cases.open.len())?], &ctx),
            "suite" => suite(&source, &cases.suites[at(cases.suites.len())?], &ctx),
            "migrate" => migrate(&source, &cases.migrate[at(cases.migrate.len())?], &ctx),
            "deliver" => {
                let d = &cases.more.deliver[at(cases.more.deliver.len())?];
                crate::scenario::deliver(
                    &source,
                    d,
                    parked_needs(&d.needs, &ctx)?,
                    &ctx.subst(&d.settings)?,
                )
            }
            "login" => {
                let l = &cases.more.login[at(cases.more.login.len())?];
                crate::scenario::login(
                    &source,
                    l,
                    parked_needs(&l.needs, &ctx)?,
                    &ctx.subst(&l.settings)?,
                )
            }
            "resolve" => {
                let r = &cases.more.resolve[at(cases.more.resolve.len())?];
                let references = r
                    .steps
                    .iter()
                    .map(|s| ctx.subst(&s.reference))
                    .collect::<Result<Vec<_>, _>>()?;
                let expected = r
                    .steps
                    .iter()
                    .map(|s| match &s.expect {
                        ResolveExpect::Value(v) => ctx.subst(v).map(Some),
                        _ => Ok(None),
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                crate::scenario::resolve(
                    &source,
                    r,
                    fake_needs(&r.needs, &ctx)?,
                    &ctx.subst(&r.settings)?,
                    &references,
                    &expected,
                )
            }
            "echo" => {
                let e = &cases.more.echo[at(cases.more.echo.len())?];
                crate::scenario::echo(&source, e, &ctx.subst(&e.settings)?)
            }
            _ => Err(format!("no case `{id}` in the cases file")),
        }
    };
    // Everything that held the canary (the harness, its Needs, the staging payload, the fixtures) is dropped.
    let mut facts = facts?;
    if deferred {
        facts.push(format!("wipe: {}", crate::verdict::DEFERRED));
    } else if wipe {
        if let Some(proof) = proof {
            proof.assert_absent(&format!(
                "{id}: the plugin left an unwiped copy of the secret planted as {CANARY}"
            ));
            facts.push("wipe: no copy of the canary is left in process memory".to_owned());
        }
    }
    Ok(facts)
}

/// What every case of one child shares: the image's name, the fixtures and the drawn canary.
struct Ctx<'a> {
    identity: &'a str,
    fixtures: &'a Fixtures,
    canary: Option<&'a [u8]>,
}

impl Ctx<'_> {
    /// A settings bag (or any template) with `{dir}`, `{file:<name>}` and `{canary}` replaced, held wiped on drop.
    fn subst(&self, bytes: &[u8]) -> Result<SecureVec, String> {
        self.fixtures.subst(bytes, self.canary)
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
    for tag in &want.absent_items {
        if described.items.iter().any(|(t, _)| t == tag) {
            wrong.push(format!("item {tag:#x}: stated, the file wants it absent"));
        }
    }
    if want.exact {
        if want.methods.is_some_and(|bits| bits != described.methods) {
            wrong.push(format!(
                "methods: {:#x} is not exactly the word stated",
                described.methods
            ));
        }
        if want.facts.is_some_and(|bits| bits != described.facts) {
            wrong.push(format!(
                "facts: {:#x} is not exactly the word stated",
                described.facts
            ));
        }
        for (t, b) in &described.items {
            let listed = want
                .items
                .iter()
                .any(|(wt, wb)| wt == t && wb.as_ref().is_none_or(|w| w == b));
            if !listed {
                wrong.push(format!(
                    "item {t:#x}: stated, and `exact` lists no such item"
                ));
            }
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

/// The `login-only` case of an auth file with no `[[auth]]` case: the admitted image's describe must declare login
/// (`M_LOGIN`) and no verify (neither `M_VERIFY` nor `M_VERIFY_IO`), as core reads them. Only then do its `[[login]]`
/// cases stand for the auth suite; an image that verifies credentials needs an `[[auth]]` case.
fn login_only(source: &Source, identity: &str) -> Result<Vec<String>, String> {
    use busbar_plugin_sdk::auth::{M_LOGIN, M_VERIFY, M_VERIFY_IO};
    let harness = source
        .admit(FakeNeeds::new())
        .map_err(|r| format!("the registry refused the image: {r}"))?;
    let methods = harness
        .registry()
        .described(identity)
        .ok_or_else(|| format!("the registry holds no describe for `{identity}`"))?
        .methods;
    let verify = methods & (M_VERIFY | M_VERIFY_IO);
    if verify != 0 {
        return Err(format!(
            "the image declares verify (methods {methods:#x}, verify bits {verify:#x}): its [[login]] cases do not \
             stand for the auth suite; state an [[auth]] case"
        ));
    }
    if methods & M_LOGIN == 0 {
        return Err(format!(
            "the image declares neither verify nor login (methods {methods:#x}): the auth suite has nothing to run \
             and no [[login]] case can stand for it; state an [[auth]] case"
        ));
    }
    Ok(vec![format!(
        "methods {methods:#x}: the image declares login and no verify; its [[login]] cases stand for the auth suite"
    )])
}

fn open(source: &Source, case: &Open, ctx: &Ctx<'_>) -> Result<Vec<String>, String> {
    let harness = source
        .admit(fake_needs(&case.needs, ctx)?)
        .map_err(|r| format!("the registry refused the image: {r}"))?;
    let settings = ctx.subst(&case.settings)?;
    let port_stated = case.port.streams.is_some() || case.port.cred_headers.is_some();
    let calls: &[&str] = match case.call {
        Call::Check => &["check"],
        Call::Open => &["open"],
        Call::Both => &["check", "open"],
    };
    let mut facts = Vec::new();
    for call in calls {
        let got = if *call == "check" {
            harness.check(&case.instance, &settings)
        } else {
            match harness.open(&case.instance, &settings) {
                Ok(opened) => {
                    crate::scenario::port(&case.port, &opened)?;
                    drop(opened);
                    Ok(())
                }
                Err(e) => Err(e),
            }
        };
        facts.push(judge(call, &case.expect, got)?);
    }
    if port_stated && case.call == Call::Check {
        return Err("`port` facts need an open (call = \"open\" or \"both\")".to_owned());
    }
    facts.extend(crate::scenario::observe(
        &case.observe,
        &harness,
        &case.instance,
    )?);
    drop(harness);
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

fn suite(source: &Source, suite: &Suite, ctx: &Ctx<'_>) -> Result<Vec<String>, String> {
    let settings = ctx.subst(&suite.settings)?;
    let settings = settings.as_slice();
    let needs = fake_needs(&suite.needs, ctx)?;
    match &suite.body {
        SuiteBody::Store => on::store(source, settings, needs),
        SuiteBody::Hook => on::hook(source, settings, needs),
        SuiteBody::Export { lines } => {
            let lines: Vec<&[u8]> = lines.iter().map(Vec::as_slice).collect();
            on::export(source, settings, needs, &lines);
        }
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
                    let bag = ctx.subst(&m.bag)?;
                    on::auth_migrated(
                        source,
                        migrate_case(m, &bag),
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
            // Each input piece with `{canary}` planted, held wiped on drop.
            let planted: Vec<Vec<SecureVec>> = cases
                .iter()
                .map(|c| {
                    c.input
                        .iter()
                        .map(|piece| crate::scenario::plant(piece, ctx.canary))
                        .collect::<Result<Vec<_>, _>>()
                })
                .collect::<Result<Vec<_>, _>>()?;
            let inputs: Vec<Vec<&[u8]>> = planted
                .iter()
                .map(|c| c.iter().map(|p| p.as_ref()).collect())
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

fn migrate(source: &Source, case: &Migrate, ctx: &Ctx<'_>) -> Result<Vec<String>, String> {
    let needs = fake_needs(&case.needs, ctx)?;
    let bag = ctx.subst(&case.input.bag)?;
    let legacy: Vec<&str> = case.input.legacy.iter().map(String::as_str).collect();
    let core_cfg = core_cfg(&case.input.expect);
    on::migrate(
        source,
        migrate_case(&case.input, &bag),
        &legacy,
        needs,
        migrate_expect(&case.input.expect, &core_cfg),
    );
    Ok(Vec::new())
}

fn migrate_case<'a>(input: &MigrateInput, bag: &'a [u8]) -> suites::MigrateCase<'a> {
    suites::MigrateCase {
        bag,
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
/// The scripted Needs of a case that parks no FETCH.
fn fake_needs(needs: &Needs, ctx: &Ctx<'_>) -> Result<FakeNeeds, String> {
    match parked_needs(needs, ctx)? {
        (fake, None) => Ok(fake),
        (_, Some(_)) => Err(
            "needs.park applies to a [[deliver]] or [[login]] case whose step expects \"cancelled\"".to_owned(),
        ),
    }
}

/// The scripted Needs of a case, and the parked FETCH it states, if any.
fn parked_needs(needs: &Needs, ctx: &Ctx<'_>) -> Result<(FakeNeeds, Option<ParkedFetch>), String> {
    let identity = ctx.identity;
    let mut fake = FakeNeeds::new();
    if needs.scrubbing {
        fake = fake.scrubbing();
    }
    for (pointer, value) in &needs.secrets {
        // `{canary}` and `{env:BUSBAR_TEST_*}` planted into a wiped buffer; FakeNeeds keeps its own wiped copy.
        let value = crate::scenario::plant(value, ctx.canary)
            .map_err(|e| format!("secret {pointer}: {e}"))?;
        fake.secret(pointer, &value);
    }
    for f in &needs.fetch {
        let headers: Vec<(&str, &[u8])> = f
            .headers
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_slice()))
            .collect();
        let body = crate::scenario::plant(&f.body, ctx.canary)?;
        fake.fetch(&f.method, &f.url, f.status, &headers, &body);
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
    let parked = needs
        .park
        .as_ref()
        .map(|(method, url)| fake.park_fetch(method, url, |_| {}));
    if let Some(sockets) = &needs.sockets {
        fake = fake
            .with_sockets(socket_targets(sockets)?)
            .map_err(|e| format!("needs.sockets: {e}"))?;
    }
    if !needs.fetch_live.is_empty() {
        // A service leg's origin comes from the job: `{env:BUSBAR_TEST_*}`.
        let origins = needs
            .fetch_live
            .iter()
            .map(|origin| job_text(origin, "needs.fetch_live"))
            .collect::<Result<Vec<_>, _>>()?;
        let live = busbar_plugin_test::live_fetch::LiveFetch::new(&origins)
            .map_err(|e| format!("needs.fetch_live: {e}"))?;
        fake = fake
            .with_live_fetch(live)
            .map_err(|e| format!("needs.fetch_live: {e}"))?;
    }
    Ok((fake, parked))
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
        // A service leg's endpoint, TLS name and CA may come from the job: `{env:BUSBAR_TEST_*}`.
        let addr_text = job_text(&t.addr, "needs.sockets")?;
        let addr: std::net::SocketAddr = addr_text
            .parse()
            .map_err(|e| format!("needs.sockets target `{addr_text}`: {e}"))?;
        let security = match &t.tls {
            None => Security::Plaintext,
            Some(tls) => Security::Tls(TlsProfile {
                server_name: job_text(&tls.server_name, "needs.sockets")?,
                alpn: tls.alpn.clone(),
                trust: match (&tls.trust_pointer, &tls.roots_pem) {
                    (Some(pointer), _) => TrustSource::Bound {
                        pointer: job_text(pointer, "needs.sockets")?,
                    },
                    (None, roots) => TrustSource::Explicit {
                        roots_pem: job_text(roots.as_deref().unwrap_or_default(), "needs.sockets")?,
                    },
                },
                client: tls.client_pointer.as_ref().map(|pointer| ClientSource {
                    pointer: pointer.clone(),
                }),
            }),
        };
        targets
            .allow(&t.instance, addr, security)
            .map_err(|e| format!("needs.sockets target `{addr_text}`: {e}"))?;
    }
    Ok(targets)
}

/// A socket target's or a live origin's text (`what` names its key) with `{env:BUSBAR_TEST_*}` substituted (not
/// secret; the output is redacted all the same).
fn job_text(text: &str, what: &str) -> Result<String, String> {
    let bytes =
        crate::scenario::plant(text.as_bytes(), None).map_err(|e| format!("{what}: {e}"))?;
    String::from_utf8(bytes.as_slice().to_vec())
        .map_err(|_| format!("{what}: a job value is not UTF-8"))
}

/// Bytes for a message: text when printable UTF-8, else hex.
fn shown(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(text) if !text.chars().any(char::is_control) => format!("`{text}`"),
        _ => format!("hex {}", hex::encode(bytes)),
    }
}
