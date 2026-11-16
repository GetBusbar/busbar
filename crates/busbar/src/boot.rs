// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Serve and `--validate` boot orchestration; logs go to stderr so stdout stays free for planes.

use std::sync::Arc;

use busbar_host::carriers::{self, Listener};
use busbar_host::egress::Accept;
use busbar_host::errors::Refusal;
use busbar_host::kinds::{Plane, Transport};
use busbar_host::{Image, Linked};

use crate::cli::Argv;

const ADMIN_SLOT: &str = "admin_listen";
const OVERLAY_IGNORED: &str = "CONFIG ONLY: config overlay NOT merged \u{2014} running on base config.yaml/providers.yaml alone \
     (the Store overlay is untouched; boot without --config-only to re-apply it) diag=BUSBAR-8012";

fn stamp() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let (days, rest) = (now.as_secs() / 86_400, now.as_secs() % 86_400);
    let (year, month, day) =
        busbar_engine::date::civil_from_days(i64::try_from(days).unwrap_or_default());
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:06}Z",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60,
        now.subsec_micros()
    )
}

const DEBUG: u8 = 4;

impl_one! {
    /// The console level (0 off to 5 trace) the log filter `raw` gives busbar's own lines, or `None` when it does not
    /// read: `target=level` directives and at most one bare level for every other target (`info` unless stated).
    fn log_level(raw: &str) -> Option<u8> { const WORDS: [&str; 6] = ["off", "error", "warn", "info", "debug", "trace"]; let level = |word: &str| { let word = word.trim(); (0u8..).zip(WORDS).find(|(n, known)| known.eq_ignore_ascii_case(word) || n.to_string() == word).map(|(n, _)| n) }; let (mut bare, mut named) = (None::<u8>, None::<(usize, u8)>); for part in raw.split(',').filter(|_| !raw.trim().is_empty()) { let Some((target, word)) = part.split_once('=') else { if bare.replace(level(part)?).is_some() { return None; } continue; }; let (target, at) = (target.trim(), level(word)?); let legal = |b: u8| b.is_ascii_alphanumeric() || b"_-:.".contains(&b); if target.is_empty() || !target.bytes().all(legal) { return None; }
    // Every line is written under the target `busbar`: the longest prefix of it a directive names wins.
    if "busbar".starts_with(target) { named = named.max(Some((target.len(), at))); } } named.map(|(_, at)| at).or(bare).or(Some(3)) }
    /// The level the filter `raw`, stated by `source`, puts in force; one that does not read is said and not used.
    fn log_filter(source: &str, raw: &str) -> Option<u8> { let level = log_level(raw); if level.is_none() { log("WARN", &format!("the log filter from {source} is not used ({raw:?}); use a level or directive such as `info` or `busbar=debug`")); } level }
}

/// Puts the document's `log:` in force (`info` when it states none); one that does not read changes nothing.
fn follow_log(settled: &busbar_config::Settled) {
    if let Some(level) = log_filter("`log:`", &settled.log().unwrap_or_default()) {
        busbar_host::set_console_level(level);
    }
}

fn settle(argv: &Argv) -> Result<(std::path::PathBuf, busbar_config::Settled), Refusal> {
    let path = busbar_config::locate(argv.config.as_deref());
    let settled = busbar_config::load_as(&path, argv.providers.as_deref())?;
    Ok((path, settled))
}

/// A 1.5.5 launcher's retired variables, one BUSBAR-3029 line each, before the configuration is read.
fn retired_notices() {
    for note in busbar_config::retired::notices() {
        say(&format!("[warn] {note}"));
    }
}

const BOOT_FATAL: u16 = 9007;
const VALIDATE_INVALID: u16 = 3015;
const PLUGIN_PREFLIGHT: u16 = 6009;
const SECTION_INVALID: u16 = 3129;
/// Exit status: completed spend is durable, but the drain left the audit tail or the writer open.
const DRAIN_INCOMPLETE: u8 = 75;
/// Exit status: completed spend may not be saved.
const SPEND_UNSAVED: u8 = 70;

impl_one! {
    /// One log line on stderr, in rc1's `TIMESTAMP LEVEL message fields` shape, when the log filter shows its level.
    fn log(level: &str, line: &str) { busbar_host::console(log_level(level).unwrap_or(0), format_args!("{} {level:>5} {line}", stamp())); }
    /// One line on stderr that no log filter hides: a refusal, or the open-relay notice.
    pub(crate) fn say(line: &str) { busbar_host::console(0, format_args!("{line}")); }
    fn data_workers(settled: &busbar_config::Settled) -> usize { settled.workers().unwrap_or_else(carriers::workers) }
    fn tls_refusal(addr: &str, why: &str) -> Refusal { boot_fatal(format!("TLS configuration error for '{addr}': {why}")) }
    /// The WARN line of a transport that did not open: what it would carry takes another transport.
    fn unopened(alias: &str, why: &Refusal) -> String { format!("transport `{alias}` did not open and is not used: {why}") }
    /// The exit status of a drain that failed for `why`: anything but the audit tail alone is a possible money loss.
    fn drain_status(why: &str, money_held: bool) -> u8 { let audit = ["shutdown ended with unpersisted", "plane audit rows", "audit journal"]; if !money_held && audit.iter().any(|at| why.starts_with(at)) { DRAIN_INCOMPLETE } else { SPEND_UNSAVED } }
    fn boot_fatal(why: impl Into<String>) -> Refusal { Refusal::new(BOOT_FATAL, why.into()) }
    fn section_invalid(term: &str, text: &str) -> String { Refusal::new(SECTION_INVALID, format!("`{term}:` {text}")).to_string() }
    fn settled_chains(images: &[Image], settled: &busbar_config::Settled) -> busbar_config::Chains { let ops = busbar_host::image::dir::operator_modules(images); let op_refs: Vec<&str> = ops.iter().map(String::as_str).collect(); settled.chains_with_operators(&op_refs) }
    /// What each linked plane declares for its rate card (BUSBAR-3118).
    fn priced(images: &[Image]) -> Vec<busbar_config::Priced> { images.iter().filter(|i| i.is_plane()).map(Image::declared).filter_map(|d| busbar_config::Priced::of(&d)).collect() }
    /// The plane's instance name (rc1's `instance_name`, its image's alias): the scope of its stored records and
    /// RECORD NEEDs, and how its open and CHECK name it.
    fn instance(plane: &busbar_config::Plane) -> &str { busbar_engine::audit::instance_of(&plane.term) }
    fn is_written(settled: &busbar_config::Settled, plane: &busbar_config::Plane) -> bool { settled.writes(&plane.term) || plane.adopts.iter().any(|k| settled.writes(k)) }
    /// rc1's refusal list: the coded head line, then one `  - ` line per refusal.
    fn listed(code: u16, items: &[String]) -> String { let mut out = format!("[error] {}", Refusal::new(code, "config validation failed")); for item in items { out.push_str("\n  - "); out.push_str(item); } out }
    /// The transport acceptance an identity provider's block states (`identity-providers.<name>.insecure_transport`).
    fn provider_accept(settled: &busbar_config::Settled) -> impl Fn(&str) -> u8 + '_ { move |name| settled.accept(&["identity-providers", name]) }
    /// Verifies every Store-transition source hop still holds its observed overlay and generation.
    fn verify_hop_guards(hops: &[HopGuard], disk_boot_source: &str) -> Result<(), Refusal> { for (hs, exp_c, exp_g) in hops { let cur = busbar_admin::load_persisted_config_overlay_raw(hs, disk_boot_source).map_err(boot_fatal)?; if cur.cfg_raw != *exp_c || cur.gen_raw != *exp_g { return Err(boot_fatal("bootstrap store overlay changed concurrently during store transition; retry")); } } Ok(()) }
}

type FloorUpdates = (Vec<busbar_admin::HighWaterUpdate>, Option<(u64, u64)>);
type HopGuard = (
    Arc<busbar_engine::store::CoreStore>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
);

/// The linked planes, each with what its describe declares for its block, in table order; and every strategy word
/// a linked hook image declares.
fn declared(images: &[Image]) -> (Vec<(&Image, busbar_config::Plane)>, Vec<String>) {
    let (mut planes, mut words) = (Vec::new(), Vec::new());
    let mut scratch = vec![0u8; busbar_host::image::OUT_MAX];
    for image in images {
        let _ = image.describe_cached_with(&mut scratch);
        let declared = image.declared();
        words.extend(declared.words);
        if let (true, Some(term)) = (image.is_plane(), declared.term) {
            let (member_keys, strict_member_keys, upstream_name_key) =
                busbar_engine::snapshot::plane_member_keys(
                    image,
                    !declared.groups.is_empty(),
                    &declared.members,
                );
            let plane = busbar_config::Plane {
                term,
                protocols: declared.protocols,
                members: declared.members,
                groups: declared.groups,
                catalog: declared.catalog,
                adopts: declared.adopts,
                legacy: declared.legacy,
                member_keys,
                strict_member_keys,
                upstream_name_key,
                trip_only: declared.trip_only,
                can_verify_manifest: Some(
                    declared.verify_manifest || (declared.has_probe && !declared.catalog),
                ),
            };
            planes.push((image, plane));
        }
    }
    (planes, words)
}

fn judge_config(
    images: &[Image],
    settled: &busbar_config::Settled,
    specs: &[busbar_config::Plane],
    words: &[String],
) -> Vec<String> {
    let mut refusals = settled.judge_planes(specs, words);
    refusals.extend(settled.judge_rate_cards(specs, &priced(images)));
    refusals.extend(settled.judge_bindings(specs));
    refusals.extend(busbar_engine::byok::judge_grants(settled, specs));
    refusals.extend(busbar_admin::judge(settled));
    let ops = busbar_host::image::dir::operator_modules(images);
    let op_refs: Vec<&str> = ops.iter().map(String::as_str).collect();
    refusals.extend(settled.judge_mint_path(&op_refs));
    refusals.extend(busbar_engine::snapshot::judge_providers(images, settled));
    let base = &settled.outbound.base;
    if !base.anchors.is_empty()
        || base.client_identity.is_some()
        || !base.pins.is_empty()
        || base.pin_only
        || base.roots == busbar_host::tls::Roots::System
    {
        if let Err(why) = busbar_host::tls::Client::new(base) {
            refusals.push(format!("outbound.tls: {why}"));
        }
    }
    for d in &settled.outbound.destinations {
        let probe = d
            .matches
            .strip_prefix("*.")
            .map(|r| format!("probe.{r}"))
            .unwrap_or_else(|| d.matches.split('/').next().unwrap_or(&d.matches).to_owned());
        if let Err(why) = busbar_host::tls::Client::new(&settled.outbound.trust(&probe)) {
            refusals.push(format!(
                "outbound.tls.destinations (`{}`): {why}",
                d.matches
            ));
        }
    }
    refusals
}

/// Opens each admitted plane whose block the document writes (or adopted root section). Each is opened
/// under its instance name, and stated with its index in `planes`.
fn open_planes(
    planes: &[(&Image, busbar_config::Plane)],
    settled: &busbar_config::Settled,
    opening: &busbar_host::needs::Opening,
    custody: &busbar_engine::secrets::SecretCustody,
) -> Vec<(usize, Result<Arc<Plane>, String>)> {
    let mut opened = Vec::new();
    for (n, (image, plane)) in planes.iter().enumerate() {
        if !is_written(settled, plane) {
            continue;
        }
        let bag = settled.bag_with_public_url(plane, image.declared().public_url_path.as_deref());
        let (bag, held) = match custody.bind_plane(image, &plane.term, &bag, opening) {
            Ok(bound) => bound,
            Err(line) => {
                opened.push((n, Err(line)));
                continue;
            }
        };
        let open = Plane::open(
            image,
            instance(plane),
            bag.as_bytes(),
            Some(&held),
            Accept(settled.accept(&[plane.term.as_str()])),
        )
        .map_err(|refusal| section_invalid(&plane.term, &refusal.text));
        opened.push((n, open));
    }
    opened
}

/// Compiles each opened plane (`opened`: its index in `planes` and its instance) into what its routes are served
/// with over `transport`. A written block whose walk routes have nothing to reach says so, route by route.
fn servings(
    images: &[Image],
    planes: &[(&Image, busbar_config::Plane)],
    settled: &busbar_config::Settled,
    opened: Vec<(usize, Arc<Plane>)>,
    transport: &Arc<Transport>,
    store: Option<&Arc<busbar_engine::store::CoreStore>>,
    opening: &busbar_host::needs::Opening,
    custody: Option<&busbar_engine::secrets::SecretCustody>,
) -> Result<Vec<busbar_engine::Serving>, String> {
    let mut out = Vec::with_capacity(opened.len());
    // Plugin records (a plane's intents, a minting binding's RECORD NEEDs) live in the store, sealed under the
    // at-rest key.
    let plugin_records = store.map(|store| {
        let key = busbar_engine::store::at_rest_key_with(settled, custody);
        Arc::new(busbar_engine::store::PluginRecords::new(
            Arc::clone(store),
            key.as_deref(),
        ))
    });
    let records = plugin_records
        .clone()
        .map(|records| records as Arc<dyn busbar_host::needs::Records>);
    let hooks = Arc::new(
        busbar_engine::hooks::HookRuntime::open(images, settled, opening, custody)
            .map_err(|refusal| refusal.to_string())?,
    );
    let datagram = opened
        .iter()
        .any(|(_, p)| p.has_media_routes())
        .then(|| busbar_engine::rendezvous::open_datagram(images))
        .flatten();
    let default_listen = carriers::supplier(images, "listen")
        .ok()
        .map(|i| i.alias.as_ref());
    let mut protocol_transports: Vec<(String, Arc<Transport>)> = Vec::new();
    for img in images {
        let Some(keys) = Transport::client_protocol_keys(img, default_listen) else {
            continue;
        };
        let open_name = keys.first().map_or(img.alias.as_ref(), String::as_str);
        let t_limits = transport_limits(settled);
        let tried = Transport::open_with(img, open_name, t_limits.as_bytes())
            .inspect_err(|why| log("WARN", &unopened(&img.alias, why)));
        let Ok(tr) = tried.map(Arc::new) else {
            continue;
        };
        let extra = tr.messages().then(|| Transport::schemes(img));
        for key in keys.into_iter().chain(extra.into_iter().flatten()) {
            // A protocol word, alias or former name two transports claim is refused, never served first-wins.
            match protocol_transports
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(&key))
            {
                Some((_, held)) if Arc::ptr_eq(held, &tr) => {}
                Some(_) => {
                    let alias = &img.alias;
                    let why = format!("transport `{alias}` claims protocol word `{key}`, which another admitted transport already claims");
                    return Err(boot_fatal(why).to_string());
                }
                None => protocol_transports.push((key, Arc::clone(&tr))),
            }
        }
    }
    for (n, plane) in opened {
        let spec = planes.get(n).map(|(_, spec)| spec);
        let snapshot =
            busbar_engine::Snapshot::compile_with(settled, spec, plane.describe(), custody)
                .map_err(|refusal| refusal.to_string())?;
        for line in &snapshot.said {
            log("WARN", line);
        }
        let written = n > 0 || spec.is_some_and(|spec| settled.writes(&spec.term));
        for pattern in snapshot.unmounted.iter().filter(|_| written) {
            let term = &snapshot.term;
            log(
                "WARN",
                &format!(
                    "route {pattern} of plane `{term}` is not served: no configured member routes to this plane, \
                     so the route has nothing to reach"
                ),
            );
        }
        // Each minting member's binding opens here; one that does not open refuses the generation.
        let minters = busbar_engine::snapshot::minters_with(
            images,
            settled,
            &snapshot,
            transport,
            records.as_ref(),
            Some(opening),
            custody,
        )
        .map_err(|refusal| refusal.to_string())?;
        // The plane instance's records live in the store when one is open (rc1's plugin-records scope).
        let records = match (&plugin_records, planes.get(n)) {
            (Some(records), Some((image, spec))) => busbar_engine::records::Records::in_store(
                Arc::clone(records),
                &image.name,
                instance(spec),
            ),
            _ => busbar_engine::records::Records::default(),
        };
        let records = records.retaining(snapshot.retain_max);
        // Per-route `routes.<id>.auth_instances` chain overrides.
        let mut route_chains = Vec::new();
        let granted = settled.issued_kinds();
        for route in &snapshot.routes {
            if route.auth_instances.is_empty() {
                continue;
            }
            let members: Vec<busbar_config::Member> = route
                .auth_instances
                .iter()
                .map(|name| match name.as_str() {
                    "anonymous" => Ok(busbar_config::Member::Anonymous),
                    "keys" => Ok(busbar_config::Member::Keys),
                    _ => settled.identity_provider(name).ok_or_else(|| {
                        boot_fatal(format!(
                            "route '{}': unknown auth_instance '{name}'",
                            route.id
                        ))
                        .to_string()
                    }),
                })
                .collect::<Result<Vec<_>, _>>()?;
            let (chain, _) = busbar_engine::Chain::open_granting_reaching(
                images,
                &members,
                &granted,
                Some(opening),
                custody,
                &provider_accept(settled),
                &|n| settled.private_reach(&["identity-providers", n]),
            )
            .map_err(|refusal| refusal.to_string())?;
            route_chains.push((route.id, Arc::new(chain)));
        }
        let push_hub = Arc::new(busbar_engine::push::PushHub::new(
            Arc::clone(transport),
            Arc::new(settled.outbound.clone()),
        ));
        let mut serving = busbar_engine::Serving::new(snapshot, plane, Arc::clone(transport));
        if let Some((image, spec)) = planes.get(n) {
            serving = serving.named(&image.name, instance(spec));
        }
        out.push(
            serving
                .minting(minters)
                .recording(records)
                .route_chaining(route_chains)
                .with_hooks(Arc::clone(&hooks))
                .with_push(push_hub)
                .with_datagram(datagram.clone())
                .with_protocol_transports(protocol_transports.clone()),
        );
    }
    let mut seats = Vec::new();
    let mut audiences = std::collections::BTreeSet::new();
    for serving in &out {
        let mut has_caller = false;
        for (member, minter) in serving
            .snapshot
            .members
            .iter()
            .zip(serving.minters().iter())
        {
            let Some(minter) = minter.as_ref().filter(|m| m.caller()) else {
                continue;
            };
            let Some(callback) = member.connect_callback.as_deref() else {
                continue;
            };
            has_caller = true;
            seats.push(busbar_engine::connections::Seat {
                plugin: serving.plugin_name().into(),
                instance: serving.instance_name().into(),
                upstream: member.name.clone().into(),
                callback: callback.into(),
                minter: Arc::clone(minter),
            });
        }
        if has_caller {
            for route in &serving.snapshot.routes {
                if let Some(aud) = route.audience.as_deref() {
                    audiences.insert(aud.into());
                }
            }
        }
    }
    if !seats.is_empty() {
        let connections = caller_connections(settled, plugin_records, seats, audiences, custody)?;
        let connections = Arc::new(connections);
        for serving in &mut out {
            serving.set_connections(Some(Arc::clone(&connections)));
        }
    }
    Ok(out)
}

impl_one! {
    /// The custody of the connections callers make themselves (`seats`). A setting it cannot work without is refused by
    /// name: without it every call would ask the caller to connect, with nowhere to do so.
    fn caller_connections(settled: &busbar_config::Settled, records: Option<Arc<busbar_engine::store::PluginRecords>>, seats: Vec<busbar_engine::connections::Seat>, audiences: std::collections::BTreeSet<Box<str>>, custody: Option<&busbar_engine::secrets::SecretCustody>) -> Result<busbar_engine::connections::Connections, String> { let member = seats.first().map(|seat| seat.upstream.clone()); let missing = |what: &str| { let member = member.as_deref().unwrap_or_default(); let why = format!("`{member}`: callers connect to it themselves, which needs {what}"); boot_fatal(why).to_string() }; let needs_key = || missing("`auth.signing_key` (at least 32 bytes)"); let key = busbar_engine::store::at_rest_key_with(settled, custody).ok_or_else(needs_key)?; let public_url = settled.public_url().ok_or_else(|| missing("`public_url`"))?; let records = records.ok_or_else(|| missing("a `store:`"))?; busbar_engine::connections::Connections::new(records, &key, &public_url, seats, audiences).ok_or_else(needs_key) }
    fn spawn_key_sync(node: &Arc<busbar_engine::pipeline::Node>) { let sync_node = Arc::downgrade(node); let spawned = std::thread::Builder::new().name("busbar-key-sync".into()).spawn(move || { let mut last_err: Option<std::time::Instant> = None; while sync_node.strong_count() > 0 { std::thread::sleep(std::time::Duration::from_secs(5)); let Some(node) = sync_node.upgrade() else { break; }; if let Err(why) = node.keys().refresh() { if last_err.is_none_or(|t| t.elapsed() >= std::time::Duration::from_secs(60)) { log("WARN", &format!("BUSBAR-8002: key table refresh failed: {why}")); last_err = Some(std::time::Instant::now()); } } else { last_err = None; } } }); if let Err(e) = spawned { log("ERROR", &format!("the key table is not kept current until this node is restarted: its refresh thread did not start: {e}")); } }
    fn transport_limits(settled: &busbar_config::Settled) -> String { format!(r#"{{"limits.upstream_request_timeout_secs":{},"limits.request_body_max_bytes":{}}}"#, settled.upstream_request_timeout().as_secs().max(1), settled.max_request_body().unwrap_or(32 * 1024 * 1024).max(1)) }
    fn fetch_plugins_if_configured(images: &[Image], settled: &busbar_config::Settled) -> Result<(), Refused> { if !settled.plugins.enabled || settled.plugins.fetch.is_empty() { return Ok(()); } let tx = carriers::supplier(images, "listen").ok().map(|h| Transport::open_with(h, "fetch", transport_limits(settled).as_bytes())).transpose()?; let p = &settled.plugins; busbar_host::image::fetch::fetch_plugins_sync(std::path::Path::new(&p.dir), p, true, tx.as_ref(), &settled.outbound).map(|_| ()).map_err(Refused::Config) }
}

// The data and the admin chain of `settled`, opened, with what they say of themselves, or the first refusal: at boot
// and at an apply alike.
busbar_engine::impl_one! {
fn open_chains(images: &[Image], settled: &busbar_config::Settled, opening: &busbar_host::needs::Opening, custody: &busbar_engine::secrets::SecretCustody) -> Result<(busbar_engine::Chain, busbar_engine::Chain, Vec<String>), Refusal> { let chains = settled_chains(images, settled); if chains.data.is_empty() { return Err(boot_fatal(busbar_engine::authn::EMPTY_CHAIN)); } let acc = provider_accept(settled); let reach = |n: &str| settled.private_reach(&["identity-providers", n]); let (data, mut said) = busbar_engine::Chain::open_granting_reaching(images, &chains.data, &settled.issued_kinds(), Some(opening), Some(custody), &acc, &reach)?; let (admin, more) = busbar_engine::Chain::open_granting_reaching(images, &chains.admin, &[], Some(opening), Some(custody), &acc, &reach)?; if let Some(name) = admin.first_responder() { return Err(Refusal::new(BOOT_FATAL, format!("auth.admin_auth: '{name}' is a responder (D_RESPONDER): it never identifies anyone"))); } said.extend(more); Ok((data, admin, said)) }
}

// An apply's or reload's next generation (`settled`), judged, opened and compiled as boot judges, opens and
// compiles it: the plane servings over `transport`, or every refusal.
fn rebuild(
    images: &[Image],
    settled: &busbar_config::Settled,
    transport: &Arc<Transport>,
    store: Option<&Arc<busbar_engine::store::CoreStore>>,
    opening: &busbar_host::needs::Opening,
) -> Result<
    (
        Vec<busbar_engine::Serving>,
        busbar_engine::Chain,
        busbar_engine::Chain,
    ),
    Vec<String>,
> {
    let (planes, words) = declared(images);
    let specs: Vec<busbar_config::Plane> = planes.iter().map(|(_, plane)| plane.clone()).collect();
    let mut refusals = judge_config(images, settled, &specs, &words);
    refusals.extend(busbar_admin::issuer::judge(settled));
    if let Err(refusal) = busbar_engine::store::check(images, settled) {
        refusals.push(refusal.to_string());
    }
    let custody = busbar_engine::secrets::SecretCustody::open(images, settled, opening)
        .map_err(|refusal| vec![refusal.to_string()])?;
    let mut opened = Vec::new();
    for (n, open) in open_planes(&planes, settled, opening, &custody) {
        match open {
            Ok(plane) => opened.push((n, plane)),
            Err(line) => refusals.push(line),
        }
    }
    if !refusals.is_empty() {
        return Err(refusals);
    }
    let (chain, admin_chain, said) =
        open_chains(images, settled, opening, &custody).map_err(|r| vec![r.to_string()])?;
    for line in &said {
        log("WARN", line);
    }
    let servings = servings(
        images,
        &planes,
        settled,
        opened,
        transport,
        store,
        opening,
        Some(&custody),
    )
    .map_err(|line| vec![line])?;
    Ok((servings, chain, admin_chain))
}

/// Validate a stamped config and run the same plane checks as boot: the text for stdout and stderr, and the exit code.
pub(crate) fn validate(built_in: &[Linked], argv: &Argv) -> (String, String, u8) {
    crate::self_test_passed();
    match validate_inner(built_in, argv) {
        Ok(report) => (report, String::new(), 0),
        Err(refused) => (String::new(), refused.text(VALIDATE_INVALID) + "\n", 1),
    }
}

impl_one! {
/// Runs side-effect-free subsystem checks shared by `busbar --validate` and `POST /config/validate`. A listener no
/// transport serves is refused only where `images` is `complete`, every plugin a boot of this config would load.
fn check_subsystems(images: &[Image], complete: bool, planes: &[(&Image, busbar_config::Plane)], settled: &busbar_config::Settled) -> (Vec<String>, Vec<String>) {
    let (mut refusals, mut reach, mut transports) = (Vec::new(), Vec::new(), Vec::<&str>::new());
    let mut checked = |done: Result<Vec<String>, Refusal>| match done { Ok(l) => reach.extend(l), Err(r) => refusals.push(r.to_string()) };
    for (slot, _) in settled.listeners() {
        match carriers::supplier(images, slot) { Ok(img) => if !transports.contains(&img.alias.as_ref()) { transports.push(img.alias.as_ref()); checked(Transport::check_with(img, slot, transport_limits(settled).as_bytes())); }, Err(why) if complete => checked(Err(why)), Err(_) => {} }
    }
    checked(busbar_engine::store::check(images, settled));
    let chains = settled_chains(images, settled);
    for members in [&chains.data, &chains.admin] { checked(busbar_engine::Chain::check(images, members, &settled.unset, &provider_accept(settled))); }
    let secrets = busbar_engine::secrets::SecretCustody::check(images, settled);
    // A signing key already refused is not refused twice, and one a secret plugin serves or an unset `${VAR}` names cannot
    // be judged.
    let refused = secrets.iter().any(|why| why.starts_with("auth.signing_key:"));
    refusals.extend(busbar_engine::tokens::Signer::check(settled, |key| !unjudged(settled, key)).into_iter().filter(|why| !refused || !why.starts_with("auth.signing_key ")));
    refusals.extend(secrets);
    refusals.extend(busbar_engine::hooks::HookRuntime::check(images, settled));
    refusals.extend(busbar_engine::export::ExportHub::check(images, settled));
    for (image, plane) in planes {
        if !is_written(settled, plane) { continue; }
        let accept = Accept(settled.accept(&[plane.term.as_str()]));
        let bag = settled.bag_with_public_url(plane, image.declared().public_url_path.as_deref());
        let bag = match busbar_engine::secrets::SecretCustody::bind_check(image, &bag) { Ok(b) => b, Err(r) => { refusals.push(section_invalid(&plane.term, &r.text)); continue; } };
        match Plane::check(image, instance(plane), bag.as_bytes(), accept) { Ok(l) => reach.extend(l), Err(r) => refusals.push(section_invalid(&plane.term, &r.text)) }
    }
    (refusals, reach)
}
}

impl_one! {
    /// Loads into `imgs` what `floors` lets in of the dropped-in archives `cfg` names.
    fn load_into(imgs: &mut Vec<Image>, floors: &busbar_host::image::dir::LoadFloors, cfg: &busbar_host::image::dir::Plugins) -> Result<(), Refusal> { let start = u32::try_from(imgs.len()).unwrap_or(0); imgs.extend(busbar_host::image::dir::load_ready(cfg, start, imgs, floors)?); Ok(()) }
    /// Loads the dropped-in store, `listen` transport and secret plugin, which run before the Store can state a version
    /// floor: each needs its exact `plugins.fetch` pin.
    fn load_bootstrap(images: &mut Vec<Image>, settled: &busbar_config::Settled) -> Result<(), Refusal> { let mut pin = busbar_host::image::dir::LoadFloors { require_fetch_pin: true, ..Default::default() }; if busbar_host::image::dir::needs_store_image(&settled.plugins, images) { pin.kind_only = Some("store"); load_into(images, &pin, &settled.plugins)?; }; if carriers::supplier(images, "listen").is_err() { pin.kind_only = Some("transport"); load_into(images, &pin, &settled.plugins)?; }; if busbar_engine::store::needs_secret_bootstrap(images, settled) { pin.kind_only = Some("secret"); load_into(images, &pin, &settled.plugins)?; } Ok(()) }
    /// The bytes of a reference no secret plugin serves, read as `--validate` reads them. Why one cannot be read never
    /// carries its value.
    fn read_offline(key: &busbar_config::Key) -> Result<Option<busbar_host::tls::Wiped>, String> { use busbar_config::Key; let text = match key { Key::Env(name) => std::env::var(name).map_err(|_| "it is unset or not UTF-8".to_owned())?, Key::File(path) => busbar_config::read_secret_bytes(path).and_then(|b| String::from_utf8(b).ok()).ok_or_else(|| "cannot read regular UTF-8 file within size limit".to_owned())?, Key::Text(text) => text.clone(), Key::Module { .. } | Key::None => return Ok(None), }; Ok(Some(text.into())) }
    /// Whether `--validate` cannot judge what `key` names: a secret plugin serves it, or it is written with a `${VAR}` unset
    /// here (which reads as the variable's name).
    fn unjudged(settled: &busbar_config::Settled, key: &busbar_config::Key) -> bool { use busbar_config::Key; let named = match key { Key::Module { .. } => return true, Key::Text(text) => text.clone(), Key::Env(_) | Key::File(_) | Key::None => key.reference(), }; settled.unset.iter().any(|name| named.contains(name)) }
    /// What boot refuses the listeners' `tls:` and `admin_tls:` material for. A reference that cannot be judged here is
    /// left out, and with it the pairing of certificate and key.
    fn check_listeners(settled: &busbar_config::Settled) -> Vec<String> { let mut refusals = Vec::new(); for (slot, addr) in settled.listeners() { let Some(Ok(refs)) = settled.tls(slot) else { continue; }; let ca = refs.client_ca.as_ref().map(|key| ("client_ca", key)); let stated: Vec<_> = [("cert", &refs.cert), ("key", &refs.key)].into_iter().chain(ca).collect(); if stated.iter().any(|(_, key)| unjudged(settled, key)) { for (what, key) in stated { if let (false, Err(why)) = (unjudged(settled, key), read(what, key, &read_offline)) { refusals.push(tls_refusal(addr, &why).to_string()); } } } else if let Err(why) = secured(settled, &read_offline, slot, addr) { refusals.push(why.to_string()); } } refusals }
}

fn validate_inner(built_in: &[Linked], argv: &Argv) -> Result<String, Refused> {
    use std::fmt::Write as _;
    retired_notices();
    let (path, settled) = settle(argv)?;
    let mut images = crate::admit_all(built_in)?;
    let preflight = busbar_host::image::dir::preflight(&settled.plugins, &images);
    if settled.plugins.enabled {
        if let Err(why) = &preflight {
            return Err(Refusal::new(PLUGIN_PREFLIGHT, why.clone()).into());
        }
        load_bootstrap(&mut images, &settled)?;
        let floors = busbar_host::image::dir::LoadFloors::default();
        load_into(&mut images, &floors, &settled.plugins)?;
    }
    let (planes, words) = declared(&images);
    let specs: Vec<busbar_config::Plane> = planes.iter().map(|(_, p)| p.clone()).collect();
    let mut refusals = settled.refusals.clone();
    refusals.extend(judge_config(&images, &settled, &specs, &words));
    refusals.extend(busbar_admin::issuer::judge(&settled));
    refusals.extend(busbar_engine::snapshot::judge_styled(&images, &settled));
    if !settled.plugins.enabled {
        refusals.extend(busbar_engine::export::ExportHub::check(&images, &settled));
        if !refusals.is_empty() {
            return Err(Refused::Config(refusals));
        }
    }
    let plugins = preflight.map_err(|why| Refusal::new(PLUGIN_PREFLIGHT, why))?;
    let (sub_refusals, reach) = check_subsystems(&images, true, &planes, &settled);
    refusals.extend(sub_refusals);
    refusals.extend(check_listeners(&settled));
    if !refusals.is_empty() {
        return Err(Refused::Config(refusals));
    }
    busbar_engine::Snapshot::check(&settled)?;
    let mut report = format!(
        "ok: config valid \u{2014} {} provider(s), {} member(s), {} member group(s)\n  config:    {}\n  providers: {}\n",
        settled.providers.len(),
        settled.member_count(&specs),
        settled.member_sets(&specs),
        path.display(),
        settled.providers_path.display(),
    );
    let skipped = busbar_engine::export::ExportHub::skipped(&images, &settled);
    for line in reach
        .into_iter()
        .chain(settled.advisories(&specs))
        .chain(skipped)
    {
        let _ = writeln!(report, "  {line}");
    }
    let crypto = crypto_line(busbar_crypto::BACKEND, busbar_crypto::supports);
    for line in plugins.iter().chain(&crypto) {
        let _ = writeln!(report, "{line}");
    }
    if !settled.unset.is_empty() {
        let _ = writeln!(
            report,
            "  note: {} env var(s) referenced but unset here \u{2014} required at runtime: {}",
            settled.unset.len(),
            settled.unset.join(", ")
        );
    }
    Ok(report)
}

/// Formats the `--validate` line listing crypto algorithms refused by `backend` in `alg::ALL` order.
/// Returns `None` when the backend accepts every algorithm; `EXTERNAL_PLUGINS` is excluded because
/// it is a plugin policy flag rather than an algorithm.
fn crypto_line(backend: &str, supports: impl Fn(&str) -> bool) -> Option<String> {
    let refused = busbar_crypto::alg::ALL.iter().filter(|a| !supports(a));
    let names = refused.copied().collect::<Vec<_>>().join(", ");
    let tail = "(a configured feature that needs one is refused when it is used)";
    let line = format!("  crypto:    {backend} refuses {names} {tail}");
    (!names.is_empty()).then_some(line)
}

/// Serves until a stop signal, optionally reusing an already-opened store instance.
pub(crate) fn serve_with_store(
    built_in: &[Linked],
    build: crate::Build,
    argv: &Argv,
    preopened: Option<Arc<busbar_engine::store::CoreStore>>,
) -> u8 {
    match boot(built_in, build, argv, preopened) {
        Ok(code) => code,
        Err(refused) => {
            say(&refused.text(BOOT_FATAL));
            1
        }
    }
}

/// Why boot stopped: one refusal, or the config rules' list.
enum Refused {
    One(Refusal),
    Config(Vec<String>),
}

impl_one! {
    /// What is printed of it: the refusal, or the list under `code`.
    impl Refused { fn text(&self, code: u16) -> String { match self { Self::One(refusal) => format!("[error] {refusal}"), Self::Config(items) => listed(code, items) } } }
}

impl From<Refusal> for Refused {
    fn from(refusal: Refusal) -> Self {
        Self::One(refusal)
    }
}

fn config_line(settled: &busbar_config::Settled, images: &[Image]) -> Option<String> {
    if settled.locked() {
        return Some("config is LOCKED (config.locked: true): admin-API config mutations are refused; edit config.yaml and POST /config/reload to change config".into());
    }
    let store = settled.plugins.store.as_deref()?;
    let held = if busbar_host::image::dir::is_ephemeral_store(images, store) {
        "are held by the in-memory Store: live changes last until restart, restart-only changes are refused (BUSBAR-8016)"
    } else {
        "persist to the configured Store (restart durability follows that Store)"
    };
    Some(format!(
        "config is mutable; admin-API changes {held} overlay=configured Store"
    ))
}

fn said_at_start(settled: &busbar_config::Settled, images: &[Image]) {
    if let Some(line) = settled.carve_outs() {
        log("WARN", &line);
    }
    if let Some(line) = config_line(settled, images) {
        log("INFO", &line);
    }
    let extra = busbar_admin::blocked_hosts(&settled.source.0).unwrap_or_default();
    let blocked = busbar_admin::METADATA.len() + extra.len();
    busbar_host::needs::set_blocked_metadata_hosts(extra);
    busbar_host::needs::proxy::set_resolves(settled.outbound.proxy_resolves);
    log(
        "INFO",
        &format!(
            "metadata protection: {blocked} hosts blocked (--print-metadata-blocklist to view)"
        ),
    );
}

fn said_then(settled: &busbar_config::Settled, images: &[Image]) {
    let memory = settled
        .plugins
        .store
        .as_deref()
        .is_some_and(|s| busbar_host::image::dir::is_ephemeral_store(images, s));
    if !settled.plugins.enabled {
        log(
            "INFO",
            "plugins: disabled (plugins.enabled is false; tarballs in the directory are inert)",
        );
    }
    if memory {
        log("WARN", "store: in-memory (ephemeral) - keys, groups' usage, and ledgers reset on restart; configure a durable store plugin for persistence");
    }
    log("INFO", "reliability state (breakers, cooldowns, latency, hard-down) starts fresh on boot and is re-learned from live traffic");
    if settled.admin_listen.is_some() {
        log(
            "INFO",
            "native API surface mounted transport=\"json/v1\" prefix=/api/v1/admin",
        );
    }
}

/// Reads one PEM reference through `resolve`: SecretCustody at boot, [`read_offline`] under `--validate`.
fn read<B: AsRef<[u8]>>(
    what: &str,
    key: &busbar_config::Key,
    resolve: &impl Fn(&busbar_config::Key) -> Result<Option<B>, String>,
) -> Result<(String, busbar_host::tls::Wiped), String> {
    use busbar_config::Key;
    let (module, src, kind) = match key {
        Key::Env(v) => (
            "secret module 'env'".into(),
            format!("env:{}", v.escape_debug()),
            "value",
        ),
        Key::File(p) => (
            "secret module 'file'".into(),
            format!("file:{}", p.display()),
            "file",
        ),
        Key::Module { module, .. } => (
            format!("secret module '{module}'"),
            format!("module:{module}"),
            "value",
        ),
        Key::Text(_) | Key::None => ("the inline value".into(), String::new(), "value"),
    };
    let resolved = resolve(key)
        .map_err(|why| {
            if matches!(key, Key::Env(_) | Key::File(_)) {
                format!("secret {src} cannot resolve: {why}")
            } else {
                why
            }
        })
        .and_then(|opt| {
            let held = opt.ok_or_else(|| "the inline value is empty".to_owned())?;
            let bytes = held.as_ref();
            if bytes.is_empty() && !src.is_empty() {
                return Err(format!("secret {src} resolved to an EMPTY {kind}; a secret must be non-empty (fail-closed)"));
            }
            // Checked in place: the one copy made is the wiped one, on the refusal path too.
            let text = std::str::from_utf8(bytes)
                .map_err(|_| format!("secret {src} is not valid UTF-8 PEM"))?;
            Ok((key.reference(), text.to_owned().into()))
        });
    resolved.map_err(|why| format!("cannot resolve TLS {what} ({module}): {why}"))
}

/// The TLS a listener terminates, from the `tls:` or `admin_tls:` block its slot names (fail closed: material that
/// cannot be read, parsed or paired refuses the boot, naming the listener once). `None`: the slot serves plaintext
/// (the config's `*_insecure_transport` acceptance, judged at load).
fn secured<B: AsRef<[u8]>>(
    settled: &busbar_config::Settled,
    resolve: &impl Fn(&busbar_config::Key) -> Result<Option<B>, String>,
    slot: &str,
    addr: &str,
) -> Result<Option<carriers::Tls>, Refusal> {
    let fail = |why: String| tls_refusal(addr, &why);
    let Some(refs) = settled.tls(slot) else {
        return Ok(None);
    };
    let refs = refs.map_err(fail)?;
    let get = |what: &str, key: &busbar_config::Key| read(what, key, resolve).map_err(fail);
    let (cert, key) = (get("cert", &refs.cert)?, get("key", &refs.key)?);
    let ca = refs
        .client_ca
        .as_ref()
        .map(|k| get("client_ca", k))
        .transpose()?;
    let material = busbar_host::tls::Material {
        cert: (cert.0.as_str(), cert.1.as_str()),
        key: (key.0.as_str(), key.1.as_str()),
        client_ca: ca.as_ref().map(|(src, pem)| (src.as_str(), pem.as_str())),
        optional: refs.optional,
    };
    let config = busbar_host::tls::server(&material).map_err(fail)?;
    Ok(Some(carriers::Tls::new(config, settled.handshake())))
}

fn audit_hook_private_reach(node: &busbar_engine::Node, settled: &busbar_config::Settled) {
    for hook in settled.hooks() {
        for reach in &hook.private_reach {
            log(
                "WARN",
                &format!(
                    "BUSBAR-3165: hooks.{}: private_reach granted for {reach}",
                    hook.name
                ),
            );
            let resource = format!("hook:{}:reach={reach}", hook.name);
            let granted = "config.private_reach_granted";
            node.ledger().admin(granted, &resource, "applied", "system");
        }
    }
}

struct Prepared {
    node: Arc<busbar_engine::Node>,
    admin: Option<Arc<busbar_admin::Admin>>,
    listeners: Vec<Listener>,
    admin_listeners: Vec<Listener>,
    probers: Option<carriers::Running>,
    exports: Arc<busbar_engine::export::ExportHub>,
    notary: Option<carriers::Running>,
    deregister_delay: Option<std::time::Duration>,
    max_line: usize,
    stdio: bool,
    debug: bool,
    workers: usize,
}

impl_one! {
fn boot(
    built_in: &[Linked],
    build: crate::Build,
    argv: &Argv,
    preopened: Option<Arc<busbar_engine::store::CoreStore>>,
) -> Result<u8, Refused> {
    crate::self_test_passed();
    // Run boot preparation on a short-lived thread so boot-only stack/tcache memory reclaims before serve().
    let prepared: Result<Prepared, Refused> = std::thread::scope(|s| {
        let handle = std::thread::Builder::new()
            .name("busbar-boot".into())
            .stack_size(8 << 20)
            .spawn_scoped(s, move || {
                let res = prepare(built_in, build, argv, preopened);
                carriers::flush_all();
                res
            })
            .map_err(|e| Refused::One(boot_fatal(format!("boot thread: {e}"))))?;
        handle
            .join()
            .map_err(|_| Refused::One(boot_fatal("boot thread panicked")))?
    });
    serve(prepared?)
}

fn prepare(
    built_in: &[Linked],
    build: crate::Build,
    argv: &Argv,
    mut preopened: Option<Arc<busbar_engine::store::CoreStore>>,
) -> Result<Prepared, Refused> {
    retired_notices();
    let release = busbar_artifact_verifier::metadata::release::RELEASE;
    // `--log` is in force from here on. Without one, `info` is until the configuration is read, then `log:`.
    let log_flag = argv.log.as_deref().and_then(|raw| log_filter("--log", raw));
    if let Some(level) = log_flag {
        busbar_host::set_console_level(level);
    }
    if argv.config_only {
        log("WARN", OVERLAY_IGNORED);
    }
    let (config_path, mut settled) = settle(argv)?;
    if log_flag.is_none() {
        follow_log(&settled);
    }
    if std::env::var_os("RUST_LOG").is_some_and(|v| !v.is_empty()) {
        log(
            "WARN",
            "RUST_LOG is set and is ignored; use --log or `log:` in config.yaml",
        );
    }
    let mut workers = data_workers(&settled);
    log(
        "INFO",
        &format!(
            "busbar starting version=\"{release}\" crypto_backend=\"{}\" crypto_module=\"{}\" data_workers={workers}",
            busbar_crypto::BACKEND,
            busbar_crypto::module_version()
        ),
    );
    // Boot reads strictly (rc1's EnvSubst::Strict): an unset interpolated variable refuses it.
    if let Some(name) = settled.unset.first() {
        let file = if settled.source.0.contains(name.as_str()) { "config.yaml" } else { "the providers catalog" }; return Err(boot_fatal(format!("{file}: unset environment variable: {name}")).into());
    }
    if !settled.refusals.is_empty() {
        return Err(Refused::Config(settled.refusals));
    }
    let mut images = crate::admit_all(built_in)?;
    said_at_start(&settled, &images);
    // An explicitly empty data chain names no verifier: refused at load, as rc1 refuses it.
    let ops = busbar_host::image::dir::operator_modules(&images);
    let op_refs: Vec<&str> = ops.iter().map(String::as_str).collect();
    let chains = settled.chains_with_operators(&op_refs);
    if chains.data.is_empty() {
        let mut refusals = settled.judge_mint_path(&op_refs);
        if refusals.is_empty() {
            return Err(boot_fatal(busbar_engine::authn::EMPTY_CHAIN).into());
        }
        refusals.push(boot_fatal(busbar_engine::authn::EMPTY_CHAIN).to_string());
        return Err(Refused::Config(refusals));
    }
    fetch_plugins_if_configured(&images, &settled)?;
    // The plugin pre-flight `--validate` runs: a module only a dropped-in plugin supplies, the trust block, the
    // directory's tarballs (rc1 runs it before any image is opened).
    let linked_count = images.len();
    busbar_host::image::dir::preflight(&settled.plugins, &images).map_err(boot_fatal)?;
    if settled.plugins.enabled { load_bootstrap(&mut images, &settled)?; }
    // Open initial Store and resolve any multi-hop Store transitions before reading plugin floors,
    // loading remaining plugins, publishing deployment identity, or running boot-fence checks.
    let (mut client, mut store, mut opening, mut holds) = busbar_engine::store::opening_with(&images, &settled, preopened.take())?;
    let mut disk_boot_source = settled.source.0.clone();
    let (mut live_overlay_providers, mut live_overlay_root) = (None::<String>, None::<String>);
    let (mut expected_overlay_cfg, mut expected_boot_gen, mut active_ov) = (None, None, None);
    let mut hop_guards: Vec<HopGuard> = Vec::new();
    if let Some(cs) = store.as_ref().filter(|_| !argv.config_only) {
        let ld = busbar_admin::load_persisted_config_overlay_raw(cs, &disk_boot_source).map_err(boot_fatal)?;
        (expected_overlay_cfg, expected_boot_gen, active_ov) = (ld.cfg_raw, ld.gen_raw, ld.overlay);
    }
    let (mut seen_stores, mut active_store_src) = (vec![disk_boot_source.clone()], disk_boot_source.clone());
    for hop in 0..=4u8 {
        let Some(ref ov) = active_ov else { break; };
        if busbar_config::load::same_section(&active_store_src, &ov.0, "store") { break; }
        if seen_stores.iter().any(|s| busbar_config::load::same_section(s, &ov.0, "store")) {
            return Err(boot_fatal("config overlay store transition cycle detected; update config.yaml `store:` to the target store or boot with --config-only").into());
        }
        if hop == 4 { return Err(boot_fatal("config overlay exceeded maximum store transition hops; update config.yaml `store:` to the target store").into()); }
        if let Some(prev_s) = store.as_ref() {
            hop_guards.push((Arc::clone(prev_s), expected_overlay_cfg.clone(), expected_boot_gen.clone()));
        }
        let next_src = ov.0.clone();
        let store_cand = busbar_config::load::read_with(&next_src, "", settled.providers_path.clone()).map_err(|r| Refused::Config(vec![r.to_string()]))?;
        if settled.plugins.enabled { let mut pin = busbar_host::image::dir::LoadFloors { require_fetch_pin: true, ..Default::default() }; if busbar_host::image::dir::needs_store_image(&store_cand.plugins, &images) { pin.kind_only = Some("store"); load_into(&mut images, &pin, &settled.plugins)?; }; if busbar_engine::store::needs_secret_bootstrap(&images, &store_cand) { pin.kind_only = Some("secret"); load_into(&mut images, &pin, &settled.plugins)?; } }
        (client, store, opening, holds) = busbar_engine::store::opening_with(&images, &store_cand, None)?;
        seen_stores.push(next_src.clone());
        active_store_src = next_src;
        (expected_overlay_cfg, expected_boot_gen) = (None, None);
        if let Some(ref ns) = store {
            let nl = busbar_admin::load_persisted_config_overlay_raw(ns, &disk_boot_source).map_err(boot_fatal)?;
            (expected_overlay_cfg, expected_boot_gen) = (nl.cfg_raw, nl.gen_raw);
            if let Some(next_ov) = nl.overlay { active_ov = Some(next_ov); }
        }
    }
    drop((seen_stores, active_store_src));
    if settled.plugins.enabled {
        let floors = match store.as_ref() {
            Some(core_store) => read_plugin_floors(core_store).map_err(boot_fatal)?,
            None => busbar_host::image::dir::LoadFloors::default(),
        };
        load_into(&mut images, &floors, &settled.plugins)?;
        busbar_engine::transition::verify_release_pins(&images)?;
    }
    if argv.stdio {
        if let Some(refusal) = busbar_engine::snapshot::stdio_refusal(&images, &settled) {
            return Err(refusal.into());
        }
    }
    let (planes, words) = declared(&images);
    let specs: Vec<busbar_config::Plane> = planes.iter().map(|(_, plane)| plane.clone()).collect();
    for line in settled.advisories(&specs) { log("WARN", &line); }
    for line in settled.listener_notes() { log("WARN", &line); }
    said_then(&settled, &images);
    let mut refusals = judge_config(&images, &settled, &specs, &words);
    refusals.extend(busbar_admin::issuer::judge(&settled));
    if !refusals.is_empty() { return Err(Refused::Config(refusals)); }
    let booted_from_overlay = active_ov.is_some();
    let overlay_supplied_prov = active_ov.as_ref().is_some_and(|ov| ov.1.is_some());
    let disk_boot_prov = settled.providers_source.0.clone();
    if let Some((overlay_text, overlay_providers, overlay_root)) = active_ov {
        let (overlay_text, overlay_providers) = match expected_overlay_cfg.as_deref() {
            Some(raw) => busbar_admin::compose_boot(raw, &disk_boot_source, &disk_boot_prov)
                .map_err(boot_fatal)?,
            None => (overlay_text, overlay_providers),
        };
        let catalog = overlay_providers.unwrap_or_else(|| settled.providers_source.0.clone());
        let overlaid = busbar_config::load::read_with(&overlay_text, &catalog, settled.providers_path.clone()).map_err(|r| Refused::Config(vec![r.to_string()]))?;
        let mut o_refusals = overlaid.refusals.clone();
        if !busbar_config::load::document(&overlaid.source.0).is_ok_and(|d| busbar_config::load::DocExt::u64_of(&d, "config_version") == Some(1)) { o_refusals.push("config overlay: missing required `config_version: 1`".into()); }
        o_refusals.extend(overlaid.unset.iter().map(|u| format!("config overlay: unset environment variable: {u}")));
        o_refusals.extend(judge_config(&images, &overlaid, &specs, &words));
        o_refusals.extend(busbar_admin::issuer::judge(&overlaid));
        if !o_refusals.is_empty() { return Err(Refused::Config(o_refusals)); }
        let extra = busbar_admin::blocked_hosts(&overlaid.source.0).ok_or_else(|| boot_fatal("config overlay: invalid document while parsing security.blocked_metadata_hosts"))?;
        busbar_host::needs::set_blocked_metadata_hosts(extra);
        // Read from the file before the overlay was: the overlay's values are the ones in force.
        let new_log = overlaid.log() != settled.log();
        busbar_host::needs::proxy::set_resolves(overlaid.outbound.proxy_resolves);
        (live_overlay_providers, live_overlay_root, settled) = (Some(catalog), overlay_root, overlaid);
        if let Some(cs) = store.clone() { (client, store, opening, holds) = busbar_engine::store::opening_with(&images, &settled, Some(cs))?; }
        if log_flag.is_none() && new_log { follow_log(&settled); }
        let stated = std::mem::replace(&mut workers, data_workers(&settled));
        if stated != workers { log("INFO", &format!("config overlay: data_workers={workers}")); }
    }
    let debug = busbar_host::console_shows(DEBUG);
    // Said of the exporters this node serves, an overlay's too.
    for line in busbar_engine::export::ExportHub::skipped(&images, &settled) { log("WARN", &line); }
    // Said of the chain this node serves: an overlay may have opened the file's chain, or closed it.
    if settled_chains(&images, &settled).data.contains(&busbar_config::Member::Anonymous) {
        say("[error] BUSBAR-8014: OPEN RELAY: `auth: { chain: [anonymous] }` serves callers that present no credential");
    }
    let pending_dep_id = publish_deployment_id(store.as_ref(), hop_guards.is_empty())?;
    let (mut pending_hw, mut pending_kf) = (Vec::new(), None);
    if let Some(ref core_store) = store {
        busbar_engine::transition::check_boot_fence(core_store).map_err(boot_fatal)?;
        (pending_hw, pending_kf) = check_first_party_high_water(core_store, &images, hop_guards.is_empty()).map_err(boot_fatal)?;
    }
    // Open `KindCode::Secret` custody (`secret-env`, `secret-file`, and operator `secrets:` instances).
    let custody = Arc::new(busbar_engine::secrets::SecretCustody::open(&images, &settled, &opening)?);
    if let Some(ref cs) = store { if matches!(settled.signing_key(), Some(busbar_config::Key::Module { .. })) { let k = busbar_engine::store::at_rest_key_with(&settled, Some(custody.as_ref())); opening = opening.recording(Some(Arc::new(busbar_engine::store::PluginRecords::new(Arc::clone(cs), k.as_deref())) as Arc<dyn busbar_host::needs::Records>)); } }
    let exports = Arc::new(busbar_engine::export::ExportHub::open(&images, &settled, &opening, Some(custody.as_ref()))?);
    // Every opened plane serves its own routes; one other than the first that refuses its block refuses boot.
    let mut opened_planes = open_planes(&planes, &settled, &opening, &custody).into_iter();
    let first = opened_planes.next();
    let (mut held, mut refused) = (Vec::new(), Vec::new());
    for (n, open) in opened_planes { match open { Ok(plane) => held.push((n, plane)), Err(line) => refused.push(line) } }
    if !refused.is_empty() { return Err(Refused::Config(refused)); }
    // The key-token signing secret (`auth.signing_key`), read before any listener is bound.
    let signer = busbar_engine::tokens::Signer::configured_with(&settled, Some(custody.as_ref())).map_err(boot_fatal)?;
    // Authenticate (step 4): the data and admin chains, opened over the linked auth images before any listener is bound.
    let (data_chain, admin_chain, said) = open_chains(&images, &settled, &opening, &custody)?;
    for line in &said { log("WARN", line); }
    let wants_upgrades = first
        .as_ref()
        .is_some_and(|(_, r)| r.as_ref().is_ok_and(|p| p.has_upgrade_routes()))
        || held.iter().any(|(_, p)| p.has_upgrade_routes());
    let upgrade_transports: Vec<(String, Arc<Transport>)> = if wants_upgrades {
        images
            .iter()
            .flat_map(|img| {
                let words = Transport::upgrade_words(img);
                let first = words.first()?;
                let tried = Transport::open_with(img, first, transport_limits(&settled).as_bytes())
                    .inspect_err(|why| log("WARN", &unopened(&img.alias, why)));
                let tr = Arc::new(tried.ok()?);
                Some(
                    words
                        .into_iter()
                        .map(move |w| (w, Arc::clone(&tr)))
                        .collect::<Vec<_>>(),
                )
            })
            .flatten()
            .collect()
    } else {
        Vec::new()
    };
    // One instance per supplying image, shared by every listener it serves and by the upstream dials.
    let mut opened: Vec<(std::borrow::Cow<'static, str>, Arc<Transport>)> = vec![client];
    let (mut listeners, mut admin_listeners) = (Vec::new(), Vec::new());
    if !argv.stdio {
        let share = settled.listeners().count();
        for (slot, addr) in settled.listeners() {
            let image = carriers::supplier(&images, slot)?;
            let resolve = |key: &busbar_config::Key| custody.resolve_key_sync(key);
            let tls = secured(&settled, &resolve, slot, addr)?;
            let transport = match opened
                .iter()
                .find(|(alias, _)| alias.as_ref() == image.alias.as_ref())
            {
                Some((_, transport)) => Arc::clone(transport),
                None => {
                    let transport = Arc::new(Transport::open_with(image, slot, transport_limits(&settled).as_bytes())?);
                    opened.push((image.alias.clone(), Arc::clone(&transport)));
                    transport
                }
            };
            // The admin listener is the operator's, off the data path: one socket, one worker.
            let admin = slot == ADMIN_SLOT;
            let count = if admin { 1 } else { workers };
            let listener = carriers::bind(addr, transport, count, tls)?
                .with_gate_share(share)
                .with_security_headers(settled.security_headers.clone())
                .with_read_timeout(settled.request_body_read_timeout())
                .with_write_timeout(settled.upstream_request_timeout());
            if admin {
                admin_listeners.push(listener);
            } else {
                listeners.push(
                    listener
                        .with_max_body(settled.max_request_body().unwrap_or(carriers::BODY_MAX))
                        .with_body_budget_reserve(carriers::BODY_BUDGET_ADMIN_RESERVE)
                        .with_upgrades(upgrade_transports.clone()),
                );
            }
        }
    }
    let servings = match (first, opened.first()) {
        (Some((n, Ok(plane))), Some((_, transport))) => {
            let opened = std::iter::once((n, plane)).chain(held).collect();
            servings(
                &images,
                &planes,
                &settled,
                opened,
                transport,
                store.as_ref(),
                &opening,
                Some(custody.as_ref()),
            )
        }
        (Some((_, Err(line))), Some(_)) => Err(line),
        _ => Ok(Vec::new()),
    };
    let servings = servings.map_err(|line| Refused::Config(vec![line]))?;
    log(
        "INFO",
        &format!("MIN-3 boot: {} planes served through ports", servings.len()),
    );
    if let Some(legacy) = servings.iter().find(|s| s.snapshot.legacy) {
        let member_noun = planes
            .iter()
            .find(|(_, spec)| spec.term == legacy.snapshot.term)
            .and_then(|(_, spec)| spec.members.first())
            .and_then(|path| path.strip_suffix("/*"))
            .and_then(|path| path.rsplit('/').next())
            .filter(|name| !name.is_empty())
            .unwrap_or("members");
        log(
            "INFO",
            &format!(
                "busbar: {} {}, {} {}",
                legacy.snapshot.members.len(),
                member_noun,
                legacy.snapshot.sets.len(),
                legacy.snapshot.term
            ),
        );
    }
    let node = busbar_engine::Node::new(servings);
    busbar_host::kinds::Plane::set_out_cap(settled.max_request_body());
    let node = node
        .signing_by(signer)
        .authenticating(data_chain)
        .timed(settled.server_timing)
        .route_headers(settled.route_headers)
        .granting(&settled.bindings())
        .capping(settled.max_inbound())
        .body_capping(settled.max_request_body())
        .upstream_timeout(settled.upstream_request_timeout())
        .metering(&settled)
        .storing(store.clone())
        .holding(holds);
    node.admit_trust()?;
    busbar_engine::authn::UNKNOWN_KEY_REFRESH_S.store(
        settled.unknown_key_refresh_s(),
        std::sync::atomic::Ordering::Relaxed,
    );
    let node = Arc::new(node);
    let stable = busbar_engine::audit::stable_identity(settled.node_id().as_deref())
        .map_err(boot_fatal)?;
    node.ledger().set_chain_name(&stable);
    node.set_stable_id(stable);
    if let Some(ref core_store) = store {
        node.keys().attach_store(Arc::clone(core_store)).map_err(boot_fatal)?;
        spawn_key_sync(&node);
        node.ledger().attach_journal_store(Arc::clone(core_store)).map_err(boot_fatal)?;
    }
    node.remint(settled.minting());
    node.ledger().set_audit_sink(exports.audit_sender());
    node.ledger().set_exports(Some(Arc::clone(&exports)));
    let ledger = Arc::downgrade(&node);
    exports.replay_audit(Box::new(move |seq| {
        ledger.upgrade()?.ledger().audit_event(seq)
    }));
    // A refused private-reach check of a later open (BUSBAR-3164): one rejected row per instance per minute (rc1).
    let ledger = Arc::downgrade(&node);
    opening.auditing(Box::new(move |instance, module| {
        if let Some(node) = ledger.upgrade() {
            // rc1's `private_reach_refused_row`: the names escaped as rc1 escapes them; the row's text is JSON-quoted.
            let instance = instance.escape_debug().to_string();
            let message = format!(
                "BUSBAR-3164: module={} declares a private-reach endpoint no operator-written endpoint setting names",
                module.escape_debug()
            );
            node.ledger().admin_typed(&busbar_engine::audit::AdminRow {
                action: "plugin.private_reach_refused",
                resource: &format!("plugin:{instance}"),
                outcome: "rejected",
                actor: "busbar",
                kind: Some("plugin"),
                instance: Some(&instance),
                severity: Some("warning"),
                message: &message,
                ..busbar_engine::audit::AdminRow::default()
            });
        }
    }));
    let dials = Arc::downgrade(&node);
    busbar_host::needs::audit_dials(Box::new(move |host, reason, held| {
        let resource = format!("dest:{host}:{reason}:suppressed={held}");
        log("WARN", &format!("BUSBAR-5051: dial refused: {resource:?}"));
        let Some(node) = dials.upgrade() else { return };
        node.ledger()
            .admin("egress.dial_refused", &resource, "rejected", "system");
    }));
    if let Some(posture) = busbar_host::needs::proxy::posture() {
        log("INFO", &format!("BUSBAR-3149: outbound connections go through a proxy: {posture}"));
        node.ledger().admin("config.egress_proxy", &posture, "applied", "system");
    }
    // Verify external disk stability before store settings write-back.
    if (!booted_from_overlay || !overlay_supplied_prov) && !argv.config_only && config_path.is_file() {
        let unchanged = busbar_config::load_as(&config_path, argv.providers.as_deref()).is_ok_and(|re| (booted_from_overlay || re.source.0 == disk_boot_source) && re.providers_source.0 == settled.providers_source.0);
        if !unchanged { return Err(boot_fatal("config.yaml or providers.yaml changed on disk during boot; retry").into()); }
    }
    let mut wrote_store: Option<String> = None;
    let same_store_anchor = hop_guards.is_empty() && (!booted_from_overlay || busbar_config::load::same_section(&disk_boot_source, &settled.source.0, "store"));
    if !argv.config_only && same_store_anchor { if let Some(bag) = store.as_ref().and_then(|s| s.store().settled_config()) { use busbar_config::stamp::WriteBack; match busbar_config::stamp::write_back_store_settings(&config_path, bag, Some(disk_boot_source.as_str()))? { WriteBack::Written(text) => wrote_store = Some(text), WriteBack::Skipped(why) => log("WARN", &format!("the settings the store settled were not written to {}: {why}", config_path.display())), WriteBack::Unchanged => {} } } }
    if let Some(written) = wrote_store {
        let post = busbar_config::load_as(&config_path, argv.providers.as_deref()).map_err(|r| boot_fatal(format!("config.yaml unreadable after store write-back: {r}")))?;
        if post.providers_source.0 != disk_boot_prov || std::fs::read_to_string(&config_path).ok().as_ref() != Some(&written) {
            return Err(boot_fatal("config.yaml or providers catalog changed concurrently during store write-back; retry").into());
        }
        disk_boot_source.clone_from(&post.source.0);
        if !booted_from_overlay { settled.adopt_source(&post); }
        if !overlay_supplied_prov {
            if booted_from_overlay { live_overlay_providers = Some(post.providers_source.0.clone()); }
            settled.providers_source = post.providers_source;
            settled.providers_path = post.providers_path;
        }
    }
    // A listener served in the clear under its written acceptance: one ERROR banner and one audit row each.
    let accepted = "config.insecure_transport_accepted";
    for (banner, resource) in settled.plaintext_accepted() {
        log("ERROR", &banner);
        node.ledger()
            .admin(accepted, &resource, "applied", "system");
    }
    // Each provider entry stating its own `insecure_transport` plaintext acceptance: one audit row at boot.
    for provider in settled.providers.iter().filter(|p| p.accepts_plaintext) {
        let resource = format!("provider:{}:accept=plaintext", provider.name);
        node.ledger()
            .admin(accepted, &resource, "applied", "system");
    }
    audit_hook_private_reach(&node, &settled);
    // BUSBAR-6022 (`plugins.trust.fips_strict: false`): one degraded row per loaded plugin a FIPS backend does not verify.
    let fips = "plugin.fips.non_compliant";
    for (name, status) in busbar_host::image::non_fips() {
        let resource = format!("plugin:{name}:{status}");
        node.ledger().admin(fips, &resource, "degraded", "host");
    }
    // The images outlive boot: an apply or reload opens the next generation's planes from them.
    let images = Arc::new(images);
    // The health probers: one per member whose provider entry asks for active probing, off the data path.
    let needs_probes = store.is_some()
        || !admin_listeners.is_empty()
        || node.has_refreshable_auth()
        || node.servings().iter().any(|s| {
            s.snapshot.tick_s > 0
                || s.trust.has_entries()
                || s.snapshot.members.iter().any(|m| m.probe.is_some())
        });
    let probers = if needs_probes {
        Some(busbar_engine::probe::start(&node)?)
    } else {
        None
    };
    // The audit notary: this boot's keys bound, the chain stamped every `audit.seal_every` ms, off the data path.
    let at_rest_key = settled
        .signing_key()
        .map(|k| busbar_engine::tokens::at_rest_signing_key(&k, &custody))
        .transpose()
        .map_err(boot_fatal)?;
    // Re-verify Store transition source revisions and disk config stability before advancing boot generation.
    verify_hop_guards(&hop_guards, &disk_boot_source)?;
    if (!booted_from_overlay || !overlay_supplied_prov) && !argv.config_only && config_path.is_file() {
        let re = busbar_config::load_as(&config_path, argv.providers.as_deref()).map_err(|r| boot_fatal(format!("config.yaml changed during boot: {r}")))?;
        if (!booted_from_overlay && re.source.0 != disk_boot_source) || re.providers_source.0 != settled.providers_source.0 { return Err(boot_fatal("config.yaml or providers.yaml changed on disk during boot; retry").into()); }
    }
    let mut staged_tx = if !hop_guards.is_empty() { store.as_ref().map(|s| busbar_admin::begin_store_transition(s, node.ledger().node_num())).transpose().map_err(boot_fatal)? } else { None };
    let cleanup_boot = |store: &Option<Arc<busbar_engine::store::CoreStore>>, claim: &mut Option<String>, tx: &Option<busbar_admin::TransitionState>| {
        if let (Some(s), Some(tx)) = (store.as_ref(), tx.as_ref()) { if let Err(aw) = busbar_admin::abort_store_transition(s, tx) { log("ERROR", &format!("failed to abort store transition: {aw}")); } }
        if let (Some(s), Some(tok)) = (store.as_ref(), claim.take()) { busbar_admin::release_boot_claim(s, &tok); }
    };
    // Build the issuer after `begin_store_transition` acquires the destination transition fence.
    let door = match busbar_admin::issuer::build_with(&settled, &node, debug, Some(custody.as_ref())) { Ok(d) => d, Err(why) => { let mut no_claim = None; cleanup_boot(&store, &mut no_claim, &staged_tx); return Err(Refused::Config(vec![why])); } };
    let issuer = door.clone();
    node.set_door(busbar_admin::issuer::door(door));
    let tx_guard = staged_tx.as_ref().map(|tx| tx.payload.clone());
    let has_peers = store.as_ref().is_some_and(|s| busbar_engine::audit::has_live_peers_sync(s).unwrap_or(true));
    let allow_digest_replace = if !hop_guards.is_empty() && expected_overlay_cfg.is_none() { expected_boot_gen.is_none() && !has_peers } else { expected_boot_gen.is_none() || !has_peers };
    let eff_prov = live_overlay_providers.as_deref().unwrap_or(settled.providers_source.0.as_str());
    let (root_for_verify, admin_overlay_root) = if admin_listeners.is_empty() { (live_overlay_root, None) } else { (live_overlay_root.clone(), live_overlay_root) };
    let root_str = root_for_verify.as_deref().unwrap_or("{}");
    let mut boot_reg: busbar_admin::BootRegistration = (None, None);
    let admin_res: Result<Option<Arc<busbar_admin::Admin>>, busbar_host::errors::Refusal> = if admin_listeners.is_empty() {
        drop(disk_boot_prov);
        if node.store().is_some() {
            let guard = (!argv.config_only).then_some((expected_overlay_cfg.as_deref(), expected_boot_gen.as_deref()));
            busbar_admin::recover_groups_with(&node, &settled.source.0, eff_prov, root_str, guard, tx_guard.as_deref(), allow_digest_replace, argv.config_only).map_err(boot_fatal).map(|reg| { boot_reg = reg; None })
        } else { Ok(None) }
    } else {
        let boot_ctx = (!argv.config_only).then_some(busbar_admin::BootOverlayContext { disk_boot_source: disk_boot_source.clone(), disk_boot_providers: Some(disk_boot_prov), effective_providers: Some(eff_prov.to_owned()), root_settings_json: admin_overlay_root, expected_overlay_cfg, expected_boot_gen, transition_guard: tx_guard, allow_digest_replace });
        busbar_admin::Admin::try_new_boot(Arc::clone(&node), admin_chain, &settled, release, argv.config_only, boot_ctx).map_err(boot_fatal).map(|a| {
            boot_reg = a.take_boot_registration();
            let admin = a.with_images(&images).with_retired_header(build.retired_header).with_custody(Arc::clone(&custody)).issuing(issuer).exporting(Arc::clone(&exports)).reloading(config_path, argv.providers.clone());
            let admin = match opened.first() {
                Some((_, transport)) => {
                    let (transport, images, store, opening) = (Arc::clone(transport), Arc::clone(&images), store.clone(), opening.clone());
                    admin.rebuilding(move |settled| { rebuild(&images, settled, &transport, store.as_ref(), &opening) })
                }
                None => admin,
            };
            // What a generation sets process-wide or audits as applied: only once it is in force.
            let (live_node, live_images) = (Arc::clone(&node), Arc::clone(&images));
            let admin = admin.published(move |settled| {
                busbar_engine::authn::UNKNOWN_KEY_REFRESH_S.store(settled.unknown_key_refresh_s(), std::sync::atomic::Ordering::Relaxed);
                if log_flag.is_none() { follow_log(settled); } for line in busbar_engine::export::ExportHub::skipped(&live_images, settled) { log("WARN", &line); }
                audit_hook_private_reach(&live_node, settled);
            });
            let (val_images, boot_plugins, val_store) = (Arc::clone(&images), settled.plugins.clone(), store.clone());
            let admin = admin.validating(move |cand| {
                let mut errs = cand.refusals.clone();
                errs.extend(cand.unset.iter().map(|u| format!("config.yaml: unset environment variable: {u}")));
                let linked_only = &val_images[..linked_count];
                // Dry-run validation never opens candidate native plugins and shares boot's pre-dlopen checks.
                let preflight_ok = match busbar_host::image::dir::preflight(&cand.plugins, linked_only) { Ok(_) => true, Err(why) => { errs.push(why); false } };
                if preflight_ok && cand.plugins.enabled {
                    let floors = match val_store.as_ref() { Some(s) => match read_plugin_floors(s) { Ok(f) => Some(f), Err(why) => { errs.push(why); None } }, None => Some(busbar_host::image::dir::LoadFloors::default()) };
                    if let Some(mut fl) = floors {
                        fl.require_fetch_pin = val_store.is_none() && busbar_host::image::dir::needs_store_image(&cand.plugins, linked_only);
                        match busbar_host::image::dir::check_ready(&cand.plugins, linked_only, &fl) {
                            Ok(mans) => {
                                // With the plugins boot loaded, only an archive this node lacks and the candidate names is in question.
                                let (same, p) = (cand.plugins.loads_as(&boot_plugins), &cand.plugins); let unverified: Vec<String> = mans.iter().filter(|m| !val_images.iter().any(|i| !i.bundled && i.name == m.name && (same || i.version == m.version)) && (!same || p.store.iter().chain(&p.chain).chain(p.identity.iter().map(|(_, w)| w)).any(|w| m.answers_to(w)))).map(|m| format!("{}@{}", m.name, m.version)).collect();
                                if !unverified.is_empty() { errs.push(format!("plugins: dry-run verified manifests/signatures/floors but cannot execute native FFI describe/release-pin checks for candidate plugins [{}]; restart to admit", unverified.join(", "))); }
                            }
                            Err(r) => errs.push(r.to_string()),
                        }
                        if cand.plugins.loads_as(&boot_plugins) { if let Err(r) = busbar_engine::transition::verify_release_pins(&val_images) { errs.push(r.to_string()); } }
                    }
                }
                let active_imgs: &[Image] = if cand.plugins.enabled && cand.plugins.loads_as(&boot_plugins) { &val_images[..] } else { linked_only };
                let (val_planes, val_words) = declared(active_imgs);
                let val_specs: Vec<busbar_config::Plane> = val_planes.iter().map(|(_, p)| p.clone()).collect();
                errs.extend(judge_config(active_imgs, cand, &val_specs, &val_words));
                errs.extend(busbar_admin::issuer::judge(cand));
                errs.extend(busbar_engine::snapshot::judge_styled(active_imgs, cand));
                errs.extend(check_subsystems(active_imgs, !cand.plugins.enabled || cand.plugins.loads_as(&boot_plugins), &val_planes, cand).0);
                if let Err(r) = busbar_engine::Snapshot::check(cand) { errs.push(r.to_string()); }
                errs
            });
            let admin = Arc::new(admin);
            node.grouping(&admin);
            Some(admin)
        })
    };
    let (mut boot_claim, staged_bytes) = boot_reg;
    let staged_dig = staged_bytes.as_ref().map(|sb| sb.1.clone());
    if let Some(ref mut tx) = staged_tx { tx.record_staged(staged_bytes); }
    let admin = match admin_res { Ok(a) => a, Err(e) => { cleanup_boot(&store, &mut boot_claim, &staged_tx); return Err(e.into()); } };
    // Verify source guards and staged digest before notary; keep transition fence and boot claim held through commit.
    if let Err(e) = verify_hop_guards(&hop_guards, &disk_boot_source) { cleanup_boot(&store, &mut boot_claim, &staged_tx); return Err(e.into()); }
    let local_boot_dig = (!argv.config_only).then(|| busbar_admin::config_identity(&settled.source.0, eff_prov, root_str));
    let foreign_digest = local_boot_dig.as_deref().is_some_and(|want| staged_dig.as_deref().is_some_and(|d| d != want.as_bytes()));
    if !argv.config_only && !foreign_digest { if let Some(s) = store.as_ref() { if let Err(e) = busbar_admin::verify_boot_digest(s, &settled.source.0, eff_prov, root_str) { cleanup_boot(&store, &mut boot_claim, &staged_tx); return Err(boot_fatal(e).into()); } } }
    let headless_records = admin_listeners.is_empty() && (store.is_none() || busbar_host::image::dir::is_ephemeral_store(&images, &settled.store().0)) && !exports.has_any();
    let skip_notary = headless_records && !node.ledger().has_groups() && !node.ledger().has_cards() && staged_tx.is_none();
    if headless_records { node.ledger().set_records_discard(true); }
    if skip_notary { node.ledger().set_audit_headless(true); }
    let notary = if skip_notary { None } else { match busbar_engine::audit::Ledger::notarize(&node, settled.seal_every(), at_rest_key) { Ok(n) => Some(n), Err(e) => { cleanup_boot(&store, &mut boot_claim, &staged_tx); return Err(e.into()); } } };
    let want_boot_dig = (!foreign_digest).then_some(local_boot_dig).flatten();
    drop((disk_boot_source, root_for_verify, live_overlay_providers, hop_guards));
    if let (Some(s), Some(tx)) = (store.as_ref(), staged_tx.as_ref()) {
        if let Err(e) = busbar_admin::commit_store_transition(s, tx, pending_dep_id, &pending_hw, pending_kf, want_boot_dig.as_deref()) {
            if let Some(n) = notary { n.stop(); } cleanup_boot(&store, &mut boot_claim, &staged_tx); return Err(boot_fatal(e).into());
        }
    }
    if let (Some(s), Some(tok)) = (store.as_ref(), boot_claim.take()) { busbar_admin::release_boot_claim(s, &tok); }
    let (deregister_delay, max_line) = (settled.deregister_delay(), settled.max_request_body().unwrap_or(32 * 1024 * 1024));
    drop(settled);
    Ok(Prepared { node, admin, listeners, admin_listeners, probers, exports, notary, deregister_delay, max_line, stdio: argv.stdio, debug, workers })
}
}

fn serve(prepared: Prepared) -> Result<u8, Refused> {
    let Prepared {
        node,
        admin,
        listeners,
        admin_listeners,
        probers,
        exports,
        notary,
        deregister_delay,
        max_line,
        stdio,
        debug,
        workers,
    } = prepared;
    let (mut running, mut admin_running) = (None, None);
    let mut exit_code = if stdio {
        busbar_engine::lines::serve_stdio(Arc::clone(&node), max_line)?
    } else {
        carriers::until_signal(|| {
            if debug {
                log(
                    "DEBUG",
                    &format!(
                        "thread-per-core data plane: one accept thread feeds every worker (admin + background \
                         tasks stay on the control runtime) runtimes={workers}"
                    ),
                );
                for l in &listeners {
                    let line = format!(
                        "data door listening through the connector listen={}",
                        l.addr()
                    );
                    for _ in 0..workers {
                        log("DEBUG", &line);
                    }
                }
                for l in &admin_listeners {
                    let addr = l.addr();
                    log(
                        "DEBUG",
                        &format!("admin listening through the connector listen={addr}"),
                    );
                }
            }
            let addrs: Vec<_> = listeners
                .iter()
                .chain(&admin_listeners)
                .map(Listener::addr)
                .collect();
            if let Some(admin) = admin {
                admin_running = Some(carriers::serve_named(
                    admin_listeners,
                    admin,
                    "busbar-admin",
                )?);
            }
            running = Some(busbar_engine::pipeline::serve_node(
                listeners,
                Arc::clone(&node),
            )?);
            if cfg!(target_os = "linux") && carriers::release_boot_pages() == 0 {
                log("WARN", "post-boot page release advised 0 bytes");
            }
            for addr in addrs {
                log("INFO", &format!("busbar listening listen={addr}"));
            }
            Ok(())
        })?;
        0
    };
    log("INFO", "shutdown signal received");
    log("INFO", "shutdown drain: phase=requests");
    node.stop();
    // A `--stdio` run has no listener a balancer must stop using first.
    if let Some(delay) = deregister_delay.filter(|_| !stdio) {
        carriers::pause(delay);
    }
    let accepting = [&mut running, &mut admin_running].into_iter().flatten();
    accepting.for_each(|r| r.stop_accepting());
    // Held media calls run on the workers with no connection open: they end and are sealed before the workers stop.
    busbar_engine::rendezvous::drain_held();
    let serving = [running, admin_running].into_iter().flatten();
    serving.for_each(|r| r.stop());
    log("INFO", "shutdown drain: phase=money");
    if let Some(p) = probers {
        p.stop();
    }
    // The last pass of the destination_unverified sweep: every count held back is written.
    node.sweep_unverified(true);
    // The data plane drained: every line it linked is vouched for by the final page before the notary stops.
    if let Err(why) = node.ledger().drain_journal() {
        exit_code = drain_status(&why, node.ledger().money_unavailable());
        let line = format!("BUSBAR-9019: shutdown drain incomplete (exit {exit_code}): {why}");
        log("ERROR", &line);
    }
    node.ledger().set_audit_sink(None);
    node.ledger().set_exports(None);
    exports.drain();
    if let Some(n) = notary {
        n.stop();
    }
    log("INFO", "shutdown drain: phase=retire");
    log("INFO", "busbar stopped");
    Ok(exit_code)
}

fn parse_deployment_id(raw: &[u8]) -> Result<[u8; 16], Refusal> {
    <[u8; 16]>::try_from(raw)
        .ok()
        .filter(|b| *b != [0u8; 16])
        .ok_or_else(|| Refusal::new(BOOT_FATAL, "deployment id: corrupt stored value"))
}

fn resolve_deployment_id_with<G, C>(get: G, cas: C) -> Result<[u8; 16], Refusal>
where
    G: Fn() -> Result<Option<Vec<u8>>, String>,
    C: Fn(&[u8; 16]) -> Result<bool, String>,
{
    let map_err =
        |op: &str, why: String| Refusal::new(BOOT_FATAL, format!("deployment id: {op}: {why}"));
    if let Some(raw) = get().map_err(|why| map_err("store read failed", why))? {
        return parse_deployment_id(&raw);
    }
    let mut gen = busbar_crypto::random::<16>()
        .map_err(|why| map_err("random generator failed", why.to_string()))?;
    if gen == [0u8; 16] {
        gen[0] = 1;
    }
    if cas(&gen).map_err(|why| map_err("store write failed", why))? {
        return Ok(gen);
    }
    let raw = get()
        .map_err(|why| map_err("store re-read failed", why))?
        .ok_or_else(|| Refusal::new(BOOT_FATAL, "deployment id: CAS raced without winner"))?;
    parse_deployment_id(&raw)
}

impl_one! {
/// Publishes the process-wide 16-byte deployment identity once at boot (deferred during Store transitions).
fn publish_deployment_id(store: Option<&Arc<busbar_engine::store::CoreStore>>, persist: bool) -> Result<Option<[u8; 16]>, Refusal> {
    static ONCE: std::sync::Once = std::sync::Once::new();
    let (bytes, pending) = match store {
        Some(s) if persist => (resolve_deployment_id_with(
            || busbar_engine::store::host_get_sync(s, "busbar.deployment.v1", "id", b"id"),
            |gen| busbar_engine::store::host_cas_batch_sync(s, &[("busbar.deployment.v1", "id", b"id", None, gen)]),
        )?, None),
        Some(s) => match busbar_engine::store::host_get_sync(s, "busbar.deployment.v1", "id", b"id").map_err(|w| Refusal::new(BOOT_FATAL, format!("deployment id: store read failed: {w}")))? {
            Some(raw) => (parse_deployment_id(&raw)?, None),
            None => { let id = resolve_deployment_id_with(|| Ok(None), |_| Ok(true))?; (id, Some(id)) }
        },
        None => (resolve_deployment_id_with(|| Ok(None), |_| Ok(true))?, None),
    };
    ONCE.call_once(|| busbar_host::set_deployment(bytes));
    Ok(pending)
}
/// Reads persisted plugin high-water marks and the release-keys rollback floor from `store`.
fn read_plugin_floors(store: &Arc<busbar_engine::store::CoreStore>) -> Result<busbar_host::image::dir::LoadFloors, String> { use busbar_engine::store as es; let high_water = es::host_scan_fold_sync(store, "plugins", "high_water", std::collections::BTreeMap::new(), |m, k, v| { let n = String::from_utf8(k.to_vec()).map_err(|_| "corrupt high-water name".to_owned())?; let ver = String::from_utf8(v.to_vec()).map_err(|_| format!("corrupt high-water version for `{n}`"))?; m.insert(n, ver); Ok(()) })?; let release_keys_floor = es::host_get_sync(store, "plugins", "keys_floor", b"release")?.map(|b| std::str::from_utf8(&b).ok().and_then(|s| s.trim().parse::<u64>().ok()).ok_or_else(|| "corrupt release-keys floor record".to_owned())).transpose()?.unwrap_or(0); Ok(busbar_host::image::dir::LoadFloors { high_water, release_keys_floor, ..Default::default() }) }
/// Persists and enforces anti-downgrade high-water marks (first- and third-party trusted plugins) and the release-keys rollback floor.
fn check_first_party_high_water(store: &Arc<busbar_engine::store::CoreStore>, images: &[Image], persist: bool) -> Result<FloorUpdates, String> {
    use busbar_engine::store::{self as es, Op, Outcome, Scope};
    let mut updates: Vec<busbar_admin::HighWaterUpdate> = Vec::new();
    for img in images.iter().filter(|i| !i.bundled && i.trusted && !i.version.is_empty()) {
        let key = img.name.as_bytes();
        let stored = es::host_get_sync(store, "plugins", "high_water", key)?.map(|b| String::from_utf8(b).map_err(|_| format!("corrupt high-water version record for `{}`", img.name))).transpose()?;
        if let Some(ref high) = stored {
            if semver_less(&img.version, high) { return Err(format!("trusted plugin `{}` {} is below {high}; use POST /api/v1/admin/plugins/rollback for an explicit downgrade", img.name, img.version)); }
        }
        let orig = es::host_get_sync(store, "plugins", "pin_origin", key)?;
        let want_orig: &[u8] = if img.first_party { b"first_party" } else { b"third_party" };
        if parse_semver(&img.version).is_some() && (stored.as_deref() != Some(img.version.as_str()) || orig.as_deref() != Some(want_orig)) { updates.push((img.name.clone(), stored, img.version.clone(), orig, img.first_party)); }
    }
    let mut kf_update: Option<(u64, u64)> = None;
    if let Some(min_seen) = images.iter().filter(|i| !i.bundled && i.first_party).filter_map(|i| i.keys_version).min() {
        let stored = es::host_get_sync(store, "plugins", "keys_floor", b"release")?.and_then(|b| std::str::from_utf8(&b).ok()?.trim().parse::<u64>().ok()).unwrap_or(0);
        if min_seen < stored { return Err(format!("first-party plugin release-keys version {min_seen} is below persisted floor {stored} (keys-rollback)")); }
        if min_seen > stored { kf_update = Some((stored, min_seen)); }
    }
    if persist && (!updates.is_empty() || kf_update.is_some()) {
        let gen_cur = es::host_get_sync(store, "busbar.config.generation.v1", "generation", b"generation")?;
        let (hw_own, kf) = (updates.clone(), kf_update);
        es::run_sync(store, move |s| async move {
            let (gs, os, ps) = (Scope::host_private("busbar.config.generation.v1").map_err(|e| format!("{e:?}"))?, Scope::host_private("admin-overlay").map_err(|e| format!("{e:?}"))?, Scope::host_private("plugins").map_err(|e| format!("{e:?}"))?);
            let kf_prev = kf.and_then(|(old, _)| (old > 0).then(|| old.to_string().into_bytes()));
            let kf_next = kf.map(|(_, new)| new.to_string().into_bytes());
            let mut ops = vec![Op::Absent { scope: &os, schema: "overlay", key: b"transition_pending" }, match gen_cur.as_deref() { Some(g) => Op::Exact { scope: &gs, schema: "generation", key: b"generation", value: g }, None => Op::Absent { scope: &gs, schema: "generation", key: b"generation" } }];
            for (name, phw, ver, porig, fp) in &hw_own {
                ops.push(match phw.as_deref() { Some(p) => Op::Exact { scope: &ps, schema: "high_water", key: name.as_bytes(), value: p.as_bytes() }, None => Op::Absent { scope: &ps, schema: "high_water", key: name.as_bytes() } });
                ops.push(match porig.as_deref() { Some(p) => Op::Exact { scope: &ps, schema: "pin_origin", key: name.as_bytes(), value: p }, None => Op::Absent { scope: &ps, schema: "pin_origin", key: name.as_bytes() } });
                ops.push(Op::Put { scope: &ps, schema: "high_water", key: name.as_bytes(), value: ver.as_bytes() });
                ops.push(Op::Put { scope: &ps, schema: "pin_origin", key: name.as_bytes(), value: if *fp { b"first_party" } else { b"third_party" } });
            }
            if let Some(ref kn) = kf_next {
                ops.push(match kf_prev.as_deref() { Some(p) => Op::Exact { scope: &ps, schema: "keys_floor", key: b"release", value: p }, None => Op::Absent { scope: &ps, schema: "keys_floor", key: b"release" } });
                ops.push(Op::Put { scope: &ps, schema: "keys_floor", key: b"release", value: kn });
            }
            match s.commit(&ops).await.map_err(|e| format!("{e:?}"))? { Outcome::Applied => Ok(()), Outcome::Conflict => Err("plugin high-water or transition state changed concurrently; retry".to_owned()) }
        })?;
    }
    Ok((updates, kf_update))
}
type ParsedSemver<'a> = (u64, u64, u64, bool, Vec<(bool, u64, &'a str)>);
fn parse_semver(s: &str) -> Option<ParsedSemver<'_>> { let base = s.split('+').next()?; let (nums, pre_str) = match base.split_once('-') { Some((n, p)) => (n, Some(p)), None => (base, None) }; let mut parts = nums.split('.'); let (maj, min, pat) = (parts.next()?.parse().ok()?, parts.next()?.parse().ok()?, parts.next()?.parse().ok()?); if parts.next().is_some() { return None; } let pre = pre_str.map_or_else(Vec::new, |p| p.split('.').map(|id| match id.parse::<u64>() { Ok(n) => (false, n, ""), Err(_) => (true, 0, id) }).collect()); Some((maj, min, pat, pre_str.is_none(), pre)) }
fn semver_less(a: &str, b: &str) -> bool { matches!((parse_semver(a), parse_semver(b)), (Some(va), Some(vb)) if va < vb) }
}

#[cfg(test)]
#[path = "boot_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "boot_settings_tests.rs"]
mod settings_tests;
