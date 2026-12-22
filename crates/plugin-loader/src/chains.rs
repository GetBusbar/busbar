// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Registry open/check chains, describe decoding, boot dependency ordering, and config merge.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use busbar_contract::json;
use busbar_contract::secure::{
    JsonKind, SecureJson, SecureJsonSlot, SecureJsonView, SecureString, SecureVec,
};
use busbar_plugin_sdk::fail::refused::R_CONFIG;
use busbar_plugin_sdk::fail::{CallError, FaultReason};
use busbar_plugin_sdk::ffi::image::Admitted as Header;
use busbar_plugin_sdk::ffi::Kind;
use busbar_plugin_sdk::host_side::answer::{Answer, OwnedAnswer};
use busbar_plugin_sdk::host_side::caller::{CallStack, Caller};
use busbar_plugin_sdk::host_side::driver::{
    Driver, Finished, Image, Instance, InstanceParts, NeedRow,
};
use busbar_plugin_sdk::host_side::needs::Needs;
use busbar_plugin_sdk::host_side::needs::{
    ConnId, DirNeed, FetchNeed, NeedErr, NeedOut, OpenNeed, RecordNeed, TlsMode,
};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Secrets {
    Handles,
    /// Resolve `D_SECRET_PATH` values into scrubbed JSON strings (only for `D_JUDGE_CREDENTIAL` dry-runs).
    Resolved,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Unresolved {
    Refuse,
    /// Used by `--validate`, which opens no secret sources; unresolved references defer to open-time.
    Defer,
}

pub(crate) struct DeniedNeeds;
pub(crate) struct DeniedRefs;
impl busbar_ports::binder::RefSource for DeniedRefs {
    fn resolve<'a>(
        &'a self,
        _: u64,
        _: u32,
        _: u32,
        _: &'a busbar_contract::secret_ref::SecretRef,
    ) -> busbar_plugin_sdk::host_side::caller::BoxFut<'a, Option<SecureVec>> {
        Box::pin(async { None })
    }
}
impl Needs for DeniedNeeds {
    async fn open(
        &self,
        _cx: &Caller<'_>,
        _n: OpenNeed<'_>,
        _res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        Err(NeedErr::Denied)
    }
    async fn starttls(
        &self,
        _cx: &Caller<'_>,
        _c: ConnId,
        _tls: TlsMode<'_>,
        _res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        Err(NeedErr::Denied)
    }
    async fn write(
        &self,
        _cx: &Caller<'_>,
        _c: ConnId,
        _bytes: &[u8],
        _res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        Err(NeedErr::Denied)
    }
    async fn read(
        &self,
        _cx: &Caller<'_>,
        _c: ConnId,
        _max: u32,
        _res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        Err(NeedErr::Denied)
    }
    async fn close(&self, _cx: &Caller<'_>, _c: ConnId, _reusable: bool) {}
    async fn fetch(
        &self,
        _cx: &Caller<'_>,
        _n: FetchNeed<'_>,
        _res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        Err(NeedErr::Denied)
    }
    async fn secret(
        &self,
        _cx: &Caller<'_>,
        _handle: u32,
        _res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        Err(NeedErr::Denied)
    }
    async fn record(
        &self,
        _cx: &Caller<'_>,
        _n: RecordNeed<'_>,
        _res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        Err(NeedErr::Denied)
    }
    async fn directory(
        &self,
        _cx: &Caller<'_>,
        _n: DirNeed<'_>,
        _res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        Err(NeedErr::Denied)
    }
    fn release(&self, _cx: &Caller<'_>) {}
}

use busbar_plugin_sdk::host_side::out_bufs::BufQueues;
use busbar_plugin_sdk::host_side::scrub::Scrub;
use busbar_plugin_sdk::host_side::watch::ENTRY_OPEN;
use busbar_plugin_sdk::records::{
    tag, FormatsRec, MaskRec, MetricDecl, Rec, RecErr, Records, Reply, U64Rec, Writer, FMT_KNOWN,
};
use busbar_plugin_sdk::types::{KindCode, Status};

use crate::answer::{open_error, port_error};
#[path = "check_host.rs"]
mod check_host;
use crate::instance::{
    BootPhase, CoreCfg, Described, ErrorBook, InstanceSpec, MetricInfo, OpenError, OpenPurpose,
    Registry, Settled, SlotLease,
};
use crate::refusal::{Refusal, RefusalCode};
use busbar_plugin_sdk::host_side::codec::settled::core_cfg_record;
use busbar_ports::binder::{BindError, ConfigBinder, RefSource};
use busbar_ports::codec::settled::{for_purpose, settled_limits};

const OPEN_DEADLINE: Duration = Duration::from_secs(3_600);
/// Floor for instance output buffers so a FAIL record always fits.
const MAX_OUT_FLOOR: usize = 4_096;

fn kind_masks(kind: KindCode) -> (u64, u64) {
    use busbar_plugin_sdk::kinds as k;
    match kind {
        KindCode::Store => (k::store::store::ALL, k::store::store::REQUIRED),
        KindCode::Secret => (k::secret::secret::ALL, k::secret::secret::REQUIRED),
        KindCode::Auth => (k::auth::auth::ALL, k::auth::auth::REQUIRED),
        KindCode::Hook => (k::hook::hook::ALL, k::hook::hook::REQUIRED),
        KindCode::Export => (k::export::export::ALL, k::export::export::REQUIRED),
        KindCode::Plane => (k::plane::plane::ALL, k::plane::plane::REQUIRED),
        KindCode::Transport => (
            k::transport::transport::ALL,
            k::transport::transport::REQUIRED,
        ),
    }
}

fn retired_tags(kind: KindCode) -> &'static [u16] {
    use busbar_plugin_sdk as a;
    match kind {
        KindCode::Store => a::store::RETIRED_TAGS,
        KindCode::Secret => a::secret::RETIRED_TAGS,
        KindCode::Auth => a::auth::RETIRED_TAGS,
        KindCode::Hook => a::hook::RETIRED_TAGS,
        KindCode::Export => a::export::RETIRED_TAGS,
        KindCode::Plane => a::plane::RETIRED_TAGS,
        KindCode::Transport => a::transport::RETIRED_TAGS,
    }
}

fn invalid(field: &'static str, have: impl Into<String>, want: &str) -> Refusal {
    Refusal::new(RefusalCode::DescribeInvalid, field, have, want)
}
pub(crate) fn decode_formats(rec: &Rec<'_>) -> Result<FormatsRec, Refusal> {
    let bad = |have: &str, want: &str| invalid("describe.formats", have, want);
    let rec = rec
        .pod::<FormatsRec>()
        .map_err(|_| bad("a body that is not one FormatsRec", "24 bytes"))?;
    if rec.settings < rec.settings_oldest || rec.data < rec.data_oldest {
        return Err(bad("a current below its oldest", "oldest <= current"));
    }
    if rec.flags & !FMT_KNOWN != 0 {
        return Err(bad(
            "an unknown flag bit",
            "only FMT_* bits this core knows",
        ));
    }
    if rec._r != 0 {
        return Err(bad("a nonzero _r", "_r = 0"));
    }
    Ok(rec)
}

/// `[a-z_][a-z0-9_]{0,63}`.
fn metric_name_ok(name: &str) -> bool {
    let b = name.as_bytes();
    (1..=64).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0] == b'_')
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

fn decode_metric(rec: &Rec<'_>, seen: &[MetricInfo]) -> Result<MetricInfo, Refusal> {
    let bad = |have: &str| {
        invalid(
            "describe.metric",
            have,
            "MX_COUNTER, MX_GAUGE or MX_SUMMARY, a name [a-z_][a-z0-9_]{0,63}, help, at most 8 label keys",
        )
    };
    let (head, tail) = rec
        .pod_tail::<MetricDecl>()
        .map_err(|_| bad("short record"))?;
    use busbar_plugin_sdk::records::metric::{MX_COUNTER, MX_GAUGE, MX_SUMMARY};
    if !matches!(head.kind, MX_COUNTER | MX_GAUGE | MX_SUMMARY)
        || seen.iter().any(|m| m.id == head.id)
    {
        return Err(bad("kind or id"));
    }
    let mut texts = Records::new(tail);
    let mut next = || -> Result<&str, Refusal> {
        match texts.next() {
            Some(Ok(r)) if r.tag == tag::TEXT => r.text().map_err(|_| bad("text")),
            _ => Err(bad("tail")),
        }
    };
    let name = next()?;
    let help = next()?;
    if !metric_name_ok(name) {
        return Err(bad("name"));
    }
    let mut label_keys: Vec<Box<str>> = Vec::new();
    for rec in texts {
        let rec = rec.map_err(|_| bad("tail"))?;
        if rec.tag != tag::TEXT || label_keys.len() == 8 {
            return Err(bad("label keys"));
        }
        label_keys.push(rec.text().map_err(|_| bad("label key"))?.into());
    }
    if seen.iter().any(|prior| {
        busbar_ports::metric::declared_names_overlap((name, head.kind), (&prior.name, prior.kind))
            && prior.label_keys.len() == label_keys.len()
            && prior.label_keys.iter().all(|key| label_keys.contains(key))
    }) {
        return Err(invalid(
            "describe.metric",
            "duplicate exported sample",
            "distinct sample identities",
        ));
    }
    Ok(MetricInfo {
        id: head.id,
        kind: head.kind,
        name: name.into(),
        help: help.into(),
        label_keys,
    })
}

fn ledger_sums_judged(things: &[&str], sums: &[&[u8]]) -> Result<(), Refusal> {
    use busbar_plugin_sdk::{records::ledger, unit_sum};
    let bad = |have: &str| {
        invalid(
            "describe.ledger_sum",
            have,
            "at most 16 sums, each a name [a-z][a-z0-9_]{0,31} once, then 1..=64 of the image's D_LEDGER things",
        )
    };
    if sums.len() > ledger::SUMS_MAX {
        return Err(bad("more than 16 sums"));
    }
    let declared = |thing: &str| things.contains(&thing);
    let mut names: Vec<&str> = Vec::with_capacity(sums.len());
    for body in sums {
        let sum = unit_sum::read(body, &declared).map_err(|_| bad("a sum breaking a load rule"))?;
        if names.contains(&sum.name) {
            return Err(bad("a repeated sum name"));
        }
        names.push(sum.name);
    }
    Ok(())
}

/// Decode and validate a describe frame into [`Described`]; `D_ERRORS` and `D_CEILING` are checked later.
pub(crate) fn decode_described(
    kind: KindCode,
    describe: Records<'_>,
) -> Result<Described, Refusal> {
    let (all, required) = kind_masks(kind);
    let retired = retired_tags(kind);
    let (mut methods, mut facts, mut schema) = (None, None, None);
    let mut metrics: Vec<MetricInfo> = Vec::new();
    let mut formats_seen = false;
    let mut ledger_things: Vec<&str> = Vec::new();
    let mut ledger_sums: Vec<&[u8]> = Vec::new();
    let mut items = Vec::new();
    for rec in describe {
        let rec =
            rec.map_err(|_| invalid("describe", "a malformed record", "a well-formed frame"))?;
        if retired.contains(&rec.tag) {
            return Err(invalid(
                "describe.retired",
                format!("{:#06x}", rec.tag),
                "no tag the kind has retired",
            ));
        }
        match rec.tag {
            tag::D_METHODS | tag::D_FACTS => {
                let mask = rec
                    .pod::<MaskRec>()
                    .map_err(|_| invalid("describe.methods", "a short mask", "one MaskRec"))?
                    .mask;
                let slot = if rec.tag == tag::D_METHODS {
                    &mut methods
                } else {
                    &mut facts
                };
                if slot.replace(mask).is_some() {
                    return Err(invalid("describe.methods", "a second mask", "at most one"));
                }
            }
            tag::D_SCHEMA => {
                let text = crate::settings_schema::authoritative_schema(rec.body, "D_SCHEMA")
                    .map_err(|why| {
                        invalid(
                            "describe.schema",
                            why,
                            "a JSON Schema object or boolean of at most 262144 bytes",
                        )
                    })?;
                if schema.replace(Box::<str>::from(text)).is_some() {
                    return Err(invalid("describe.schema", "a second schema", "at most one"));
                }
            }
            tag::D_FORMATS => {
                if formats_seen {
                    return Err(invalid("describe.formats", "a second item", "at most one"));
                }
                formats_seen = true;
                decode_formats(&rec)?;
            }
            tag::D_METRIC => {
                let metric = decode_metric(&rec, &metrics)?;
                metrics.push(metric);
            }
            tag::D_LEDGER => {
                let bad = |have: &str| {
                    invalid(
                        "describe.ledger",
                        have,
                        "a thing [a-z0-9_.:]{1,64}, each thing once, at most 64",
                    )
                };
                let thing = busbar_plugin_sdk::host_side::answer::decode_ledger_decl(rec.body)
                    .map_err(|_| bad("a malformed item"))?;
                if ledger_things.len() >= busbar_plugin_sdk::records::ledger::THINGS_MAX
                    || ledger_things.contains(&thing)
                {
                    return Err(bad("a repeated thing or more than 64"));
                }
                ledger_things.push(thing);
            }
            tag::D_LEDGER_SUM => ledger_sums.push(rec.body),
            _ => {}
        }
        items.push((rec.tag, rec.body.to_vec()));
    }
    ledger_sums_judged(&ledger_things, &ledger_sums)?;
    let methods = methods.ok_or_else(|| {
        invalid(
            "describe.methods",
            "absent",
            "a D_METHODS item naming the kind's REQUIRED methods",
        )
    })?;
    if methods & !all != 0 {
        return Err(Refusal::new(
            RefusalCode::CapUnknown,
            "describe.methods",
            format!("{:#x}", methods & !all),
            "method bits the kind declares",
        ));
    }
    if methods & required != required {
        return Err(invalid(
            "describe.methods",
            format!("{:#x}", required & !methods),
            "every REQUIRED method of the kind",
        ));
    }
    crate::upstream_paths::validate(kind, &items)?;
    let endpoint_paths = busbar_ports::codec::endpoint_paths::decode_endpoint_paths(
        items.iter().map(|(t, b)| (*t, b.as_slice())),
    )
    .map_err(|_| {
        invalid(
            "describe.endpoint_path",
            "an invalid endpoint-path declaration",
            "at most 16 RFC 6901 pointers, none overlapping another, never \"\" and never a D_TRUST_PATH \
             position, each of at most 8 tokens and 256 bytes with a literal first token and `*` in at most one \
             token, with purpose fetch (1) or browser-redirect (2) and a zero reserved field",
        )
    })?;
    // Reject any declared endpoint path that overlaps a core-written config position.
    for (_, core_tag, what) in crate::instance::CORE_WRITTEN
        .iter()
        .map(|&(core_kind, core_tag, what, _)| (core_kind, core_tag, what))
        .chain([(
            KindCode::Plane,
            busbar_plugin_sdk::plane::tag::D_CALLER_UPSTREAMS_PATH,
            "caller upstreams",
        )])
        .filter(|(core_kind, ..)| *core_kind == kind)
    {
        for (_, body) in items.iter().filter(|(t, _)| *t == core_tag) {
            let Ok(pointer) = core::str::from_utf8(body) else {
                return Err(invalid(
                    "describe.core_written_path",
                    format!("a {what} pointer that is not UTF-8"),
                    "an RFC 6901 pointer to a member",
                ));
            };
            if busbar_ports::codec::endpoint_paths::pointer_tokens(pointer).is_none() {
                return Err(invalid(
                    "describe.core_written_path",
                    format!("a {what} pointer that is not an RFC 6901 pointer to a member"),
                    "an RFC 6901 pointer to a member",
                ));
            }
            if busbar_ports::codec::endpoint_paths::overlaps_endpoint_path(&endpoint_paths, pointer)
            {
                return Err(invalid(
                    "describe.endpoint_path",
                    format!("an endpoint path overlapping the position core writes its {what} at"),
                    "no endpoint position at, above or under a position core writes (an export's \
                     D_SCOPES_PATH; a plane's D_PUBLIC_URL_PATH, D_ROUTE_AUTH_PATH, D_CALLER_UPSTREAMS_PATH)",
                ));
            }
        }
    }
    if kind == KindCode::Auth {
        style_schemas(&items)?;
        judge_credentials(&items)?;
        frame_styles(&items, methods)?;
        challenge_styles(&items)?;
    }
    if kind == KindCode::Transport {
        busbar_ports::codec::transport::decode_listener_slots(
            facts.unwrap_or(0),
            items.iter().map(|(tag, body)| (*tag, body.as_slice())),
        )
        .map_err(|_| {
            invalid(
                "describe.listener_slots",
                "invalid initial stream-listener declarations",
                "at most 64 distinct 1..=128-byte ASCII slots on a server stream transport",
            )
        })?;
    }
    Ok(Described {
        kind,
        methods,
        facts: facts.unwrap_or(0),
        items,
        schema,
        metrics,
        endpoint_paths,
    })
}

pub(crate) fn style_schema_of(body: &[u8]) -> Option<(&str, &str)> {
    let mut nested = Records::new(body);
    let mut text = || match nested.next() {
        Some(Ok(rec)) if rec.tag == tag::TEXT => rec.text().ok(),
        _ => None,
    };
    let (style, schema) = (text()?, text()?);
    nested.next().is_none().then_some((style, schema))
}

fn style_schemas(items: &[(u16, Vec<u8>)]) -> Result<(), Refusal> {
    use busbar_plugin_sdk::auth::tag as at;
    let styles: Vec<&[u8]> = items
        .iter()
        .filter(|(t, _)| *t == at::D_OUTBOUND_STYLE)
        .map(|(_, b)| b.as_slice())
        .collect();
    let mut seen: Vec<&str> = Vec::new();
    for (_, body) in items.iter().filter(|(t, _)| *t == at::D_STYLE_SCHEMA) {
        let want = "a D_OUTBOUND_STYLE word of this image and a JSON Schema, at most one per style";
        let (style, schema) = style_schema_of(body)
            .ok_or_else(|| invalid("describe.style_schema", "a malformed item", want))?;
        if !styles.contains(&style.as_bytes()) || seen.contains(&style) {
            return Err(invalid("describe.style_schema", style, want));
        }
        crate::settings_schema::authoritative_schema(schema.as_bytes(), "D_STYLE_SCHEMA")
            .map_err(|why| invalid("describe.style_schema", why, want))?;
        seen.push(style);
    }
    Ok(())
}

fn judge_credentials(items: &[(u16, Vec<u8>)]) -> Result<(), Refusal> {
    use busbar_plugin_sdk::auth::tag as at;
    let want = "a D_OUTBOUND_STYLE word of this image, at most once";
    let mut seen: Vec<&[u8]> = Vec::new();
    for (_, style) in items.iter().filter(|(t, _)| *t == at::D_JUDGE_CREDENTIAL) {
        let declared = items
            .iter()
            .any(|(t, b)| *t == at::D_OUTBOUND_STYLE && b == style);
        if !declared || seen.contains(&style.as_slice()) {
            return Err(invalid(
                "describe.judge_credential",
                String::from_utf8_lossy(style).into_owned(),
                want,
            ));
        }
        seen.push(style.as_slice());
    }
    Ok(())
}

fn frame_styles(items: &[(u16, Vec<u8>)], methods: u64) -> Result<(), Refusal> {
    use busbar_plugin_sdk::auth::{self as a, tag as at};
    use busbar_plugin_sdk::records::{MaskRec, Rec};
    let want = "STYLE_FRAME with M_FRAME and STYLE_PER_REQUEST, without STYLE_CALLER";
    for (t, body) in items.iter().filter(|(t, _)| *t == at::D_STYLE_FLAGS) {
        let rec = Rec { tag: *t, body };
        let Ok((flags, style)) = rec.pod_tail::<MaskRec>() else {
            continue;
        };
        let mask = flags.mask;
        if mask & a::STYLE_FRAME == 0 {
            continue;
        }
        if methods & a::M_FRAME == 0
            || mask & a::STYLE_PER_REQUEST == 0
            || mask & a::STYLE_CALLER != 0
        {
            return Err(invalid(
                "describe.style_flags",
                String::from_utf8_lossy(style).into_owned(),
                want,
            ));
        }
    }
    Ok(())
}

fn challenge_styles(items: &[(u16, Vec<u8>)]) -> Result<(), Refusal> {
    use busbar_plugin_sdk::auth::{self as a, tag as at};
    use busbar_plugin_sdk::records::{MaskRec, Rec};
    let want = "STYLE_CHALLENGE with STYLE_CALLER";
    for (t, body) in items.iter().filter(|(t, _)| *t == at::D_STYLE_FLAGS) {
        let rec = Rec { tag: *t, body };
        let Ok((flags, style)) = rec.pod_tail::<MaskRec>() else {
            continue;
        };
        if flags.mask & a::STYLE_CHALLENGE != 0 && flags.mask & a::STYLE_CALLER == 0 {
            return Err(invalid(
                "describe.style_flags",
                String::from_utf8_lossy(style).into_owned(),
                want,
            ));
        }
    }
    Ok(())
}

pub(crate) fn frame(items: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut out = Reply::new();
    for (tag, body) in items {
        let _ = out.put(*tag, body);
    }
    out.as_bytes().to_vec()
}

/// RFC 7386 JSON merge patch held in wiped custody (`SecureJson`).
pub(crate) fn merge_patch(base: &[u8], patch: &[u8]) -> Result<SecureVec, String> {
    let mut config =
        SecureJson::parse(base).map_err(|e| format!("the stored config is not JSON: {e}"))?;
    let patch =
        SecureJson::parse(patch).map_err(|e| format!("the pushed patch is not JSON: {e}"))?;
    if !patch.view().is_object() {
        return Err("the pushed patch is not a JSON object".to_owned());
    }
    config
        .merge_patch(patch.view())
        .map_err(|e| e.to_string())?;
    config.to_secure_vec().map_err(|e| e.to_string())
}

const MAX_SECRET_DEPTH: usize = 4;

pub(crate) fn plan_error(text: String) -> OpenError {
    OpenError::Config {
        code: R_CONFIG,
        text,
        error: None,
    }
}

/// Find the first settled pointer leaking a resolved secret (`scrub`) outside `secret_paths`
/// that was not already written verbatim by the operator. Builds pointers in wiped custody.
fn resolved_secret_at(
    node: SecureJsonView<'_>,
    at: &SecureString,
    operator: Option<&SecureJson>,
    secret_paths: &[&str],
    scrub: &Scrub,
) -> Option<String> {
    if secret_paths
        .iter()
        .any(|pattern| under_pattern(pattern, at.as_str()))
    {
        return None;
    }
    if let Some(text) = node.as_text() {
        let text = text.expose();
        let written = operator
            .and_then(|bag| bag.pointer(at.as_str()))
            .and_then(|value| value.as_text());
        let rewritten = !written.is_some_and(|written| written.eq_str(text));
        return (rewritten && scrub.holds(text)).then(|| shown(at.as_str(), scrub));
    }
    if node.is_object() {
        for (key, child) in node.members() {
            let key = key.expose();
            let mut child_at =
                SecureString::with_capacity(at.len().saturating_add(1 + 2 * key.len()));
            child_at.push_str(at.as_str());
            child_at.push('/');
            push_token(&mut child_at, key);
            // Check keys too: a settled object key can also carry a leaked secret.
            let found = if scrub.holds(key)
                && !operator.is_some_and(|bag| bag.pointer(child_at.as_str()).is_some())
            {
                Some(shown(child_at.as_str(), scrub))
            } else {
                resolved_secret_at(child, &child_at, operator, secret_paths, scrub)
            };
            if found.is_some() {
                return found;
            }
        }
    } else if node.is_array() {
        for (index, child) in node.items().enumerate() {
            let mut child_at = SecureString::with_capacity(at.len().saturating_add(21));
            child_at.push_str(at.as_str());
            child_at.push('/');
            child_at.push_str(&index.to_string());
            let found = resolved_secret_at(child, &child_at, operator, secret_paths, scrub);
            if found.is_some() {
                return found;
            }
        }
    }
    None
}

/// Append an RFC 6901 token char-by-char into wiped custody so no unwiped copy escapes.
fn push_token(at: &mut SecureString, key: &str) {
    for c in key.chars() {
        match c {
            '~' => at.push_str("~0"),
            '/' => at.push_str("~1"),
            c => at.push(c),
        }
    }
}

/// Scrub any pointer token matching `scrub` before formatting a refusal message.
fn shown(pointer: &str, scrub: &Scrub) -> String {
    let mut out = String::with_capacity(pointer.len());
    for token in pointer.split('/').skip(1) {
        let mut decoded = SecureString::with_capacity(token.len());
        let mut rest = token;
        while let Some((plain, tail)) = rest.split_once('~') {
            decoded.push_str(plain);
            decoded.push_str(if tail.starts_with('1') { "/" } else { "~" });
            rest = tail.strip_prefix(['0', '1']).unwrap_or(tail);
        }
        decoded.push_str(rest);
        out.push('/');
        if scrub.holds(token) || scrub.holds(decoded.as_str()) {
            out.push_str("***");
        } else {
            out.push_str(&scrub.text(token));
        }
    }
    out
}

static SETTLED_HOSTS_REFUSED: AtomicU64 = AtomicU64::new(0);

fn introduced_host_refused(name: &str, pointer: &str) -> OpenError {
    SETTLED_HOSTS_REFUSED.fetch_add(1, Ordering::Relaxed);
    let diag = busbar_contract::diagnostic::PLUGIN_SETTLED_HOST_REFUSED;
    busbar_contract::diag_warn!(
        diag,
        instance = name,
        pointer,
        "settled configuration names a host or port the operator did not write; nothing is written back"
    );
    plan_error(
        diag.coded(format!(
            "{name}: the settled configuration names a host or port at {pointer} that the instance's own settings \
             do not write; a settled answer may not grant its plugin private reach, so nothing is written back"
        ))
        .to_string(),
    )
}

fn repeated_member_refused(name: &str, pointer: &str) -> OpenError {
    SETTLED_HOSTS_REFUSED.fetch_add(1, Ordering::Relaxed);
    let diag = busbar_contract::diagnostic::PLUGIN_SETTLED_HOST_REFUSED;
    busbar_contract::diag_warn!(
        diag,
        instance = name,
        pointer,
        "settled configuration states a member twice; nothing is written back"
    );
    plan_error(
        diag.coded(format!(
            "{name}: the settled configuration states the member at {pointer:?} twice, so its readers could take \
             different values; a settled answer may not grant its plugin private reach, so nothing is written back"
        ))
        .to_string(),
    )
}

impl Registry {
    /// Count of settled write-backs refused (`BUSBAR-6020`).
    pub fn settled_hosts_refused(&self) -> u64 {
        SETTLED_HOSTS_REFUSED.load(Ordering::Relaxed)
    }
}

fn under_pattern(pattern: &str, pointer: &str) -> bool {
    let mut steps = pointer.split('/').skip(1);
    pattern
        .split('/')
        .skip(1)
        .all(|want| steps.next().is_some_and(|step| want == "*" || want == step))
}

fn visit(
    at: usize,
    kinds: &[KindCode],
    deps: &mut dyn FnMut(usize) -> Result<Vec<usize>, OpenError>,
    path: &mut Vec<usize>,
    placed: &mut [bool],
    plan: &mut Vec<(u32, BootPhase)>,
) -> Result<(), OpenError> {
    if kinds.get(at) != Some(&KindCode::Secret) || placed[at] {
        return Ok(());
    }
    if let Some(from) = path.iter().position(|i| *i == at) {
        let cycle: Vec<String> = path[from..].iter().map(usize::to_string).collect();
        return Err(plan_error(format!(
            "secret instances {} reference each other (instance {at} again)",
            cycle.join(", ")
        )));
    }
    if path.len() == MAX_SECRET_DEPTH {
        let chain: Vec<String> = path.iter().chain([&at]).map(usize::to_string).collect();
        return Err(plan_error(format!(
            "the store's secret instances chain deeper than {MAX_SECRET_DEPTH}: {}",
            chain.join(" -> ")
        )));
    }
    path.push(at);
    for dep in deps(at)? {
        visit(dep, kinds, deps, path, placed, plan)?;
    }
    path.pop();
    placed[at] = true;
    plan.push((at as u32, BootPhase::StoreSecrets));
    Ok(())
}

/// Compute phased boot order over configured kinds:
/// - 2a: secret instances referenced by the store and their transitive dependencies (depth <= 4,
///   cycle-checked), followed by core-referenced `roots` in dependency-first order;
/// - 2b: the store instance (omitted when no store is configured);
/// - 2c: all remaining instances grouped by kind in config order.
///
/// Core secret roots still open in 2a before any 2c instance even when no store is configured.
/// Returns ordered `(instance_index, BootPhase)` pairs.
pub(crate) fn plan_order(
    kinds: &[KindCode],
    roots: &[usize],
    deps: &mut dyn FnMut(usize) -> Result<Vec<usize>, OpenError>,
) -> Result<Vec<(u32, BootPhase)>, OpenError> {
    let mut plan = Vec::new();
    let mut placed = vec![false; kinds.len()];
    if let Some(store) = kinds.iter().position(|k| *k == KindCode::Store) {
        let mut path = Vec::new();
        for dep in deps(store)? {
            visit(dep, kinds, deps, &mut path, &mut placed, &mut plan)?;
        }
        // Core-referenced secret roots open in 2a after store dependencies,
        // with their own transitive dependencies placed first.
        // Non-secret or already-placed roots are skipped by `visit`.
        for &root in roots {
            visit(root, kinds, deps, &mut path, &mut placed, &mut plan)?;
        }
        placed[store] = true;
        plan.push((store as u32, BootPhase::Store));
    } else {
        let mut path = Vec::new();
        for &root in roots {
            visit(root, kinds, deps, &mut path, &mut placed, &mut plan)?;
        }
    }
    for kind in [
        KindCode::Store,
        KindCode::Secret,
        KindCode::Auth,
        KindCode::Hook,
        KindCode::Export,
        KindCode::Plane,
        KindCode::Transport,
    ] {
        for (i, k) in kinds.iter().enumerate() {
            if *k == kind && !placed[i] {
                placed[i] = true;
                plan.push((i as u32, BootPhase::Rest));
            }
        }
    }
    Ok(plan)
}

/// Owned copy of [`InstanceSpec`] so async open futures do not borrow the caller's spec.
/// Copied synchronously before returning the future.
pub(crate) struct OwnedSpec {
    purpose: OpenPurpose,
    store_migration: Option<Arc<busbar_plugin_sdk::host_side::entry::StoreMigrationAdmission>>,
    identity: String,
    name: String,
    config_json: SecureVec,
    limits: busbar_plugin_sdk::host_side::caller::InstanceLimits,
    public_url: Option<String>,
    caller_upstreams: Vec<Box<str>>,
    token_exchange_upstreams: Vec<Box<str>>,
    route_auth: Option<json::Value>,
    expected_units: Option<std::collections::BTreeMap<String, f64>>,
    private_reach: Box<[busbar_ports::binder::ReachOrigin]>,
}

impl OwnedSpec {
    pub(crate) fn name(&self) -> &str {
        &self.name
    }
    pub(crate) fn identity(&self) -> &str {
        &self.identity
    }
    pub(crate) fn new(s: &InstanceSpec<'_>) -> Self {
        OwnedSpec {
            purpose: s.purpose,
            store_migration: s.store_migration.as_ref().map(Arc::clone),
            identity: s.identity.to_owned(),
            name: s.name.to_owned(),
            config_json: SecureVec::from(s.config_json),
            limits: s.limits,
            public_url: s.public_url.map(str::to_owned),
            caller_upstreams: s.caller_upstreams.to_vec(),
            token_exchange_upstreams: s.token_exchange_upstreams.to_vec(),
            route_auth: s.route_auth.cloned(),
            expected_units: s.expected_units.cloned(),
            private_reach: s.private_reach.into(),
        }
    }

    pub(crate) fn spec(&self) -> InstanceSpec<'_> {
        InstanceSpec {
            purpose: self.purpose,
            store_migration: self.store_migration.as_ref().map(Arc::clone),
            identity: &self.identity,
            name: &self.name,
            config_json: &self.config_json,
            limits: self.limits,
            public_url: self.public_url.as_deref(),
            caller_upstreams: &self.caller_upstreams,
            token_exchange_upstreams: &self.token_exchange_upstreams,
            route_auth: self.route_auth.as_ref(),
            expected_units: self.expected_units.as_ref(),
            private_reach: &self.private_reach,
        }
    }
}

/// RAII guard calling `binder.unbind(id)` on failure after bind or instance drop.
pub(crate) struct Unbind {
    binder: Arc<dyn ConfigBinder>,
    id: u64,
}

impl Unbind {
    pub(crate) fn new(binder: Arc<dyn ConfigBinder>, id: u64) -> Self {
        Unbind { binder, id }
    }
}

impl Drop for Unbind {
    fn drop(&mut self) {
        self.binder.unbind(self.id);
    }
}

/// Drop order matters: unbind first, then release the slot lease last.
struct Tether {
    _unbind: Unbind,
    _network: Box<dyn Send + Sync>,
    _lease: SlotLease,
}

struct RetireNeeds<N: Needs> {
    needs: Arc<N>,
    binder: Arc<dyn ConfigBinder>,
    instance: u64,
}
impl<N: Needs> Drop for RetireNeeds<N> {
    fn drop(&mut self) {
        self.binder.unbind(self.instance);
        self.needs.retire(self.instance);
    }
}

pub(crate) fn bind_error(name: &str, e: BindError) -> OpenError {
    let text = match e {
        BindError::BadNetwork => {
            format!("{name}: CHECK network authority is missing, repeated or contradictory")
        }
        BindError::NotAReference { pointer } => {
            format!("{name}: {pointer} is not a secret reference")
        }
        BindError::StraySecret { pointer } => {
            format!("{name}: a secret reference at {pointer}, which the plugin does not declare")
        }
        BindError::BadPem { pointer } => format!("{name}: {pointer} is not PEM certificates"),
        BindError::BadDest { pointer } => {
            format!("{name}: {pointer} is not an admitted destination")
        }
        BindError::BadReference { pointer, text } => format!("{name}: {pointer}: {text}"),
        BindError::TooMany => format!("{name}: too many unix socket paths"),
    };
    plan_error(text)
}

/// Write a core-owned value at RFC 6901 `pointer`, refusing if the operator wrote a differing value.
pub(crate) fn set_at(
    v: &mut SecureJson,
    pointer: &str,
    value: &json::Value,
    name: &str,
    legacy_member: Option<&str>,
) -> Result<(), OpenError> {
    let (mut object, key) = core_value_slot(v, pointer, name)?;
    if let Some(held) = object.view().get(&key) {
        if held.same_value(value) {
            return Ok(());
        }
        let legacy = legacy_member
            .and_then(|field| value.get(field))
            .is_some_and(|older| held.same_value(older));
        if !legacy && !held.is_null() {
            return Err(plan_error(format!("{name}: core cannot write {pointer}: the operator's config already holds that position")));
        }
    }
    object.insert_value(&key, value).map_err(|_| {
        plan_error(format!(
            "{name}: core cannot write {pointer}: the config does not fit"
        ))
    })?;
    Ok(())
}

pub(crate) fn public_url_differs(name: &str, pointer: &str) -> OpenError {
    plan_error(format!(
        "{name}{} differs from the top-level public_url; remove it from the section",
        pointer.replace('/', ".")
    ))
}

pub(crate) fn core_value_slot<'v>(
    v: &'v mut SecureJson,
    pointer: &str,
    name: &str,
) -> Result<(SecureJsonSlot<'v>, String), OpenError> {
    let refuse = |why: &str| plan_error(format!("{name}: core cannot write {pointer}: {why}"));
    let (parent, key) = pointer
        .rsplit_once('/')
        .ok_or_else(|| refuse("not a JSON pointer"))?;
    let key = key.replace("~1", "/").replace("~0", "~");
    let parent = v
        .pointer_mut(parent)
        .ok_or_else(|| refuse("no such parent"))?;
    if !parent.view().is_object() {
        return Err(refuse("the parent is not an object"));
    }
    Ok((parent, key))
}

pub(crate) fn unchanged(
    answer: Option<SecureJsonView<'_>>,
    original: Option<SecureJsonView<'_>>,
) -> bool {
    match (answer, original) {
        (None, None) => true,
        (Some(answer), Some(original)) => answer.same(original),
        _ => false,
    }
}

/// Project the plane's settled registration facts back to the author's bag. A null is an
/// unfilled slot, just as it is at open. The enclosing object may contain plane-owned settings.
fn restore_upstream_facts(
    settled: &mut SecureJson,
    operator: Option<&SecureJson>,
    described: &Described,
    s: &InstanceSpec<'_>,
) -> Result<Option<SecureVec>, OpenError> {
    let Some(pointer) = described
        .paths(busbar_plugin_sdk::plane::tag::D_CALLER_UPSTREAMS_PATH)
        .next()
        .filter(|_| described.kind == KindCode::Plane)
    else {
        return Ok(None);
    };
    let reencode = || plan_error(format!("{}: open CONFIG cannot be re-encoded", s.name));
    let original = operator.and_then(|bag| bag.pointer(pointer));
    {
        let (mut parent, key) = core_value_slot(settled, pointer, s.name)?;
        let answer = parent.view().get(&key);
        if !answer.is_none_or(|answer| {
            answer.is_null()
                || answer.same_value(
                    &described
                        .upstream_binding_facts(s.caller_upstreams, s.token_exchange_upstreams),
                )
        }) {
            return Err(plan_error(format!(
                "{}: open CONFIG changed core's caller upstreams at {pointer}",
                s.name
            )));
        }
        if unchanged(answer, original) {
            return Ok(None);
        }
        if let Some(original) = original {
            parent.insert(&key, original).map_err(|_| reencode())?;
        } else {
            parent.remove(&key);
        }
    }
    settled.to_secure_vec().map(Some).map_err(|_| reencode())
}

const MIGRATED: &str = "$migrated";

// A cheap prefilter: a JSON escape (`\u006d`) may spell the marker too, so either sends the bag to the parser.
fn mentions_marker(bytes: &[u8]) -> bool {
    bytes
        .windows(8)
        .any(|w| w == b"migrated" || w.starts_with(b"\\u00"))
}

fn refuse_operator_marker(s: &InstanceSpec<'_>) -> Result<(), OpenError> {
    if !mentions_marker(s.config_json) {
        return Ok(());
    }
    let held = SecureJson::parse(s.config_json)
        .ok()
        .is_some_and(|bag| bag.view().get(MIGRATED).is_some());
    if held {
        return Err(plan_error(format!(
            "{}: `{MIGRATED}` is core migration vocabulary and cannot appear in a configuration",
            s.name
        )));
    }
    Ok(())
}

fn declares(pattern: &str, pointer: &str) -> bool {
    if !pointer.starts_with('/') || !pattern.starts_with('/') {
        return false;
    }
    let (mut want, mut have) = (pattern.split('/'), pointer.split('/'));
    loop {
        match (want.next(), have.next()) {
            (None, None) => return true,
            (Some(w), Some(h))
                if w == h
                    || (w == "*" && !h.is_empty() && h.bytes().all(|b| b.is_ascii_digit())) => {}
            _ => return false,
        }
    }
}

fn check_marks(s: &InstanceSpec<'_>, marks: &[Box<str>], secret: &[&str]) -> Result<(), OpenError> {
    if s.purpose != OpenPurpose::ConvertUnstamped {
        return Err(plan_error(format!(
            "{}: `{MIGRATED}` marks only a converting open",
            s.name
        )));
    }
    let doc = SecureJson::parse(s.config_json)
        .map_err(|_| plan_error(format!("{}: the config is not JSON", s.name)))?;
    for mark in marks {
        let present = doc.pointer(mark).is_some_and(|v| !v.is_null());
        if !present || !secret.iter().any(|p| declares(p, mark)) {
            return Err(plan_error(format!(
                "{}: {mark} is not a secret position of module {}",
                s.name, s.identity
            )));
        }
    }
    Ok(())
}

fn insert_marker(v: &mut SecureJson, marks: &[Box<str>], name: &str) -> Result<(), OpenError> {
    let mut legacy: Vec<json::Value> = Vec::with_capacity(marks.len());
    for mark in marks {
        if !legacy.iter().any(|held| held.as_str() == Some(&**mark)) {
            legacy.push(json::Value::from(&**mark));
        }
    }
    let mut marker = json::Map::new();
    marker.insert("legacy".to_owned(), json::Value::from(legacy));
    let inserted = v
        .root_mut()
        .insert_value(MIGRATED, &json::Value::from(marker))
        .map_err(|_| plan_error(format!("{name}: core cannot write `{MIGRATED}`")))?;
    if !inserted {
        return Err(plan_error(format!(
            "{name}: a marked config is not a JSON object"
        )));
    }
    Ok(())
}

fn settled_unreadable(name: &str, what: &str, bytes: &[u8]) -> OpenError {
    if SecureJson::parse(bytes).is_ok() {
        plan_error(format!(
            "{name}: {what} repeats a member name in one object; nothing is written back"
        ))
    } else {
        plan_error(format!("{name}: {what} is not valid JSON"))
    }
}

fn strip_marker(config: &[u8], name: &str) -> Result<Option<SecureVec>, OpenError> {
    if !mentions_marker(config) {
        return Ok(None);
    }
    let mut v = SecureJson::parse_settled(config)
        .map_err(|_| settled_unreadable(name, "open CONFIG", config))?;
    if !v.root_mut().remove(MIGRATED) {
        return Ok(None);
    }
    v.to_secure_vec()
        .map(Some)
        .map_err(|_| plan_error(format!("{name}: open CONFIG cannot be re-encoded")))
}

fn count_dests(v: SecureJsonView<'_>) -> u32 {
    match v.kind() {
        JsonKind::Object if v.get("$dest").is_some() => 1,
        JsonKind::Object => v.members().map(|(_, v)| count_dests(v)).sum(),
        JsonKind::Array => v.items().map(count_dests).sum(),
        _ => 0,
    }
}

/// Copy bound config byte-by-byte via `secure::copy_bytes` to avoid leaving secret copies in SIMD registers.
fn chain_config(bound: &[u8]) -> Vec<u8> {
    let mut config = vec![0; bound.len()];
    busbar_plugin_sdk::secure::copy_bytes(&mut config, bound);
    config
}

pub(crate) struct Prepared {
    id: u64,
    header: Header,
    image: Arc<Image>,
    identity: Arc<str>,
    errors: &'static ErrorBook,
    described: Described,
    bound: SecureVec,
    dests: u32,
    unbind: Unbind,
}

pub(crate) struct Opened {
    pub instance: Arc<Instance>,
    pub answer: OwnedAnswer,
    pub described: Described,
    pub errors: &'static ErrorBook,
    pub dests: u32,
}

impl Registry {
    async fn freeze_check_answer(
        &self,
        s: &InstanceSpec<'_>,
        p: &Prepared,
        slot: u32,
        refs: &dyn RefSource,
        unresolved: Unresolved,
        declared: Vec<crate::instance::DeclaredEndpoint>,
    ) -> Result<Vec<crate::instance::DeclaredEndpoint>, OpenError> {
        let bind = crate::instance::operator_hosts::Bind {
            id: p.id,
            slot,
            bound: p.bound.as_slice(),
            refs,
            unresolved,
        };
        self.judge_operator_reach(s, bind, &declared).await?;
        if unresolved == Unresolved::Defer {
            self.note_authorization_origins(s);
        }
        let id = p.id;
        let endpoints: Vec<_> = declared
            .iter()
            .map(|e| {
                busbar_ports::binder::NetworkEndpoint::new(e.op, e.flags, &e.dest).ok_or_else(
                    || {
                        plan_error(format!(
                            "{}: CHECK declared an invalid network endpoint",
                            s.name
                        ))
                    },
                )
            })
            .collect::<Result<_, _>>()?;
        self.binder
            .freeze_network(id, &endpoints)
            .map_err(|e| bind_error(s.name, e))?;
        self.binder
            .lift_network(id, s.private_reach)
            .map_err(|e| bind_error(s.name, e))?;
        Ok(declared)
    }

    async fn prepare_with_id(
        &self,
        s: &InstanceSpec<'_>,
        kind: KindCode,
        id: u64,
        slot: u32,
        refs: &dyn RefSource,
        marks: Vec<Box<str>>,
        secrets: Secrets,
    ) -> Result<Prepared, OpenError> {
        let entry = self.entry_of(s.identity).ok_or_else(|| {
            OpenError::Unknown(format!(
                "{}: no admitted plugin answers to module {}",
                s.name, s.identity
            ))
        })?;
        if entry.described.kind != kind {
            return Err(plan_error(format!(
                "{}: module {} is a {:?} plugin, not a {:?}",
                s.name, s.identity, entry.described.kind, kind
            )));
        }
        let (Some(header), Some(image)) = (entry.header, entry.image.as_ref()) else {
            return Err(OpenError::Unknown(format!(
                "{}: module {} has no loaded image",
                s.name, s.identity
            )));
        };
        let paths = |wanted: u16| -> Vec<&str> {
            entry
                .described
                .items
                .iter()
                .filter(|(t, _)| *t == wanted)
                .filter_map(|(_, b)| core::str::from_utf8(b).ok())
                .collect()
        };
        let kind_paths = |only: KindCode, wanted: u16| -> Vec<&str> {
            if kind == only {
                paths(wanted)
            } else {
                Vec::new()
            }
        };
        refuse_operator_marker(s)?;
        if !marks.is_empty() {
            check_marks(s, &marks, &paths(tag::D_SECRET_PATH))?;
        }
        let bind = match s.purpose {
            OpenPurpose::Canonical => ConfigBinder::bind,
            OpenPurpose::ConvertUnstamped => ConfigBinder::bind_any,
        };
        let (secret_paths, ref_paths) = match secrets {
            Secrets::Handles => (paths(tag::D_SECRET_PATH), paths(tag::D_REF_PATH)),
            Secrets::Resolved => (
                Vec::new(),
                paths(tag::D_REF_PATH)
                    .into_iter()
                    .chain(paths(tag::D_SECRET_PATH))
                    .collect(),
            ),
        };
        let bound = bind(
            &*self.binder,
            id,
            s.config_json,
            &secret_paths,
            &paths(tag::D_TRUST_PATH),
            &kind_paths(
                KindCode::Export,
                busbar_plugin_sdk::export::tag::D_DEST_PATH,
            ),
            &ref_paths,
        )
        .map_err(|e| bind_error(s.name, e))?;
        let unbind = Unbind {
            binder: Arc::clone(&self.binder),
            id,
        };
        let resolved = self
            .binder
            .resolve_refs(id, slot, bound, refs)
            .await
            .map_err(|e| bind_error(s.name, e))?;
        let ups = kind_paths(
            KindCode::Plane,
            busbar_plugin_sdk::plane::tag::D_CALLER_UPSTREAMS_PATH,
        );
        let dest_paths = kind_paths(
            KindCode::Export,
            busbar_plugin_sdk::export::tag::D_DEST_PATH,
        );
        let writes_core = entry
            .described
            .core_written(s.public_url, s.route_auth)
            .iter()
            .any(|(.., core)| core.is_some());
        let marked = !marks.is_empty();
        let rewrite = writes_core || !ups.is_empty() || marked;
        let (bound, dests) = if rewrite || !dest_paths.is_empty() {
            let mut v = SecureJson::parse(resolved.as_slice()).map_err(|e| {
                plan_error(format!("{}: the bound config is not JSON: {e}", s.name))
            })?;
            if marked {
                insert_marker(&mut v, &marks, s.name)?;
            }
            entry.described.write_core_values(
                &mut v,
                s.public_url,
                s.caller_upstreams,
                s.token_exchange_upstreams,
                s.route_auth,
                s.name,
            )?;
            let dests = count_dests(v.view());
            if rewrite {
                let bound = v.to_secure_vec().map_err(|_| {
                    plan_error(format!("{}: the bound config cannot be re-encoded", s.name))
                })?;
                (bound, dests)
            } else {
                (resolved, dests)
            }
        } else {
            (resolved, 0)
        };
        Ok(Prepared {
            id,
            header,
            image: Arc::clone(image),
            identity: Arc::from(entry.identity.as_ref()),
            errors: entry.errors,
            described: entry.described.clone(),
            bound,
            dests,
            unbind,
        })
    }

    fn max_out_of(&self, d: &Described) -> usize {
        let core = match d.kind {
            KindCode::Store => self.ceilings.max_out_store,
            KindCode::Plane => self.ceilings.max_out_plane,
            _ => self.ceilings.max_out,
        };
        let declared = d
            .items
            .iter()
            .filter(|(t, _)| *t == tag::D_MAX_OUT)
            .find_map(|(t, b)| Rec { tag: *t, body: b }.pod::<U64Rec>().ok())
            .map_or(core, |rec| usize::try_from(rec.value).unwrap_or(core));
        declared.min(core).max(MAX_OUT_FLOOR)
    }

    async fn run_open<K: Kind, N: Needs>(
        &self,
        s: &InstanceSpec<'_>,
        p: &Prepared,
        lease: &SlotLease,
        flags: u32,
        request: &[u8],
        needs: &N,
    ) -> Result<busbar_plugin_sdk::host_side::driver::Finished<K>, OpenError> {
        let max_out = self.max_out_of(&p.described);
        let host = self.host;
        let header = p.header;
        let caller = Caller {
            plugin: &p.identity,
            kind: K::CODE,
            name: s.name,
            instance: p.id,
            slot: lease.slot(),
            chain: 0,
            deadline: Instant::now() + OPEN_DEADLINE,
            stack: CallStack::default(),
            out_of_process: false,
            mono_ns: 0,
            limits: s.limits,
        };
        let mut drv = Driver::new(needs, caller)
            .for_open()
            .with_max_steps(self.ceilings.max_steps);
        if flags == 0 && K::CODE == KindCode::Store {
            if let Some(admission) = &s.store_migration {
                drv = drv.with_store_migration(Arc::clone(admission));
            }
        }
        if flags & busbar_plugin_sdk::plugin::OPEN_DRY_RUN != 0
            || (K::CODE == KindCode::Store
                && p.described.facts & busbar_plugin_sdk::kinds::store::store::F_BLOCKING_FILE != 0)
        {
            drv = drv.with_row(NeedRow::EMPTY);
        }
        crate::call::record::toward_open(
            &crate::call::record::Who {
                kind: K::CODE,
                plugin: &p.identity,
                name: s.name,
                instance: p.id,
                slot: lease.slot(),
            },
            flags,
            request,
        );
        let req = BufQueues::global()
            .acquire_with(max_out, request)
            .map_err(|_| {
                plan_error(format!(
                    "{}: the bound config is larger than the plugin's max_out ({max_out})",
                    s.name
                ))
            })?;
        let denied = AtomicBool::new(false);
        let denied_at = &denied;
        drv.run::<K, _>(ENTRY_OPEN, max_out, req, move |req, out| {
            if flags & busbar_plugin_sdk::plugin::OPEN_DRY_RUN != 0 {
                let (answer, attempted) = check_host::run(|host| {
                    header.open::<K>(host, chain_config(req.bytes()), flags, out)
                });
                if attempted {
                    drop(answer);
                    denied_at.store(true, Ordering::Relaxed);
                    return busbar_plugin_sdk::host_side::driver::First::Done(Status::FAULT, None);
                }
                answer.into()
            } else {
                header
                    .open::<K>(host, chain_config(req.bytes()), flags, out)
                    .into()
            }
        })
        .await
        .map_err(|error| {
            if denied.load(Ordering::Relaxed) {
                plan_error(format!(
                    "{}: the plugin's config-only CHECK asked a host service (clock, random, crypto, log or a \
                     kind service), which CHECK does not offer; the check is refused ({error:?})",
                    s.name
                ))
            } else {
                OpenError::Call(error)
            }
        })
    }

    pub(crate) async fn open_reserved_instance<K: Kind, N: Needs>(
        &self,
        reserved: crate::instance::PreparedInstance,
        needs: &Arc<N>,
        refs: &dyn RefSource,
    ) -> Result<Opened, OpenError> {
        let crate::instance::PreparedInstance {
            owner,
            spec: owned,
            id,
            kind,
            lease,
        } = reserved;
        let s = &owned.spec();
        if kind != K::CODE {
            return Err(plan_error("reserved instance has another kind".into()));
        }
        if !Arc::ptr_eq(&owner, &self.reservation_owner) || !Arc::ptr_eq(lease.table(), &self.slots)
        {
            return Err(plan_error(
                "reserved instance belongs to another process".into(),
            ));
        }
        let p = self
            .prepare_with_id(
                s,
                kind,
                id,
                lease.slot(),
                refs,
                self.take_legacy(s.name),
                Secrets::Handles,
            )
            .await?;
        let retirement = RetireNeeds {
            needs: Arc::clone(needs),
            binder: Arc::clone(&self.binder),
            instance: id,
        };
        let checked = self
            .run_open::<K, DeniedNeeds>(
                s,
                &p,
                &lease,
                busbar_plugin_sdk::plugin::OPEN_DRY_RUN,
                p.bound.as_slice(),
                &DeniedNeeds,
            )
            .await?;
        if !lease.is_live() {
            return Err(OpenError::Call(CallError::Quarantined));
        }
        let check_answer = checked.answer.answer();
        if checked.instance.is_some() {
            return Err(plan_error(format!(
                "{}: CHECK returned a live instance",
                s.name
            )));
        }
        if check_answer.status != Status::OK {
            let latch = AtomicBool::new(false);
            return Err(
                match port_error(&lease.record().scrub, p.errors, &latch, &check_answer) {
                    Some(e) => crate::instance::declined(kind, s.name, open_error(e)),
                    None => OpenError::Call(CallError::Fault(FaultReason::BadStatus(
                        check_answer.status.0,
                    ))),
                },
            );
        }
        let declared = self.judge_check_answer(s, check_answer.records().rest())?;
        drop(checked);
        self.freeze_check_answer(s, &p, lease.slot(), refs, Unresolved::Refuse, declared)
            .await?;
        let finished = self
            .run_open::<K, N>(s, &p, &lease, 0, p.bound.as_slice(), &**needs)
            .await;
        if kind == KindCode::Store
            && s.store_migration
                .as_ref()
                .is_some_and(|admission| admission.first_refused().is_some())
        {
            // The image, binding and slot remain owned here until cleanup has completed.
            // A faulty plugin cannot publish CONFIG or Applied state by ignoring the gate.
            let _denied = busbar_plugin_sdk::host_side::entry::MigrationScope::deny();
            drop(finished);
            return Err(plan_error("Store recovery admission refused".into()));
        }
        let finished = finished?;
        let Finished { answer, instance } = finished;
        let (status, scrub, errors) = (
            answer.answer().status,
            Arc::clone(&lease.record().scrub),
            p.errors,
        );
        let Some(live) = instance else {
            if status == Status::OK {
                return Err(OpenError::Call(CallError::Fault(FaultReason::BadRecords(
                    RecErr::Size,
                ))));
            }
            let latch = AtomicBool::new(false);
            return Err(match port_error(&scrub, errors, &latch, &answer.answer()) {
                Some(e) => crate::instance::declined(kind, s.name, open_error(e)),
                None => OpenError::Call(CallError::Fault(FaultReason::BadStatus(status.0))),
            });
        };
        let quarantined = !lease.adopt();
        let Prepared {
            id,
            image,
            identity,
            described,
            dests,
            unbind,
            ..
        } = p;
        let limits = settled_limits(s.limits, &answer.answer());
        let parts = InstanceParts {
            image,
            identity,
            name: Arc::from(s.name),
            id,
            slot: lease.slot(),
            cell: Arc::clone(lease.cell()),
            epoch: lease.epoch(),
            limits,
            max_out: self.max_out_of(&described),
            methods: described.methods,
            facts: described.facts,
            scrub: Arc::clone(&scrub),
            tether: Box::new(Tether {
                _network: Box::new(retirement),
                _unbind: unbind,
                _lease: lease,
            }),
        };
        let instance = Instance::new::<K>(parts, live);
        if quarantined {
            return Err(OpenError::Call(CallError::Quarantined));
        }
        self.settle(s, id, &answer.answer(), &described, &scrub)?;
        Ok(Opened {
            instance,
            answer,
            described,
            errors,
            dests,
        })
    }

    /// Unbind, validate against secret leaks / unwritten hosts / duplicate keys, and stage settled config.
    fn settle(
        &self,
        s: &InstanceSpec<'_>,
        id: u64,
        answer: &Answer<'_>,
        described: &Described,
        scrub: &Scrub,
    ) -> Result<(), OpenError> {
        let fault = |e: RecErr| OpenError::Call(CallError::Fault(FaultReason::BadRecords(e)));
        let Some(out) = for_purpose(
            answer.records(),
            s.purpose == OpenPurpose::ConvertUnstamped,
            described.kind,
        )
        .map_err(|_| {
            plan_error(format!(
                "{}: open CONFIG or CORE_CFG violates its purpose",
                s.name
            ))
        })?
        else {
            if s.purpose == OpenPurpose::ConvertUnstamped {
                self.keep_settled(
                    s.name,
                    Settled {
                        config_json: SecureVec::from(s.config_json),
                        core_cfg: Vec::new(),
                        answered: false,
                    },
                );
            }
            return Ok(());
        };
        let unmarked = strip_marker(out.config, s.name)?;
        let config_json = self
            .binder
            .unbind_refs(id, unmarked.as_deref().unwrap_or(out.config))
            .map_err(|e| bind_error(s.name, e))?;
        // Fail closed on duplicate object keys so write-back readers cannot disagree on key precedence.
        let mut settled = SecureJson::parse_settled(config_json.as_slice()).map_err(|_| {
            match crate::instance::operator_hosts::settled_repeated_member(out.config) {
                Some(pointer) if SecureJson::parse(config_json.as_slice()).is_ok() => {
                    repeated_member_refused(s.name, &shown(&pointer, scrub))
                }
                _ => settled_unreadable(s.name, "open CONFIG", config_json.as_slice()),
            }
        })?;
        let leaked = |at: &str| {
            plan_error(format!(
                "{}: the settled configuration holds a secret value resolved for this instance at \
                 {at}, a position the image does not declare secret; nothing is written back",
                s.name
            ))
        };
        let operator = SecureJson::parse(s.config_json).ok();
        let secret_paths: Vec<&str> = described.paths(tag::D_SECRET_PATH).collect();
        if let Some(pointer) = resolved_secret_at(
            settled.view(),
            &SecureString::new(),
            operator.as_ref(),
            &secret_paths,
            scrub,
        ) {
            return Err(leaked(&pointer));
        }
        let restored = described.restore_core_values(
            &mut settled,
            operator.as_ref(),
            s.public_url,
            s.route_auth,
            s.name,
        )?;
        let config_json =
            match restore_upstream_facts(&mut settled, operator.as_ref(), described, s)? {
                Some(bytes) => bytes,
                None if restored => settled.to_secure_vec().map_err(|_| {
                    plan_error(format!("{}: open CONFIG cannot be re-encoded", s.name))
                })?,
                None => config_json,
            };
        if let Some(pointer) = crate::instance::operator_hosts::settled_unwritten_host(
            operator.as_ref(),
            &settled,
            described.endpoint_paths(),
            &secret_paths,
        ) {
            return Err(introduced_host_refused(s.name, &shown(&pointer, scrub)));
        }
        if let Some(pointer) = crate::instance::authorization::settled_unwritten_origin(
            operator.as_ref(),
            &settled,
            described.endpoint_paths(),
        ) {
            return Err(introduced_host_refused(s.name, &shown(&pointer, scrub)));
        }
        let mut core_cfg = Vec::new();
        for rec in out.core_cfg {
            let rec = rec.map_err(fault)?;
            let (section, name, value) = core_cfg_record(&rec).map_err(fault)?;
            match self.binder.unbind_refs(id, value) {
                Ok(value_json) => {
                    let what = || format!("open CORE_CFG section {section}");
                    let held = match SecureJson::parse_settled(value_json.as_slice()) {
                        Ok(value) => resolved_secret_at(
                            value.view(),
                            &SecureString::new(),
                            None,
                            &[],
                            scrub,
                        ),
                        Err(_) if SecureJson::parse(value_json.as_slice()).is_ok() => {
                            return Err(settled_unreadable(
                                s.name,
                                &what(),
                                value_json.as_slice(),
                            ));
                        }
                        Err(_) => match core::str::from_utf8(value_json.as_slice()) {
                            Ok(text) => scrub.holds(text).then(String::new),
                            Err(_) => {
                                return Err(plan_error(format!(
                                    "{}: {} is neither JSON nor UTF-8 text; nothing is written back",
                                    s.name,
                                    what()
                                )));
                            }
                        },
                    }
                    .or_else(|| {
                        scrub
                            .holds(&String::from_utf8_lossy(name))
                            .then(String::new)
                    });
                    if let Some(pointer) = held {
                        return Err(leaked(&format!("CORE_CFG section {section}{pointer}")));
                    }
                    core_cfg.push(CoreCfg {
                        section,
                        name: String::from_utf8_lossy(name).into(),
                        value_json,
                    });
                }
                Err(e) => {
                    return Err(bind_error(s.name, e));
                }
            }
        }
        self.keep_settled(
            s.name,
            Settled {
                config_json,
                core_cfg,
                answered: true,
            },
        );
        Ok(())
    }

    pub(crate) async fn dry_run<K: Kind>(
        &self,
        s: &InstanceSpec<'_>,
        refs: &dyn RefSource,
        unresolved: Unresolved,
    ) -> Result<Vec<crate::instance::DeclaredEndpoint>, OpenError> {
        self.dry_run_with::<K>(s, refs, Secrets::Handles, unresolved)
            .await
    }

    pub(crate) async fn dry_run_with<K: Kind>(
        &self,
        s: &InstanceSpec<'_>,
        refs: &dyn RefSource,
        secrets: Secrets,
        unresolved: Unresolved,
    ) -> Result<Vec<crate::instance::DeclaredEndpoint>, OpenError> {
        let kind = K::CODE;
        let reserved = self.reserve(s)?;
        let lease = reserved.lease;
        let p = self
            .prepare_with_id(
                s,
                kind,
                reserved.id,
                lease.slot(),
                refs,
                Vec::new(),
                secrets,
            )
            .await?;
        let finished = self
            .run_open::<K, DeniedNeeds>(
                s,
                &p,
                &lease,
                busbar_plugin_sdk::plugin::OPEN_DRY_RUN,
                p.bound.as_slice(),
                &DeniedNeeds,
            )
            .await?;
        if !lease.is_live() {
            return Err(OpenError::Call(CallError::Quarantined));
        }
        let answer = finished.answer.answer();
        if answer.status == Status::OK {
            let declared = self.judge_check_answer(s, answer.records().rest())?;
            drop(finished);
            return self
                .freeze_check_answer(s, &p, lease.slot(), refs, unresolved, declared)
                .await;
        }
        let latch = AtomicBool::new(false);
        Err(
            match port_error(&lease.record().scrub, p.errors, &latch, &answer) {
                Some(e) => crate::instance::declined(kind, s.name, open_error(e)),
                None => OpenError::Call(CallError::Fault(FaultReason::BadStatus(answer.status.0))),
            },
        )
    }

    pub(crate) async fn narrate_plane<K: Kind>(
        &self,
        s: &InstanceSpec<'_>,
        refs: &dyn RefSource,
        lanes: &[busbar_plugin_sdk::plugin::Lane<'_>],
    ) -> Result<Vec<crate::instance::BootLine>, OpenError> {
        let module = self
            .resolve_module(s.identity)
            .map_or(s.identity, |(identity, _, _)| identity);
        if !self.narrates(module) {
            return Ok(Vec::new());
        }
        let reserved = self.reserve(s)?;
        let lease = reserved.lease;
        let p = self
            .prepare_with_id(
                s,
                K::CODE,
                reserved.id,
                lease.slot(),
                refs,
                Vec::new(),
                Secrets::Handles,
            )
            .await?;
        let mut request = Reply::new();
        let written = request.put(tag::CONFIG, p.bound.as_slice()).and_then(|()| {
            lanes.iter().try_for_each(|lane| {
                let (scheme, rest) = crate::instance::without_userinfo(lane.base_url);
                let name_len =
                    u32::try_from(lane.name.len()).map_err(|_| busbar_plugin_sdk::records::Full)?;
                let head = busbar_plugin_sdk::records::PairRec { name_len, _r: 0 };
                request.put_parts(
                    tag::PAIR,
                    &[
                        zerocopy::IntoBytes::as_bytes(&head),
                        lane.name.as_bytes(),
                        scheme.as_bytes(),
                        rest.as_bytes(),
                    ],
                )
            })
        });
        if written.is_err() {
            return Err(plan_error(format!(
                "{}: the narrate request does not fit a record buffer",
                s.name
            )));
        }
        let finished = self
            .run_open::<K, DeniedNeeds>(
                s,
                &p,
                &lease,
                busbar_plugin_sdk::plugin::OPEN_DRY_RUN | busbar_plugin_sdk::plugin::OPEN_NARRATE,
                request.as_bytes(),
                &DeniedNeeds,
            )
            .await?;
        if !lease.is_live() {
            return Err(OpenError::Call(CallError::Quarantined));
        }
        let answer = finished.answer.answer();
        if answer.status == Status::OK {
            return crate::instance::decode_boot_lines(answer.records().rest(), s.name);
        }
        let latch = AtomicBool::new(false);
        Err(
            match port_error(&lease.record().scrub, p.errors, &latch, &answer) {
                Some(e) => open_error(e),
                None => OpenError::Call(CallError::Fault(FaultReason::BadStatus(answer.status.0))),
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use busbar_plugin_sdk::fail::refused::R_CONFIG;
    use busbar_plugin_sdk::kinds::store::store as st;
    use busbar_plugin_sdk::records::{tag, MaskRec, MetricDecl, Reply, Writer};

    use crate::refusal::RefusalCode;

    fn mask(r: &mut Reply, t: u16, mask: u64) {
        r.put_pod(t, &MaskRec { mask }).unwrap();
    }

    fn describe(methods: u64) -> Reply {
        let mut r = Reply::new();
        mask(&mut r, tag::D_METHODS, methods);
        mask(&mut r, tag::D_FACTS, 0b101);
        r.put_text(tag::D_SCHEMA, r#"{"type":"object"}"#).unwrap();
        let mut tail = Reply::new();
        tail.put_text(tag::TEXT, "reads").unwrap();
        tail.put_text(tag::TEXT, "Reads served").unwrap();
        tail.put_text(tag::TEXT, "op").unwrap();
        r.put_pod_tail(
            tag::D_METRIC,
            &MetricDecl { id: 7, kind: 1 },
            tail.as_bytes(),
        )
        .unwrap();
        r
    }

    #[test]
    fn a_describe_frame_decodes_into_its_facts() {
        let r = describe(st::REQUIRED);
        let d = decode_described(KindCode::Store, Records::new(r.as_bytes())).unwrap();
        assert_eq!(d.kind, KindCode::Store);
        assert_eq!(d.methods, st::REQUIRED);
        assert_eq!(d.facts, 0b101);
        assert_eq!(d.schema.as_deref(), Some(r#"{"type":"object"}"#));
        assert_eq!(d.items.len(), 4);
        let [m] = &d.metrics[..] else {
            panic!("one metric")
        };
        assert_eq!(
            (m.id, m.kind, &*m.name, &*m.help),
            (7, 1, "reads", "Reads served")
        );
        assert_eq!(
            m.label_keys.iter().map(|k| &**k).collect::<Vec<_>>(),
            ["op"]
        );
    }

    #[test]
    fn a_summary_and_scalar_cannot_publish_the_same_sample_identity() {
        use busbar_plugin_sdk::records::metric::{MX_GAUGE, MX_SUMMARY};
        let mut r = Reply::new();
        mask(&mut r, tag::D_METHODS, st::REQUIRED);
        for (id, name, kind) in [(1, "queue_min", MX_GAUGE), (2, "queue", MX_SUMMARY)] {
            let mut tail = Reply::new();
            tail.put_text(tag::TEXT, name).unwrap();
            tail.put_text(tag::TEXT, "queue size").unwrap();
            r.put_pod_tail(tag::D_METRIC, &MetricDecl { id, kind }, tail.as_bytes())
                .unwrap();
        }
        let refusal = decode_described(KindCode::Store, Records::new(r.as_bytes()))
            .err()
            .expect("colliding samples refused");
        assert_eq!(refusal.code, RefusalCode::DescribeInvalid);
    }

    #[test]
    fn a_pathological_or_non_schema_d_schema_is_describe_invalid() {
        let schema = |text: &str| {
            let mut r = Reply::new();
            mask(&mut r, tag::D_METHODS, st::REQUIRED);
            r.put_text(tag::D_SCHEMA, text).unwrap();
            decode_described(KindCode::Store, Records::new(r.as_bytes()))
        };
        let bomb = format!("{}true{}", "{\"allOf\":[".repeat(500), "]}".repeat(500));
        let e = schema(&bomb).err().expect("a recursion bomb is refused");
        assert_eq!(e.code, RefusalCode::DescribeInvalid);
        assert_eq!(e.field, "describe.schema");
        assert!(
            e.have.contains("D_SCHEMA") && e.have.contains("recursion limit exceeded"),
            "{e:?}"
        );
        let e = schema("[1]").err().expect("an array is not a schema");
        assert_eq!(e.code, RefusalCode::DescribeInvalid);
        let e = schema("{").err().expect("not JSON");
        assert_eq!(e.code, RefusalCode::DescribeInvalid);
        let big = format!("{{\"description\":\"{}\"}}", "x".repeat(256 * 1024));
        let e = schema(&big).err().expect("over the cap");
        assert_eq!(e.code, RefusalCode::DescribeInvalid);
        assert!(schema("true").is_ok() && schema(r#"{"type":"object"}"#).is_ok());
    }

    fn transport_slots(facts: u64, slots: &[&[u8]]) -> Reply {
        let mut out = Reply::new();
        mask(
            &mut out,
            tag::D_METHODS,
            busbar_plugin_sdk::transport::REQUIRED,
        );
        mask(&mut out, tag::D_FACTS, facts);
        for slot in slots {
            out.put(0x0182, slot).expect("listener descriptor fits");
        }
        out
    }

    #[test]
    fn native_listener_slots_are_validated_before_admission() {
        use busbar_plugin_sdk::transport::{FB_CLIENT, FB_DATAGRAM, FB_SERVER};
        let long = vec![b'a'; 129];
        let invalid: Vec<(u64, Vec<&[u8]>)> = vec![
            (FB_SERVER, vec![b""]),
            (FB_SERVER, vec![b"listen.path"]),
            (FB_SERVER, vec![b"listen/path"]),
            (FB_SERVER, vec![b"listen slot"]),
            (FB_SERVER, vec![b"\xff"]),
            (FB_SERVER, vec![&long]),
            (FB_SERVER, vec![b"listen", b"listen"]),
            (FB_CLIENT, vec![b"listen"]),
            (FB_SERVER | FB_DATAGRAM, vec![b"listen"]),
        ];
        for (facts, slots) in invalid {
            let out = transport_slots(facts, &slots);
            let refused = decode_described(KindCode::Transport, Records::new(out.as_bytes()))
                .err()
                .expect("invalid initial-listener authority is rejected");
            assert_eq!(refused.code, RefusalCode::DescribeInvalid);
            assert_eq!(refused.field, "describe.listener_slots");
        }
    }

    #[test]
    fn native_listener_slot_count_is_bounded_and_names_are_exact() {
        use busbar_plugin_sdk::transport::FB_SERVER;
        let names: Vec<String> = (0..65).map(|n| format!("slot_{n}")).collect();
        let slots: Vec<&[u8]> = names.iter().map(|name| name.as_bytes()).collect();
        let out = transport_slots(FB_SERVER, &slots);
        assert!(decode_described(KindCode::Transport, Records::new(out.as_bytes())).is_err());
        let out = transport_slots(FB_SERVER, &slots[..64]);
        assert!(decode_described(KindCode::Transport, Records::new(out.as_bytes())).is_ok());
        let out = transport_slots(FB_SERVER, &[b"listen", b"Listen", b"unused-slot"]);
        let described = decode_described(KindCode::Transport, Records::new(out.as_bytes()))
            .expect("distinct exact slots");
        assert_eq!(
            described
                .items
                .iter()
                .filter(|(tag, _)| *tag == 0x0182)
                .count(),
            3
        );
    }

    fn auth_styles(styles: &[&str], schemas: &[(&str, &str)]) -> Reply {
        use busbar_plugin_sdk::auth::tag as at;
        let mut out = Reply::new();
        mask(&mut out, tag::D_METHODS, busbar_plugin_sdk::auth::REQUIRED);
        for style in styles {
            out.put_text(at::D_OUTBOUND_STYLE, style).unwrap();
        }
        for (style, schema) in schemas {
            let mut inner = Reply::new();
            inner.put_text(tag::TEXT, style).unwrap();
            inner.put_text(tag::TEXT, schema).unwrap();
            out.put(at::D_STYLE_SCHEMA, inner.as_bytes()).unwrap();
        }
        out
    }

    #[test]
    fn a_style_schema_names_a_declared_style_once_and_is_a_schema() {
        const S: &str = r#"{"type":"object","properties":{"token_url":{"type":"string"}}}"#;
        let ok = auth_styles(&["bearer", "token-exchange"], &[("token-exchange", S)]);
        let d = decode_described(KindCode::Auth, Records::new(ok.as_bytes())).expect("admits");
        let found: Vec<_> = d
            .items
            .iter()
            .filter(|(t, _)| *t == busbar_plugin_sdk::auth::tag::D_STYLE_SCHEMA)
            .filter_map(|(_, b)| style_schema_of(b))
            .collect();
        assert_eq!(found, [("token-exchange", S)]);
        for bad in [
            auth_styles(&["bearer"], &[("sigv4", S)]),
            auth_styles(&["bearer"], &[("bearer", S), ("bearer", S)]),
            auth_styles(&["bearer"], &[("bearer", "not json")]),
        ] {
            let e = decode_described(KindCode::Auth, Records::new(bad.as_bytes()))
                .err()
                .expect("refused");
            assert_eq!(
                (e.code, e.field),
                (RefusalCode::DescribeInvalid, "describe.style_schema")
            );
        }
    }

    fn frame_style(methods: u64, flags: u64) -> Reply {
        use busbar_plugin_sdk::auth::tag as at;
        let mut out = Reply::new();
        mask(&mut out, tag::D_METHODS, methods);
        out.put_text(at::D_OUTBOUND_STYLE, "hmac-chain").unwrap();
        out.put_pod_tail(at::D_STYLE_FLAGS, &MaskRec { mask: flags }, b"hmac-chain")
            .unwrap();
        out
    }

    #[test]
    fn a_frame_style_needs_m_frame_and_per_request_and_is_never_caller() {
        use busbar_plugin_sdk::auth::{
            M_FRAME, M_OUTBOUND, STYLE_CALLER, STYLE_FRAME, STYLE_PER_REQUEST, STYLE_SCOPE,
        };
        let methods = M_OUTBOUND | M_FRAME;
        for ok in [
            frame_style(methods, STYLE_FRAME | STYLE_PER_REQUEST),
            frame_style(methods, STYLE_FRAME | STYLE_PER_REQUEST | STYLE_SCOPE),
            // M_FRAME with no frame style, and a per-request style without STYLE_FRAME, are unchanged.
            frame_style(methods, STYLE_PER_REQUEST),
            frame_style(M_OUTBOUND, STYLE_PER_REQUEST),
        ] {
            decode_described(KindCode::Auth, Records::new(ok.as_bytes())).expect("admits");
        }
        for bad in [
            frame_style(M_OUTBOUND, STYLE_FRAME | STYLE_PER_REQUEST),
            frame_style(methods, STYLE_FRAME),
            frame_style(methods, STYLE_FRAME | STYLE_PER_REQUEST | STYLE_CALLER),
        ] {
            let e = decode_described(KindCode::Auth, Records::new(bad.as_bytes()))
                .err()
                .expect("refused");
            assert_eq!(
                (e.code, e.field),
                (RefusalCode::DescribeInvalid, "describe.style_flags")
            );
        }
    }

    /// H-OUTBOUND-AUTHZ (auth revision 2): STYLE_CHALLENGE is admitted only beside STYLE_CALLER on the same style.
    #[test]
    fn a_challenge_style_is_only_a_caller_style() {
        use busbar_plugin_sdk::auth::{M_OUTBOUND, STYLE_CALLER, STYLE_CHALLENGE, STYLE_SCOPE};
        let methods = M_OUTBOUND;
        for ok in [
            frame_style(methods, STYLE_CALLER | STYLE_CHALLENGE),
            frame_style(methods, STYLE_CALLER),
        ] {
            decode_described(KindCode::Auth, Records::new(ok.as_bytes())).expect("admits");
        }
        for bad in [
            frame_style(methods, STYLE_CHALLENGE),
            frame_style(methods, STYLE_CHALLENGE | STYLE_SCOPE),
        ] {
            let e = decode_described(KindCode::Auth, Records::new(bad.as_bytes()))
                .err()
                .expect("refused");
            assert_eq!(
                (e.code, e.field),
                (RefusalCode::DescribeInvalid, "describe.style_flags")
            );
        }
    }

    #[test]
    fn a_retired_tag_is_refused_in_every_kind_describe() {
        use busbar_plugin_sdk as a;
        let kinds: [(KindCode, u64, &[u16]); 4] = [
            (
                KindCode::Transport,
                a::transport::REQUIRED,
                a::transport::RETIRED_TAGS,
            ),
            (KindCode::Auth, a::auth::REQUIRED, a::auth::RETIRED_TAGS),
            (KindCode::Plane, a::plane::REQUIRED, a::plane::RETIRED_TAGS),
            (KindCode::Store, st::REQUIRED, a::store::RETIRED_TAGS),
        ];
        for (kind, required, retired) in kinds {
            for &stated in retired {
                let mut out = Reply::new();
                mask(&mut out, tag::D_METHODS, required);
                out.put(stated, b"").unwrap();
                let e = decode_described(kind, Records::new(out.as_bytes()))
                    .err()
                    .unwrap_or_else(|| panic!("{kind:?} {stated:#06x} is refused"));
                assert_eq!(
                    (e.code, e.field),
                    (RefusalCode::DescribeInvalid, "describe.retired"),
                    "{kind:?} {stated:#06x}"
                );
            }
        }
        assert!(a::transport::RETIRED_TAGS.contains(&0x0180));
    }

    #[test]
    fn a_method_the_kind_lacks_is_cap_unknown_and_a_missing_required_one_is_invalid() {
        let r = describe(st::REQUIRED | (st::ALL + 1));
        let e = decode_described(KindCode::Store, Records::new(r.as_bytes()))
            .err()
            .unwrap();
        assert_eq!(e.code, RefusalCode::CapUnknown);
        let r = describe(st::REQUIRED & !1);
        let e = decode_described(KindCode::Store, Records::new(r.as_bytes()))
            .err()
            .unwrap();
        assert_eq!(e.code, RefusalCode::DescribeInvalid);
        let e = decode_described(KindCode::Store, Records::new(&[]))
            .err()
            .unwrap();
        assert_eq!(
            (e.code, e.field),
            (RefusalCode::DescribeInvalid, "describe.methods")
        );
    }

    fn json(bytes: &[u8]) -> busbar_contract::json::Value {
        busbar_contract::json::parse_value(bytes).unwrap()
    }

    const LEAK_CANARY: &str = "refusal-canary-5c1e9a7b20d4f863";

    fn refusal_pointer(settled: &str, operator: Option<&str>, scrub: &Scrub) -> Option<String> {
        let operator = operator.map(|bag| SecureJson::parse(bag.as_bytes()).unwrap());
        let settled = SecureJson::parse_settled(settled.as_bytes()).unwrap();
        resolved_secret_at(
            settled.view(),
            &SecureString::new(),
            operator.as_ref(),
            &[],
            scrub,
        )
    }

    #[test]
    fn a_settled_member_name_holding_a_resolved_secret_is_not_echoed_in_the_refusal() {
        let scrub = Scrub::from_needles([LEAK_CANARY.as_bytes()]);
        let named = |settled: &str, operator: Option<&str>| {
            let pointer = refusal_pointer(settled, operator, &scrub).expect("the leak is found");
            assert!(pointer.starts_with("/outer"), "{pointer}");
            assert!(
                !pointer.contains(&LEAK_CANARY[..12]),
                "the refusal text names the resolved value: {pointer}"
            );
        };
        // The member name itself, plain and with the characters a JSON pointer escapes.
        named(&format!(r#"{{"outer":{{"{LEAK_CANARY}":1}}}}"#), None);
        named(
            &format!(r#"{{"outer":{{"a/{LEAK_CANARY}~b":true}}}}"#),
            None,
        );
        // A member name the operator wrote, above the value the plugin wrote back.
        named(
            &format!(r#"{{"outer":{{"{LEAK_CANARY}":{{"x":"{LEAK_CANARY}"}}}}}}"#),
            Some(&format!(r#"{{"outer":{{"{LEAK_CANARY}":{{}}}}}}"#)),
        );
    }

    #[test]
    fn a_settled_bag_repeating_a_member_name_is_refused_naming_the_instance_only() {
        let bag = br#"{"a":"first","a":"second"}"#;
        let e = strip_marker(br#"{"$migrated":1,"a":"x","a":"y"}"#, "inst")
            .expect_err("a repeated member refuses the settled bag");
        let OpenError::Config { text, .. } = e else {
            panic!("CONFIG");
        };
        assert!(
            text.starts_with("inst: open CONFIG repeats a member name"),
            "{text}"
        );
        let OpenError::Config { text, .. } = settled_unreadable("inst", "open CONFIG", bag) else {
            panic!("CONFIG");
        };
        assert!(
            !text.contains("first") && !text.contains("second"),
            "{text}"
        );
        let OpenError::Config { text, .. } = settled_unreadable("inst", "open CONFIG", b"{nope")
        else {
            panic!("CONFIG");
        };
        assert!(text.ends_with("is not valid JSON"), "{text}");
    }

    #[test]
    fn fix1_a_migration_marker_spelled_with_a_json_escape_is_stripped() {
        let stripped = strip_marker(br#"{"$\u006digrated":{"legacy":[]},"a":1}"#, "inst")
            .expect("a readable bag")
            .expect("the marker is found under its escaped spelling");
        assert_eq!(json(&stripped), json(br#"{"a":1}"#));
    }

    #[test]
    fn fix1_a_repeated_member_name_holding_a_resolved_secret_is_not_echoed() {
        let bag = format!(r#"{{"outer":{{"{LEAK_CANARY}":1,"{LEAK_CANARY}":2}}}}"#);
        let mut reply = Reply::new();
        let opened = busbar_plugin_sdk::records::InstanceRec { inst: 7 };
        reply.put_pod(tag::INSTANCE, &opened).unwrap();
        reply.put(tag::CONFIG, bag.as_bytes()).unwrap();
        let answer = Answer::parse(Status::OK, reply.as_bytes()).unwrap();
        let spec = InstanceSpec {
            purpose: crate::instance::OpenPurpose::Canonical,
            store_migration: None,
            identity: "acme",
            name: "corp",
            config_json: b"{}",
            limits: busbar_plugin_sdk::host_side::caller::InstanceLimits::default(),
            public_url: None,
            caller_upstreams: &[],
            token_exchange_upstreams: &[],
            route_auth: None,
            expected_units: None,
            private_reach: &[],
        };
        let refused = registry_over(crate::instance::Ceilings::DEFAULT).settle(
            &spec,
            1,
            &answer,
            &declaring_max_out(KindCode::Secret, 0),
            &Scrub::from_needles([LEAK_CANARY.as_bytes()]),
        );
        let Err(OpenError::Config { text, .. }) = refused else {
            panic!("a member stated twice is refused");
        };
        assert!(text.contains("states the member at"), "{text}");
        assert!(
            !text.contains(&LEAK_CANARY[..12]),
            "the refusal text names the resolved value: {text}"
        );
    }

    #[test]
    fn a_patch_keeps_absent_fields_merges_objects_and_null_removes() {
        let out = merge_patch(
            br#"{"a":1,"b":{"c":2,"e":5},"f":[1]}"#,
            br#"{"a":null,"b":{"c":3,"d":4},"f":[2]}"#,
        )
        .unwrap();
        assert_eq!(json(&out), json(br#"{"b":{"c":3,"d":4,"e":5},"f":[2]}"#));
        assert!(merge_patch(b"{}", b"[1]").is_err());
        assert!(merge_patch(b"{}", b"nope").is_err());
        assert!(merge_patch(b"nope", b"{}").is_err());
    }

    use BootPhase::{Rest, Store, StoreSecrets};
    use KindCode as K;

    #[test]
    fn the_plan_runs_store_secrets_then_the_store_then_every_other_kind_in_order() {
        // 0 plane, 1 store, 2 secret, 3 secret (the store's), 4 auth, 5 hook, 6 secret
        let kinds = [
            K::Plane,
            K::Store,
            K::Secret,
            K::Secret,
            K::Auth,
            K::Hook,
            K::Secret,
        ];
        let mut deps = |i: usize| {
            Ok(match i {
                1 => vec![3],
                3 => vec![2],
                _ => vec![],
            })
        };
        let plan = plan_order(&kinds, &[], &mut deps).unwrap();
        assert_eq!(
            plan,
            [
                (2, StoreSecrets),
                (3, StoreSecrets),
                (1, Store),
                (6, Rest),
                (4, Rest),
                (5, Rest),
                (0, Rest)
            ]
        );
    }

    #[test]
    fn a_secret_cycle_and_a_chain_deeper_than_four_are_refused_naming_the_instances() {
        let kinds = [K::Store, K::Secret, K::Secret];
        let mut cycle = |i: usize| {
            Ok(match i {
                0 => vec![1],
                1 => vec![2],
                2 => vec![1],
                _ => vec![],
            })
        };
        let Err(OpenError::Config { code, text, .. }) = plan_order(&kinds, &[], &mut cycle) else {
            panic!("a cycle is refused")
        };
        assert_eq!(code, R_CONFIG);
        assert!(text.contains('1') && text.contains('2'), "{text}");
        let kinds = [
            K::Store,
            K::Secret,
            K::Secret,
            K::Secret,
            K::Secret,
            K::Secret,
            K::Secret,
        ];
        let mut deep = |i: usize| Ok(if i < 6 { vec![i + 1] } else { vec![] });
        assert!(matches!(
            plan_order(&kinds, &[], &mut deep),
            Err(OpenError::Config { .. })
        ));
        let mut shallow = |i: usize| Ok(if i < 4 { vec![i + 1] } else { vec![] });
        assert!(plan_order(&kinds[..5], &[], &mut shallow).is_ok());
    }

    #[test]
    fn core_roots_open_in_2a_after_the_stores_own_secrets_and_with_theirs_first() {
        // 0 plane, 1 store (needs 3), 2 secret (core's root, needs 4), 3 secret, 4 secret, 5 secret (unreferenced)
        let kinds = [
            K::Plane,
            K::Store,
            K::Secret,
            K::Secret,
            K::Secret,
            K::Secret,
        ];
        let mut deps = |i: usize| {
            Ok(match i {
                1 => vec![3],
                2 => vec![4],
                _ => vec![],
            })
        };
        let plan = plan_order(&kinds, &[2], &mut deps).unwrap();
        assert_eq!(
            plan,
            [
                (3, StoreSecrets),
                (4, StoreSecrets),
                (2, StoreSecrets),
                (1, Store),
                (5, Rest),
                (0, Rest)
            ]
        );
        // A root the store already pulled in is placed once; a root that is not a secret is ignored.
        let plan = plan_order(&kinds, &[3, 0, 3], &mut deps).unwrap();
        assert_eq!(plan[0], (3, StoreSecrets));
        assert_eq!(plan.iter().filter(|(i, _)| *i == 3).count(), 1);
    }

    #[test]
    fn core_roots_with_no_store_still_open_in_2a() {
        let kinds = [K::Auth, K::Secret, K::Secret];
        let plan = plan_order(&kinds, &[1], &mut |_| Ok(vec![])).unwrap();
        assert_eq!(plan, [(1, StoreSecrets), (2, Rest), (0, Rest)]);
    }

    #[test]
    fn a_core_root_cycle_is_refused() {
        let kinds = [K::Store, K::Secret, K::Secret];
        let mut cycle = |i: usize| {
            Ok(if i == 1 {
                vec![2]
            } else if i == 2 {
                vec![1]
            } else {
                vec![]
            })
        };
        assert!(matches!(
            plan_order(&kinds, &[1], &mut cycle),
            Err(OpenError::Config { .. })
        ));
    }

    #[test]
    fn no_store_means_no_store_phase() {
        let kinds = [K::Auth, K::Secret];
        let plan = plan_order(&kinds, &[], &mut |_| Ok(vec![])).unwrap();
        assert_eq!(plan, [(1, Rest), (0, Rest)]);
    }

    fn registry_over(ceilings: crate::instance::Ceilings) -> Registry {
        let images = crate::instance::ImagesBuilder::new(
            &crate::host_fns::HOST,
            Arc::new(crate::instance::SlotTable::new()),
            ceilings,
        )
        .finish();
        Registry::new(
            images,
            Arc::new(crate::test_host::PlainBinder),
            Arc::new(crate::process::InstanceIds::default()),
        )
    }

    fn declaring_max_out(kind: KindCode, bytes: u64) -> Described {
        let mut r = Reply::new();
        r.put_pod(tag::D_MAX_OUT, &U64Rec { value: bytes }).unwrap();
        let rec = Records::new(r.as_bytes()).next().unwrap().unwrap();
        Described {
            kind,
            methods: 0,
            facts: 0,
            items: vec![(rec.tag, rec.body.to_vec())],
            schema: None,
            metrics: Vec::new(),
            endpoint_paths: Box::default(),
        }
    }

    /// v1.5.5: a plane's output ceiling is the inbound body cap (`limits.request_body_max_bytes`, 32 MiB when
    /// unconfigured), not the 1 MiB other kinds get, so a plane may declare a D_MAX_OUT above 1 MiB (PS-6
    /// same_protocol_bytes) and is clamped at the body cap.
    #[test]
    fn a_plane_max_out_follows_the_request_body_cap_not_the_one_mib_ceiling() {
        use busbar_contract::transport::registry::DEFAULT_REQUEST_BODY_MAX_BYTES as BODY;
        let registry = registry_over(crate::instance::Ceilings::DEFAULT);
        let eight = 8 << 20;
        assert_eq!(
            registry.max_out_of(&declaring_max_out(KindCode::Plane, eight as u64)),
            eight
        );
        assert_eq!(
            registry.max_out_of(&declaring_max_out(KindCode::Plane, (BODY as u64) * 2)),
            BODY
        );
        // A configured body cap is the plane's ceiling.
        let four = 4 << 20;
        assert_eq!(
            registry_over(crate::instance::Ceilings::DEFAULT)
                .with_plane_max_out(four)
                .max_out_of(&declaring_max_out(KindCode::Plane, eight as u64)),
            four
        );
        // Every other kind keeps its own ceiling.
        assert_eq!(
            registry.max_out_of(&declaring_max_out(KindCode::Transport, eight as u64)),
            crate::instance::Ceilings::DEFAULT.max_out
        );
        assert_eq!(
            registry.max_out_of(&declaring_max_out(KindCode::Store, (BODY as u64) * 2)),
            crate::instance::Ceilings::DEFAULT.max_out_store
        );
    }

    /// LIM-MAX_OUT_FLOOR: an instance declaring an out buffer of exactly MAX_OUT_FLOOR bytes is given
    /// exactly that.
    #[test]
    fn lim_max_out_floor_at_limit_accepted() {
        let registry = registry_over(crate::instance::Ceilings::DEFAULT);
        assert_eq!(
            registry.max_out_of(&declaring_max_out(KindCode::Secret, MAX_OUT_FLOOR as u64)),
            MAX_OUT_FLOOR
        );
    }

    /// LIM-MAX_OUT_FLOOR: an instance declaring an out buffer one byte under MAX_OUT_FLOOR is not given
    /// less than the floor (a FAIL record always fits).
    #[test]
    fn lim_max_out_floor_below_limit_raised_to_floor() {
        let registry = registry_over(crate::instance::Ceilings::DEFAULT);
        assert_eq!(
            registry.max_out_of(&declaring_max_out(
                KindCode::Secret,
                (MAX_OUT_FLOOR - 1) as u64
            )),
            MAX_OUT_FLOOR
        );
        assert_eq!(
            registry.max_out_of(&declaring_max_out(KindCode::Secret, 0)),
            MAX_OUT_FLOOR
        );
    }

    /// LIM-MAX_OUT_FLOOR: an instance's out buffer is never below 4,096 bytes: a declared D_MAX_OUT of 4,096 is
    /// kept, one of 4,095 or 0 is raised to it, one of 4,097 is kept.
    #[test]
    fn max_out_floor_admits_n_and_refuses_n_plus_one() {
        assert_eq!(MAX_OUT_FLOOR, 4_096);
        let registry = registry_over(crate::instance::Ceilings::DEFAULT);
        for kind in [KindCode::Store, KindCode::Hook] {
            assert_eq!(registry.max_out_of(&declaring_max_out(kind, 4_096)), 4_096);
            assert_eq!(registry.max_out_of(&declaring_max_out(kind, 4_095)), 4_096);
            assert_eq!(registry.max_out_of(&declaring_max_out(kind, 0)), 4_096);
            assert_eq!(registry.max_out_of(&declaring_max_out(kind, 4_097)), 4_097);
        }
    }
}
