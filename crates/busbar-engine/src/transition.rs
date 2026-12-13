// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Principal-namespace transition CLI workflows (`--principal-transition`) and
//! `release-engine` contract pin enforcement (`pins/*.pin`, matching `rc1` `RELEASE_KIND=rc|final`).

use std::fmt::Write as _;
use std::sync::Arc;

use busbar_plugin_sdk::yaml::{self, prelude::*};

use crate::store::{CoreStore, PendingMode};

const FAILURE: u8 = 1;
const USAGE: u8 = 2;

#[cfg(feature = "release-engine")]
const fn pin_has_line(text: &str, first: u32, second: u32, wire: u64) -> bool {
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let mut f: u32 = 0;
        let f_start = i;
        while i < b.len() && b[i] != b'.' && b[i] != b'\n' {
            if !b[i].is_ascii_digit() {
                break;
            }
            f = f.wrapping_mul(10).wrapping_add((b[i] - b'0') as u32);
            i += 1;
        }
        if i == f_start || i >= b.len() || b[i] != b'.' {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            i += (i < b.len()) as usize;
            continue;
        }
        i += 1;
        let mut s: u32 = 0;
        let s_start = i;
        while i < b.len() && b[i] != b' ' && b[i] != b'\n' {
            if !b[i].is_ascii_digit() {
                break;
            }
            s = s.wrapping_mul(10).wrapping_add((b[i] - b'0') as u32);
            i += 1;
        }
        if i > s_start && i + 19 <= b.len() && b[i] == b' ' && b[i + 1] == b'0' && b[i + 2] == b'x'
        {
            let (mut w, mut ok, mut k) = (0u64, true, 0);
            while k < 16 {
                let c = b[i + 3 + k];
                let nib = match c {
                    b'0'..=b'9' => (c - b'0') as u64,
                    b'a'..=b'f' => (c - b'a' + 10) as u64,
                    _ => {
                        ok = false;
                        0
                    }
                };
                w = (w << 4) | nib;
                k += 1;
            }
            let end = i + 19 == b.len() || matches!(b[i + 19], b' ' | b'\n' | b'\r' | b'\t');
            if ok && end && f == first && s == second && w == wire {
                return true;
            }
        }
        while i < b.len() && b[i] != b'\n' {
            i += 1;
        }
        i += (i < b.len()) as usize;
    }
    false
}

#[cfg(feature = "release-engine")]
const fn is_bound_release() -> bool {
    match option_env!("RELEASE_KIND") {
        Some(k) => {
            let b = k.as_bytes();
            (b.len() == 2 && b[0] == b'r' && b[1] == b'c')
                || (b.len() == 5
                    && b[0] == b'f'
                    && b[1] == b'i'
                    && b[2] == b'n'
                    && b[3] == b'a'
                    && b[4] == b'l')
        }
        None => false,
    }
}

/// Compile-time release-engine contract pin check (matching `rc1` `plugin-loader/src/released.rs`):
/// bound only on `RELEASE_KIND=rc|final` builds; dev builds compile every feature cleanly.
#[cfg(feature = "release-engine")]
const _: () = {
    use busbar_plugin_sdk::{fp, stamp, types::KindCode, versions};
    if is_bound_release() {
        assert!(
            pin_has_line(
                include_str!("../../../pins/core.pin"),
                stamp::CORE,
                stamp::CORE_MINOR,
                fp::GENERIC_FP,
            ),
            "release-engine rc/final build: spoken core contract is not pinned in pins/core.pin"
        );
        let pairs: [(KindCode, &str); 7] = [
            (KindCode::Store, include_str!("../../../pins/store.pin")),
            (KindCode::Secret, include_str!("../../../pins/secret.pin")),
            (KindCode::Auth, include_str!("../../../pins/auth.pin")),
            (KindCode::Hook, include_str!("../../../pins/hook.pin")),
            (KindCode::Export, include_str!("../../../pins/export.pin")),
            (KindCode::Plane, include_str!("../../../pins/plane.pin")),
            (
                KindCode::Transport,
                include_str!("../../../pins/transport.pin"),
            ),
        ];
        let mut i = 0;
        while i < pairs.len() {
            let (kind, pin_text) = pairs[i];
            assert!(
                pin_has_line(
                    pin_text,
                    versions::abi_of(kind),
                    versions::minor_of(kind),
                    fp::KIND_FP[kind as usize],
                ),
                "release-engine rc/final build: spoken kind contract is not pinned in pins/<kind>.pin"
            );
            i += 1;
        }
    }
};

/// Verifies every admitted image against compiled-in `pins/*.pin` release contract lines when
/// built with `--features release-engine` and `RELEASE_KIND=rc|final`.
pub fn verify_release_pins(images: &[busbar_host::Image]) -> Result<(), busbar_errors::Refusal> {
    #[cfg(feature = "release-engine")]
    if is_bound_release() {
        use busbar_plugin_sdk::ffi::KindCode;
        macro_rules! pin {
            ($n:literal) => {
                include_str!(concat!("../../../pins/", $n, ".pin"))
            };
        }
        for img in images {
            let Some((ca, cm, cf, ka, km, kf)) = img.contract() else {
                return Err(busbar_errors::Refusal::new(
                    9007,
                    format!(
                        "plugin `{}` stamp unreadable under release-engine",
                        img.alias
                    ),
                ));
            };
            if !pin_has_line(pin!("core"), ca, cm, cf) {
                return Err(busbar_errors::Refusal::new(
                    9007,
                    format!(
                        "plugin `{}` core contract {ca}.{cm} is not in pins/core.pin",
                        img.alias
                    ),
                ));
            }
            let kind_pin = match img.kind {
                KindCode::Store => pin!("store"),
                KindCode::Secret => pin!("secret"),
                KindCode::Auth => pin!("auth"),
                KindCode::Hook => pin!("hook"),
                KindCode::Export => pin!("export"),
                KindCode::Plane => pin!("plane"),
                KindCode::Transport => pin!("transport"),
            };
            if !pin_has_line(kind_pin, ka, km, kf) {
                return Err(busbar_errors::Refusal::new(
                    9007,
                    format!(
                        "plugin `{}` kind contract {ka}.{km} is not in pins/",
                        img.alias
                    ),
                ));
            }
        }
    }
    #[cfg(not(feature = "release-engine"))]
    let _ = images;
    Ok(())
}

/// Refuses normal serving when a principal transition pending fence is active in `store`.
pub fn check_boot_fence(store: &Arc<CoreStore>) -> Result<(), String> {
    if crate::store::check_principal_pending(store)?.is_some() {
        return Err("principal transition is pending; normal serving is fenced".to_owned());
    }
    Ok(())
}

/// Outcome of a `--principal-transition` CLI invocation.
pub struct TransitionResult {
    pub stdout: String,
    pub stderr: String,
    pub code: u8,
    pub should_serve: bool,
    pub store: Option<Arc<CoreStore>>,
}

fn hex_sha256(bytes: &[u8]) -> String {
    let mut sha = String::with_capacity(64);
    for byte in busbar_crypto::sha256(bytes) {
        let _ = write!(sha, "{byte:02x}");
    }
    sha
}

fn json_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn fail(msg: String) -> TransitionResult {
    TransitionResult {
        stdout: String::new(),
        stderr: format!("[error] {msg}\n"),
        code: FAILURE,
        should_serve: false,
        store: None,
    }
}

fn usage(msg: String) -> TransitionResult {
    TransitionResult {
        stdout: String::new(),
        stderr: format!("[error] {msg}\n"),
        code: USAGE,
        should_serve: false,
        store: None,
    }
}

fn read_json_object(path: &str, what: &str) -> Result<(String, Value), String> {
    use std::io::Read as _;
    const MAX_BYTES: u64 = 8 * 1024 * 1024;
    let err = |op, e| format!("cannot {op} {what} '{path}': {e}");
    let pre = std::fs::metadata(path).map_err(|e| err("inspect", e))?;
    if !pre.is_file() {
        return Err(format!("{what} '{path}' must be a regular file"));
    }
    let file = std::fs::File::open(path).map_err(|e| err("read", e))?;
    let meta = file.metadata().map_err(|e| err("inspect", e))?;
    if !meta.is_file() {
        return Err(format!("{what} '{path}' must be a regular file"));
    }
    let mut text = String::new();
    file.take(MAX_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|e| err("read", e))?;
    if meta.len() > MAX_BYTES || text.len() as u64 > MAX_BYTES {
        return Err(format!("{what} '{path}' exceeds 8 MiB"));
    }
    let val: Value = yaml::from_str(&text)
        .map_err(|e| format!("{what} '{path}' is not valid JSON/YAML: {e}"))?;
    if !val.is_mapping() {
        return Err(format!("{what} '{path}' must be a JSON object"));
    }
    Ok((text, val))
}

fn doc_store_sha(doc: &Value) -> Option<&str> {
    doc.get("store_config_sha256")
        .or_else(|| {
            doc.get("specification")
                .and_then(|s| s.get("store_config_sha256"))
        })
        .and_then(Value::as_str)
}

fn check_previous_head(
    doc: &Value,
    current: Option<&str>,
    required_if_present: bool,
) -> Result<(), String> {
    let declared = doc
        .get("previous_head_sha256")
        .or_else(|| doc.get("expected_previous_head_sha256"))
        .or_else(|| doc.get("baseline_sha256"))
        .or_else(|| doc.get("previous").and_then(|p| p.get("head_sha256")));
    match (declared, current) {
        (Some(Value::Null), None) => Ok(()),
        (Some(Value::Text(want)), Some(cur)) if want == cur => Ok(()),
        (Some(_), _) => Err(
            "transition document predecessor/baseline hash does not match stored head".into(),
        ),
        (None, Some(_)) if required_if_present => Err(
            "transition document must specify previous_head_sha256/baseline_sha256 when a receipt head exists"
                .into(),
        ),
        (None, _) => Ok(()),
    }
}

fn validate_attestation(
    att: &Value,
    expected_plan_sha: &str,
    store_sha: &str,
) -> Result<(), String> {
    let non_empty = |k: &str| {
        att.get(k)
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty())
    };
    let is_true = |k: &str| att.get(k).and_then(Value::as_bool) == Some(true);
    let plan_match = att
        .get("plan_sha256")
        .or_else(|| att.get("document_sha256"))
        .and_then(Value::as_str)
        == Some(expected_plan_sha);
    let store_ok = att
        .get("store_config_sha256")
        .and_then(Value::as_str)
        .is_none_or(|s| s == store_sha);
    if non_empty("actor")
        && non_empty("reason")
        && non_empty("epoch")
        && is_true("sender_quiesced")
        && is_true("backend_quiesced")
        && is_true("recovery_and_corrections_settled")
        && store_ok
        && plan_match
    {
        Ok(())
    } else {
        Err(
            "transition attestation requires non-empty actor/reason/epoch, sender/backend quiescence, recovery_and_corrections_settled=true, and matching plan_sha256"
                .into(),
        )
    }
}

/// Runs one `--principal-transition` action against the configured Store.
pub fn run(
    images: &[busbar_host::Image],
    settled: &busbar_config::Settled,
    input: &str,
    action: &str,
    attestation: Option<&str>,
    bootstrap: Option<&str>,
) -> TransitionResult {
    let (module, settings) = settled.store();
    let ephemeral = busbar_host::image::dir::is_ephemeral_store(images, &module);
    let sha = hex_sha256(format!("{module}:{settings}").as_bytes());
    let store = match crate::store::opening(images, settled) {
        Ok((_, Some(store), _, _)) => store,
        Ok((_, None, _, _)) => {
            return fail(format!(
                "principal transition requires an admitted store plugin for '{module}'"
            ));
        }
        Err(refusal) => return fail(refusal.to_string()),
    };

    match action {
        "inspect" => {
            let head = match crate::store::read_principal_head(&store) {
                Ok(h) => h,
                Err(why) => return fail(why),
            };
            let pending = match crate::store::check_principal_pending(&store) {
                Ok(p) => p.is_some(),
                Err(why) => return fail(why),
            };
            let ready = !pending && (ephemeral || head.is_some());
            let head_json = head
                .as_deref()
                .map_or_else(|| "null".to_owned(), json_escape);
            let sha_json = json_escape(&sha);
            let mut reqs: Vec<String> = Vec::new();
            let mut seen: Vec<String> = Vec::new();
            for img in images
                .iter()
                .filter(|i| i.kind == busbar_plugin_sdk::ffi::KindCode::Auth)
            {
                let name = img.alias.as_ref().to_owned();
                if seen.contains(&name) {
                    continue;
                }
                seen.push(name.clone());
                reqs.push(format!(
                    "{{\"provider\":{},\"module\":{},\"format\":\"canonical_v2\"}}",
                    json_escape(&name),
                    json_escape(&img.name)
                ));
            }
            if reqs.is_empty() {
                reqs.push(
                    "{\"provider\":\"keys\",\"module\":\"keys\",\"format\":\"canonical_v2\"}"
                        .to_owned(),
                );
            }
            reqs.sort();
            let required = !reqs.is_empty();
            let reqs_json = format!("[{}]", reqs.join(","));
            let body = format!(
                "{{\"store_ephemeral\":{ephemeral},\"store_config_sha256\":{sha_json},\"principal_receipt_head_sha256\":{head_json},\"pending\":{pending},\"requirements\":{reqs_json},\"principal_format_required\":{required},\"principal_format_ready\":{ready}}}\n"
            );
            TransitionResult {
                stdout: body,
                stderr: String::new(),
                code: 0,
                should_serve: false,
                store: None,
            }
        }
        "initialize-fresh" | "initialize-fresh-and-serve" => {
            if action == "initialize-fresh-and-serve" && !ephemeral {
                return fail(
                    "initialize-fresh-and-serve is only permitted for ephemeral stores; use initialize-fresh for durable stores"
                        .into(),
                );
            }
            if bootstrap.is_some() && action != "initialize-fresh-and-serve" {
                return usage(
                    "--fresh-record-bootstrap requires initialize-fresh-and-serve".into(),
                );
            }
            let (text, doc) = match read_json_object(input, "principal transition receipt") {
                Ok(v) => v,
                Err(why) => return fail(why),
            };
            let str_eq = |k: &str, want: &str| doc.get(k).and_then(Value::as_str) == Some(want);
            let is_true = |k: &str| doc.get(k).and_then(Value::as_bool) == Some(true);
            let valid = str_eq("store_config_sha256", &sha)
                && is_true("newly_created_namespace")
                && is_true("sender_quiesced")
                && is_true("backend_quiesced")
                && (!ephemeral || (is_true("ephemeral_instance") && is_true("exclusive_instance")));
            if !valid {
                return fail(
                    "principal transition receipt does not match this store configuration".into(),
                );
            }
            let mut extra = Vec::new();
            if let Some(boot_path) = bootstrap {
                let (boot_text, _) = match read_json_object(boot_path, "fresh-record-bootstrap") {
                    Ok(v) => v,
                    Err(why) => return fail(why),
                };
                extra.push((
                    "bootstrap",
                    b"fresh_records".as_slice(),
                    boot_text.into_bytes(),
                ));
            }
            let head = hex_sha256(text.as_bytes());
            // Absent-head + absent-pending CAS: a namespace cannot be initialized twice or clear an active fence.
            if let Err(why) = crate::store::commit_principal_cas(
                &store,
                None,
                &head,
                extra,
                PendingMode::RequireAbsent,
            ) {
                return fail(format!(
                    "failed to initialize fresh principal namespace: {why}"
                ));
            }
            if action == "initialize-fresh-and-serve" {
                TransitionResult {
                    stdout: String::new(),
                    stderr: String::new(),
                    code: 0,
                    should_serve: true,
                    store: Some(store),
                }
            } else {
                TransitionResult {
                    stdout: format!(
                        "{{\"ok\":true,\"action\":\"initialize-fresh\",\"principal_receipt_head_sha256\":{}}}\n",
                        json_escape(&head)
                    ),
                    stderr: String::new(),
                    code: 0,
                    should_serve: false,
                    store: None,
                }
            }
        }
        "prepare" | "check" | "verify" => {
            let (text, doc) = match read_json_object(input, "principal transition document") {
                Ok(v) => v,
                Err(why) => return fail(why),
            };
            if doc_store_sha(&doc) != Some(sha.as_str()) {
                return fail(
                    "principal transition document does not match store_config_sha256".into(),
                );
            }
            let head = match crate::store::read_principal_head(&store) {
                Ok(h) => h,
                Err(why) => return fail(why),
            };
            let pending = match crate::store::check_principal_pending(&store) {
                Ok(p) => p.is_some(),
                Err(why) => return fail(why),
            };
            let digest = hex_sha256(text.as_bytes());
            if action == "check" {
                if let Err(why) = check_previous_head(&doc, head.as_deref(), false) {
                    return fail(why);
                }
                if doc.get("sender_quiesced").and_then(Value::as_bool) == Some(false)
                    || doc.get("backend_quiesced").and_then(Value::as_bool) == Some(false)
                    || doc
                        .get("recovery_and_corrections_settled")
                        .and_then(Value::as_bool)
                        == Some(false)
                {
                    return fail(
                        "transition document does not attest quiescence and settled recovery"
                            .into(),
                    );
                }
            } else if action == "verify" && (pending || head.as_deref() != Some(digest.as_str())) {
                return fail(
                    "stored principal receipt head does not match the completed transition document"
                        .into(),
                );
            }
            TransitionResult {
                stdout: format!(
                    "{{\"ok\":true,\"action\":{},\"store_config_sha256\":{},\"plan_sha256\":{},\"document_sha256\":{}}}\n",
                    json_escape(action),
                    json_escape(&sha),
                    json_escape(&digest),
                    json_escape(&digest)
                ),
                stderr: String::new(),
                code: 0,
                should_serve: false,
                store: None,
            }
        }
        "apply" | "reauthorize" => {
            let (text, doc) = match read_json_object(input, "principal transition document") {
                Ok(v) => v,
                Err(why) => return fail(why),
            };
            if action == "apply" {
                if doc_store_sha(&doc) != Some(sha.as_str()) {
                    return fail(
                        "principal transition document does not match store_config_sha256".into(),
                    );
                }
            } else if doc_store_sha(&doc).is_some_and(|s| s != sha.as_str()) {
                return fail(
                    "reauthorize document store_config_sha256 does not match this store".into(),
                );
            }
            let head = match crate::store::read_principal_head(&store) {
                Ok(h) => h,
                Err(why) => return fail(why),
            };
            let pending = match crate::store::check_principal_pending(&store) {
                Ok(p) => p,
                Err(why) => return fail(why),
            };
            if let Err(why) = check_previous_head(&doc, head.as_deref(), true) {
                return fail(why);
            }
            let doc_sha = hex_sha256(text.as_bytes());
            let pending_mode = if action == "apply" {
                let Some(att_path) = attestation else {
                    return usage("--transition-attestation is required for apply".into());
                };
                let (_, att) = match read_json_object(att_path, "transition attestation") {
                    Ok(v) => v,
                    Err(why) => return fail(why),
                };
                if let Err(why) = validate_attestation(&att, &doc_sha, &sha) {
                    return fail(why);
                }
                PendingMode::ClearIfPresent(pending)
            } else {
                let Some(baseline) = doc.get("baseline_sha256").and_then(Value::as_str) else {
                    return fail("reauthorize document requires baseline_sha256".into());
                };
                if head.as_deref() != Some(baseline) {
                    return fail(
                        "reauthorize baseline_sha256 does not match stored principal receipt head"
                            .into(),
                    );
                }
                if doc
                    .get("identity_outputs_unchanged")
                    .and_then(Value::as_bool)
                    != Some(true)
                {
                    return fail(
                        "reauthorize document requires identity_outputs_unchanged: true".into(),
                    );
                }
                let Some(att) = doc.get("attestation") else {
                    return fail("reauthorize document requires attestation".into());
                };
                if let Err(why) = validate_attestation(att, baseline, &sha) {
                    return fail(why);
                }
                PendingMode::RequireAbsent
            };
            if let Err(why) = crate::store::commit_principal_cas(
                &store,
                head.as_deref(),
                &doc_sha,
                Vec::new(),
                pending_mode,
            ) {
                return fail(format!(
                    "failed to persist principal transition head: {why}"
                ));
            }
            TransitionResult {
                stdout: format!(
                    "{{\"ok\":true,\"action\":{},\"principal_receipt_head_sha256\":{}}}\n",
                    json_escape(action),
                    json_escape(&doc_sha)
                ),
                stderr: String::new(),
                code: 0,
                should_serve: false,
                store: None,
            }
        }
        _ => usage(format!(
            "unrecognized principal transition action '{action}'"
        )),
    }
}
