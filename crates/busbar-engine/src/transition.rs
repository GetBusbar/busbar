// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Principal-namespace transition CLI workflows (`--principal-transition`) and
//! `release-engine` contract pin enforcement (`pins/*.pin`, `RELEASE_KIND=rc|final`).

use busbar_config::load::DocExt as _;
use std::sync::Arc;

use busbar_host::errors::quote as json_escape;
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
        while i < b.len() && b[i].is_ascii_digit() {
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
        while i < b.len() && b[i].is_ascii_digit() {
            s = s.wrapping_mul(10).wrapping_add((b[i] - b'0') as u32);
            i += 1;
        }
        if i > s_start && i + 19 <= b.len() && b[i] == b' ' && b[i + 1] == b'0' && b[i + 2] == b'x'
        {
            let (mut w, mut ok, mut k) = (0u64, true, 0);
            while k < 16 {
                let c = b[i + 3 + k];
                ok &= matches!(c, b'0'..=b'9' | b'a'..=b'f');
                let nib = match c {
                    b'0'..=b'9' => (c - b'0') as u64,
                    b'a'..=b'f' => (c - b'a' + 10) as u64,
                    _ => 0,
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
        Some(k) => matches!(k.as_bytes(), b"rc" | b"final"),
        None => false,
    }
}

// Enforced at compile time only for `RELEASE_KIND=rc|final` builds; dev builds skip pin binding.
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
        let transport_pin = include_str!("../../../pins/transport.pin");
        let pairs: [(KindCode, &str); 7] = [
            (KindCode::Store, include_str!("../../../pins/store.pin")),
            (KindCode::Secret, include_str!("../../../pins/secret.pin")),
            (KindCode::Auth, include_str!("../../../pins/auth.pin")),
            (KindCode::Hook, include_str!("../../../pins/hook.pin")),
            (KindCode::Export, include_str!("../../../pins/export.pin")),
            (KindCode::Plane, include_str!("../../../pins/plane.pin")),
            (KindCode::Transport, transport_pin),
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
pub fn verify_release_pins(
    images: &[busbar_host::Image],
) -> Result<(), busbar_host::errors::Refusal> {
    #[cfg(feature = "release-engine")]
    if is_bound_release() {
        use busbar_plugin_sdk::ffi::KindCode;
        macro_rules! pin {
            ($n:literal) => {
                include_str!(concat!("../../../pins/", $n, ".pin"))
            };
        }
        let fail_pin = |msg| Err(busbar_host::errors::Refusal::new(9007, msg));
        for img in images {
            let Some((ca, cm, cf, ka, km, kf)) = img.contract() else {
                return fail_pin(format!(
                    "plugin `{}` stamp unreadable under release-engine",
                    img.alias
                ));
            };
            if !pin_has_line(pin!("core"), ca, cm, cf) {
                return fail_pin(format!(
                    "plugin `{}` core contract {ca}.{cm} is not in pins/core.pin",
                    img.alias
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
                return fail_pin(format!(
                    "plugin `{}` kind contract {ka}.{km} is not in pins/",
                    img.alias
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
#[derive(Default)]
pub struct TransitionResult {
    pub stdout: String,
    pub stderr: String,
    pub code: u8,
    pub should_serve: bool,
    pub store: Option<Arc<CoreStore>>,
}

fn ok_out(stdout: String) -> TransitionResult {
    TransitionResult {
        stdout,
        ..TransitionResult::default()
    }
}

fn err_res(code: u8, msg: String) -> TransitionResult {
    TransitionResult {
        stderr: format!("[error] {msg}\n"),
        code,
        ..TransitionResult::default()
    }
}

impl_one! {
    fn fail(msg: String) -> TransitionResult { err_res(FAILURE, msg) }
    fn usage(msg: String) -> TransitionResult { err_res(USAGE, msg) }
    fn hex_sha256(bytes: &[u8]) -> String { busbar_plugin_sdk::codec::hex_lower(&busbar_crypto::sha256(bytes)) }
    fn valid_epoch(s: &str) -> bool { s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) && s.bytes().any(|b| b != b'0') }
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
        .or_else(|| doc.get("specification")?.get("store_config_sha256"))
        .and_then(Value::as_str)
}

fn check_previous_head(doc: &Value, current: Option<&str>) -> Result<(), String> {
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
        (None, Some(_)) => Err(
            "transition document must specify previous_head_sha256/baseline_sha256 when a receipt head exists"
                .into(),
        ),
        (None, None) => Ok(()),
    }
}

fn validate_attestation(att: &Value, plan_sha: &str, store_sha: &str) -> Result<String, String> {
    let ok_s = |k| att.str_of(k).is_some_and(|s| !s.trim().is_empty());
    let ok_b = |k| att.bool_of(k) == Some(true);
    let epoch = att.str_of("epoch").filter(|s| valid_epoch(s));
    let plan_ok = att
        .str_of("plan_sha256")
        .or_else(|| att.str_of("document_sha256"))
        == Some(plan_sha);
    let store_ok = att
        .str_of("store_config_sha256")
        .is_none_or(|s| s == store_sha);
    let flags_ok = ok_b("sender_quiesced")
        && ok_b("backend_quiesced")
        && ok_b("recovery_and_corrections_settled");
    match epoch {
        Some(ep) if ok_s("actor") && ok_s("reason") && flags_ok && store_ok && plan_ok => Ok(ep.to_owned()),
        _ => Err("transition attestation requires non-empty actor/reason, fresh non-zero 32-hex epoch, sender/backend quiescence, recovery_and_corrections_settled=true, and matching plan_sha256".into()),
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
    match run_inner(images, settled, input, action, attestation, bootstrap) {
        Ok(res) | Err(res) => res,
    }
}

fn run_inner(
    images: &[busbar_host::Image],
    settled: &busbar_config::Settled,
    input: &str,
    action: &str,
    attestation: Option<&str>,
    bootstrap: Option<&str>,
) -> Result<TransitionResult, TransitionResult> {
    let (module, settings) = settled.store();
    let ephemeral = busbar_host::image::dir::is_ephemeral_store(images, &module);
    let sha = hex_sha256(format!("{module}:{settings}").as_bytes());
    let store = match crate::store::opening(images, settled) {
        Ok((_, Some(store), _, _)) => store,
        Ok((_, None, _, _)) => {
            return Err(fail(format!(
                "principal transition requires an admitted store plugin for '{module}'"
            )));
        }
        Err(refusal) => return Err(fail(refusal.to_string())),
    };
    let read_state = |s: &Arc<CoreStore>| {
        Ok((
            crate::store::read_principal_head(s).map_err(fail)?,
            crate::store::check_principal_pending(s).map_err(fail)?,
        ))
    };
    let is_true = |d: &Value, k: &str| d.bool_of(k) == Some(true);

    match action {
        "inspect" => {
            let (head, pending_raw) = read_state(&store)?;
            let pending = pending_raw.is_some();
            let ready = !pending && (ephemeral || head.is_some());
            let head_json = head
                .as_deref()
                .map_or_else(|| "null".to_owned(), json_escape);
            let sha_json = json_escape(&sha);
            let (mut reqs, mut seen) = (Vec::new(), Vec::new());
            for img in images
                .iter()
                .filter(|i| i.kind == busbar_plugin_sdk::ffi::KindCode::Auth)
            {
                let name = img.alias.as_ref().to_owned();
                if !seen.contains(&name) {
                    reqs.push(format!(
                        "{{\"provider\":{},\"module\":{},\"format\":\"canonical_v2\"}}",
                        json_escape(&name),
                        json_escape(&img.name)
                    ));
                    seen.push(name);
                }
            }
            if reqs.is_empty() {
                reqs.push(r#"{"provider":"keys","module":"keys","format":"canonical_v2"}"#.into());
            }
            reqs.sort();
            let reqs_json = format!("[{}]", reqs.join(","));
            Ok(ok_out(format!("{{\"store_ephemeral\":{ephemeral},\"store_config_sha256\":{sha_json},\"principal_receipt_head_sha256\":{head_json},\"pending\":{pending},\"requirements\":{reqs_json},\"principal_format_required\":{},\"principal_format_ready\":{ready}}}\n", !reqs.is_empty())))
        }
        "initialize-fresh" | "initialize-fresh-and-serve" => {
            if action == "initialize-fresh-and-serve" && !ephemeral {
                return Err(fail("initialize-fresh-and-serve is only permitted for ephemeral stores; use initialize-fresh for durable stores".into()));
            }
            if bootstrap.is_some() && action != "initialize-fresh-and-serve" {
                return Err(usage(
                    "--fresh-record-bootstrap requires initialize-fresh-and-serve".into(),
                ));
            }
            let (text, doc) =
                read_json_object(input, "principal transition receipt").map_err(fail)?;
            let valid = doc.str_of("store_config_sha256") == Some(sha.as_str())
                && is_true(&doc, "newly_created_namespace")
                && is_true(&doc, "sender_quiesced")
                && is_true(&doc, "backend_quiesced")
                && (!ephemeral
                    || (is_true(&doc, "ephemeral_instance")
                        && is_true(&doc, "exclusive_instance")));
            if !valid {
                return Err(fail(
                    "principal transition receipt does not match this store configuration".into(),
                ));
            }
            let mut extra = Vec::new();
            if let Some(boot_path) = bootstrap {
                let (boot_text, _) =
                    read_json_object(boot_path, "fresh-record-bootstrap").map_err(fail)?;
                let bytes = boot_text.into_bytes();
                extra.push(("bootstrap", b"fresh_records".as_slice(), bytes));
            }
            let head = hex_sha256(text.as_bytes());
            crate::store::commit_principal_cas(
                &store,
                None,
                &head,
                extra,
                PendingMode::RequireAbsent,
                None,
            )
            .map_err(|w| {
                let why = format!("failed to initialize fresh principal namespace: {w}");
                fail(why)
            })?;
            if action == "initialize-fresh-and-serve" {
                Ok(TransitionResult {
                    should_serve: true,
                    store: Some(store),
                    ..ok_out(String::new())
                })
            } else {
                Ok(ok_out(format!("{{\"ok\":true,\"action\":\"initialize-fresh\",\"principal_receipt_head_sha256\":{}}}\n", json_escape(&head))))
            }
        }
        "prepare" | "check" | "verify" => {
            let (text, doc) =
                read_json_object(input, "principal transition document").map_err(fail)?;
            if doc_store_sha(&doc) != Some(sha.as_str()) {
                return Err(fail(
                    "principal transition document does not match store_config_sha256".into(),
                ));
            }
            let (head, pending_raw) = read_state(&store)?;
            let digest = hex_sha256(text.as_bytes());
            if action == "check" {
                check_previous_head(&doc, head.as_deref()).map_err(fail)?;
                if [
                    "sender_quiesced",
                    "backend_quiesced",
                    "recovery_and_corrections_settled",
                ]
                .iter()
                .any(|k| doc.bool_of(k) == Some(false))
                {
                    return Err(fail(
                        "transition document does not attest quiescence and settled recovery"
                            .into(),
                    ));
                }
            } else if action == "verify"
                && (pending_raw.is_some() || head.as_deref() != Some(digest.as_str()))
            {
                return Err(fail("stored principal receipt head does not match the completed transition document".into()));
            }
            Ok(ok_out(format!("{{\"ok\":true,\"action\":{},\"store_config_sha256\":{},\"plan_sha256\":{},\"document_sha256\":{}}}\n", json_escape(action), json_escape(&sha), json_escape(&digest), json_escape(&digest))))
        }
        "apply" | "reauthorize" => {
            let (text, doc) =
                read_json_object(input, "principal transition document").map_err(fail)?;
            if action == "apply" && doc_store_sha(&doc) != Some(sha.as_str()) {
                return Err(fail(
                    "principal transition document does not match store_config_sha256".into(),
                ));
            }
            if action == "reauthorize" && doc_store_sha(&doc).is_some_and(|s| s != sha.as_str()) {
                return Err(fail(
                    "reauthorize document store_config_sha256 does not match this store".into(),
                ));
            }
            let (head, pending) = read_state(&store)?;
            let doc_sha = hex_sha256(text.as_bytes());
            if action == "apply" && head.as_deref() == Some(doc_sha.as_str()) && pending.is_none() {
                return Ok(ok_out(format!(
                    "{{\"ok\":true,\"action\":{},\"principal_receipt_head_sha256\":{}}}\n",
                    json_escape(action),
                    json_escape(&doc_sha)
                )));
            }
            check_previous_head(&doc, head.as_deref()).map_err(fail)?;
            let (pending_mode, epoch) = if action == "apply" {
                let att_path = attestation.ok_or_else(|| {
                    usage("--transition-attestation is required for apply".into())
                })?;
                let (_, att) =
                    read_json_object(att_path, "transition attestation").map_err(fail)?;
                let ep = validate_attestation(&att, &doc_sha, &sha).map_err(fail)?;
                (PendingMode::ClearIfPresent(pending), ep)
            } else {
                let baseline = doc
                    .str_of("baseline_sha256")
                    .ok_or_else(|| fail("reauthorize document requires baseline_sha256".into()))?;
                if head.as_deref() != Some(baseline) {
                    return Err(fail(
                        "reauthorize baseline_sha256 does not match stored principal receipt head"
                            .into(),
                    ));
                }
                if !is_true(&doc, "identity_outputs_unchanged") {
                    return Err(fail(
                        "reauthorize document requires identity_outputs_unchanged: true".into(),
                    ));
                }
                let att = doc
                    .get("attestation")
                    .ok_or_else(|| fail("reauthorize document requires attestation".into()))?;
                let ep = validate_attestation(att, baseline, &sha).map_err(fail)?;
                (PendingMode::RequireAbsent, ep)
            };
            crate::store::commit_principal_cas(
                &store,
                head.as_deref(),
                &doc_sha,
                Vec::new(),
                pending_mode,
                Some(&epoch),
            )
            .map_err(|w| fail(format!("failed to persist principal transition head: {w}")))?;
            Ok(ok_out(format!(
                "{{\"ok\":true,\"action\":{},\"principal_receipt_head_sha256\":{}}}\n",
                json_escape(action),
                json_escape(&doc_sha)
            )))
        }
        _ => Err(usage(format!(
            "unrecognized principal transition action '{action}'"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_document_naming_no_predecessor_passes_only_while_no_head_is_stored() {
        let silent = yaml::from_str::<Value>(r#"{"store_config_sha256":"st"}"#).unwrap();
        assert!(check_previous_head(&silent, None).is_ok());
        assert!(check_previous_head(&silent, Some("abc")).is_err());
        let naming = yaml::from_str::<Value>(r#"{"previous_head_sha256":"abc"}"#).unwrap();
        assert!(check_previous_head(&naming, Some("abc")).is_ok());
        assert!(check_previous_head(&naming, Some("abd")).is_err());
    }

    #[test]
    fn attestation_requires_nonzero_32_hex_epoch() {
        let valid = yaml::from_str::<Value>(
            r#"{"actor":"ops","reason":"cutover","epoch":"0123456789abcdef0123456789abcdef","sender_quiesced":true,"backend_quiesced":true,"recovery_and_corrections_settled":true,"plan_sha256":"abc","store_config_sha256":"st"}"#,
        )
        .unwrap();
        assert_eq!(
            validate_attestation(&valid, "abc", "st").unwrap(),
            "0123456789abcdef0123456789abcdef"
        );
        let zero = yaml::from_str::<Value>(
            r#"{"actor":"ops","reason":"cutover","epoch":"00000000000000000000000000000000","sender_quiesced":true,"backend_quiesced":true,"recovery_and_corrections_settled":true,"plan_sha256":"abc"}"#,
        )
        .unwrap();
        assert!(validate_attestation(&zero, "abc", "st").is_err());
        let short = yaml::from_str::<Value>(
            r#"{"actor":"ops","reason":"cutover","epoch":"short","sender_quiesced":true,"backend_quiesced":true,"recovery_and_corrections_settled":true,"plan_sha256":"abc"}"#,
        )
        .unwrap();
        assert!(validate_attestation(&short, "abc", "st").is_err());
    }
}
