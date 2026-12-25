// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Production `ImportStore` driver over the generic `Store` plugin ABI (`busbar-host`).
//!
//! Loads the configured store plugin from `plugins.dir` (knowing zero about SQLite, Postgres,
//! MySQL, Valkey, or any plugin internals), opens it via `busbar_host::store::Store::open_with`,
//! and drives `import_r0::run` over its standard `read`/`scan`/`commit` RPCs.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use busbar_config::errors::Refusal as ConfigRefusal;
use busbar_host::egress::Accept;
use busbar_host::image::dir::{load_ready, LoadFloors};
use busbar_host::needs::Opening;
use busbar_host::store::{
    AttemptId, CandidateHead, Condition, Failure, Mutation, ReadOut, ScanOut, ScanRequest, Store,
    Verdict, CODEC_VERSION,
};
use busbar_host::Image;
use busbar_plugin_sdk::ffi::KindCode;
use busbar_plugin_sdk::json;
use busbar_plugin_sdk::plane::tag as pt;
use busbar_plugin_sdk::records::{tag as g, Records};
use busbar_plugin_sdk::secure::SecureVec;

use super::decode::{sole_self_key_provider, LegacyColumns, Refusal};
use super::{CommitOutcome, ImportStore, Inputs, RawCommitRow, Report, ScanPage};

const PAGE_BYTES: usize = 4 << 20;
const REDRIVES: usize = 2;

/// Production `ImportStore` backed by an opened `busbar_host::store::Store` plugin instance.
pub struct HostStore {
    store: Arc<Store>,
    writer: [u8; 16],
    seq: AtomicU64,
}

impl HostStore {
    /// Wraps an already-opened `Store` plugin with a fresh random writer identity.
    pub fn new(store: Arc<Store>) -> Result<Self, Refusal> {
        let writer = busbar_crypto::random::<16>()
            .map_err(|e| Refusal::Store(format!("CSPRNG unavailable for writer id: {e:?}")))?;
        Ok(Self {
            store,
            writer,
            seq: AtomicU64::new(1),
        })
    }

    fn block_on<T>(
        &self,
        fut: impl std::future::Future<Output = Result<T, Refusal>>,
    ) -> Result<T, Refusal> {
        let rt = busbar_host::rt::current_thread()
            .map_err(|e| Refusal::Store(format!("store runtime failed: {e}")))?;
        rt.block_on(fut)
    }
}

impl ImportStore for HostStore {
    fn dataset(&self) -> [u8; 16] {
        self.store.info().dataset
    }

    fn writer(&self) -> [u8; 16] {
        self.writer
    }

    fn read_raw(&self, addrs: &[([u8; 16], &[u8])]) -> Result<Vec<Option<SecureVec>>, Refusal> {
        self.block_on(async {
            match self.store.read(addrs, None).await.map_err(store_failure)? {
                ReadOut::Values {
                    observed_at,
                    values,
                } if values.len() == addrs.len()
                    && observed_at.authority == self.store.info().clock_authority =>
                {
                    Ok(values
                        .into_iter()
                        .map(|v| v.map(|b| SecureVec::from(b.into_vec())))
                        .collect())
                }
                _ => Err(Refusal::Store(
                    "store returned a corrupt or unexpected read reply".to_owned(),
                )),
            }
        })
    }

    fn scan_raw(
        &self,
        namespace: [u8; 16],
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<ScanPage, Refusal> {
        self.block_on(async {
            let req = ScanRequest {
                dataset: self.store.info().dataset,
                namespace,
                prefix,
                after,
                generation: None,
                allow_change: true,
                max_items: limit,
                max_bytes: PAGE_BYTES,
            };
            match self.store.scan(&req).await.map_err(store_failure)? {
                ScanOut::Page { rows, next, .. } => {
                    let mut out = Vec::with_capacity(rows.len());
                    for (k, v) in rows {
                        if !k.starts_with(prefix) {
                            return Err(Refusal::Store(
                                "store scan returned a key outside the requested prefix".to_owned(),
                            ));
                        }
                        out.push((k, SecureVec::from(v.into_vec())));
                    }
                    Ok(ScanPage { rows: out, next })
                }
                ScanOut::Stale => Err(Refusal::Store(
                    "store scan generation went stale during import".to_owned(),
                )),
            }
        })
    }

    fn commit_raw(
        &self,
        conditions: &[RawCommitRow],
        writes: &[RawCommitRow],
    ) -> Result<CommitOutcome, Refusal> {
        let operation = busbar_crypto::random::<16>()
            .map_err(|e| Refusal::Store(format!("CSPRNG unavailable for operation id: {e:?}")))?;
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let head = CandidateHead {
            id: AttemptId {
                dataset: self.store.info().dataset,
                writer: self.writer,
                operation,
                writer_epoch: 1,
                execution_epoch: 1,
            },
            codec: CODEC_VERSION,
            slot: 0,
            seq,
            time: None,
        };
        let preds: Vec<Condition<'_>> = conditions
            .iter()
            .map(|(ns, k, v)| Condition {
                namespace: *ns,
                key: k,
                expected: v.as_ref().map(SecureVec::as_slice),
            })
            .collect();
        let muts: Vec<Mutation<'_>> = writes
            .iter()
            .map(|(ns, k, v)| match v {
                Some(val) => Mutation::Put {
                    namespace: *ns,
                    key: k,
                    value: val.as_slice(),
                },
                None => Mutation::Delete {
                    namespace: *ns,
                    key: k,
                },
            })
            .collect();
        self.block_on(async {
            let mut last = String::new();
            for _ in 0..=REDRIVES {
                match self.store.commit(&head, &preds, &muts).await {
                    Ok(Verdict::Applied) => return Ok(CommitOutcome::Applied),
                    Ok(Verdict::ConditionConflict) => return Ok(CommitOutcome::Conflict),
                    Ok(Verdict::CapacityRefused { .. }) => {
                        return Err(Refusal::Store("store refused commit: capacity".to_owned()));
                    }
                    Ok(_) => {
                        return Err(Refusal::Store(
                            "store returned an unexpected commit verdict".to_owned(),
                        ));
                    }
                    Err(Failure::Unknown(why)) => last = why,
                    Err(other) => return Err(store_failure(other)),
                }
            }
            Err(Refusal::Store(format!(
                "store commit outcome uncertain after retries: {last}"
            )))
        })
    }
}

fn store_failure(f: Failure) -> Refusal {
    match f {
        Failure::Unknown(why) => Refusal::Store(why),
        Failure::Refused(code) => Refusal::Store(format!("store refused request (code {code})")),
        Failure::Corrupt => Refusal::Store("store returned a malformed reply".to_owned()),
    }
}

/// Parses a 32-byte signing key (raw 32 bytes or 64 ASCII hex digits, surrounding whitespace trimmed).
pub(crate) fn parse_signing_key_bytes(bytes: &[u8]) -> Option<[u8; 32]> {
    if bytes.len() == 32 {
        return bytes.try_into().ok();
    }
    let trimmed = bytes.trim_ascii();
    if trimmed.len() != 64 {
        return None;
    }
    let decoded = busbar_plugin_sdk::codec::hex_decode(trimmed)?;
    decoded.as_slice().try_into().ok()
}

fn resolve_signing_key(
    settled: &busbar_config::Settled,
) -> Result<Option<[u8; 32]>, ConfigRefusal> {
    let Some(key) = settled.signing_key() else {
        return Ok(None);
    };
    let raw = match &key {
        busbar_config::Key::Env(name) => {
            std::env::var_os(name).map(std::ffi::OsString::into_encoded_bytes)
        }
        busbar_config::Key::File(path) => std::fs::read(path).ok(),
        busbar_config::Key::Module { .. }
        | busbar_config::Key::Text(_)
        | busbar_config::Key::None => None,
    };
    let Some(mut bytes) = raw.filter(|b| !b.trim_ascii().is_empty()) else {
        return Err(ConfigRefusal::new(
            9007,
            format!(
                "CONFIG: auth.signing_key did not resolve ({}); provide the key before running \
                 `busbar-migrate --store`",
                key.reference()
            ),
        ));
    };
    let parsed = parse_signing_key_bytes(&bytes);
    bytes.fill(0);
    let _ = std::hint::black_box(&bytes);
    parsed.map(Some).ok_or_else(|| {
        ConfigRefusal::new(
            9007,
            "CONFIG: auth.signing_key must resolve to a 32-byte ed25519 secret key (raw 32 bytes \
             or 64 hex characters)"
                .to_owned(),
        )
    })
}

/// Resolves `{ env: VAR }` and `{ file: PATH }` secret references at any `D_REF_PATH` declared
/// by `image`'s `describe` answer.
fn resolve_store_ref_paths(image: &Image, settings_json: &str) -> Result<String, ConfigRefusal> {
    let Ok(desc) = image.describe() else {
        return Ok(settings_json.to_owned());
    };
    let mut ref_paths = Vec::new();
    for rec in Records::new(&desc).flatten() {
        if rec.tag == g::D_REF_PATH {
            if let Ok(p) = rec.text() {
                ref_paths.push(p.to_owned());
            }
        }
    }
    if ref_paths.is_empty() {
        return Ok(settings_json.to_owned());
    }
    let mut doc = json::parse_value(settings_json.as_bytes()).map_err(|e| {
        ConfigRefusal::new(9007, format!("CONFIG: store settings JSON malformed: {e}"))
    })?;
    let mut changed = false;
    for pointer in &ref_paths {
        let Some(slot) = json::pointer_mut(&mut doc, pointer) else {
            continue;
        };
        let Some(obj) = slot.as_object() else {
            continue;
        };
        if obj.len() != 1 {
            continue;
        }
        let resolved = if let Some(var) = obj.get("env").and_then(json::Value::as_str) {
            std::env::var(var).map_err(|_| {
                ConfigRefusal::new(
                    9007,
                    format!("CONFIG: store setting `{pointer}` references unset env var `{var}`"),
                )
            })?
        } else if let Some(path) = obj.get("file").and_then(json::Value::as_str) {
            std::fs::read_to_string(path).map_err(|e| {
                ConfigRefusal::new(
                    9007,
                    format!("CONFIG: store setting `{pointer}` cannot read file `{path}`: {e}"),
                )
            })?
        } else {
            continue;
        };
        *slot = json::Value::String(resolved);
        changed = true;
    }
    if !changed {
        return Ok(settings_json.to_owned());
    }
    json::to_string(&doc).map_err(|e| {
        ConfigRefusal::new(
            9007,
            format!("CONFIG: cannot serialize store settings: {e}"),
        )
    })
}

/// Extracts `D_LEGACY_CLASS` + `D_ROOT_TERM` from any admitted plane image, falling back to the
/// frozen 1.5.5 LLM plane defaults when no plane plugin tarball is in `plugins.dir`.
fn legacy_columns_from_images(images: &[Image]) -> LegacyColumns {
    for img in images.iter().filter(|i| i.kind == KindCode::Plane) {
        let Ok(items) = img.describe() else {
            continue;
        };
        let mut term: Option<String> = None;
        let mut cols: Vec<(String, String)> = Vec::new();
        for rec in Records::new(&items).flatten() {
            match rec.tag {
                pt::D_ROOT_TERM => term = rec.text().ok().map(str::to_owned),
                pt::D_LEGACY_CLASS => {
                    let mut from = None;
                    let mut class = None;
                    for sub in rec.nested().flatten() {
                        match sub.tag {
                            pt::LG_FROM => from = sub.text().ok().map(str::to_owned),
                            pt::LG_CLASS => class = sub.text().ok().map(str::to_owned),
                            _ => {}
                        }
                    }
                    if let (Some(f), Some(c)) = (from, class) {
                        cols.push((f, c));
                    }
                }
                _ => {}
            }
        }
        if !cols.is_empty() {
            let term = term.unwrap_or_else(|| "pools".to_owned());
            let grant_kind = term.strip_suffix('s').unwrap_or(&term).to_owned();
            return LegacyColumns {
                term,
                grant_kind,
                columns: cols,
            };
        }
    }
    LegacyColumns::llm_default()
}

/// Opens the store configured in `config_path` exclusively through the standard `Store` plugin ABI
/// (`busbar-host`), drains `busbar.import.r0` into 1.6.0 engine records, and deletes `R0_SUMMARY`
/// in the final commit so the store plugin executes its FREEZE step.
///
/// Returns `Ok(None)` when `store.module` is ephemeral (`memory`) or `busbar.import.r0` is empty.
///
/// # Errors
/// Returns a coded [`ConfigRefusal`] when `config_path` is unstamped, the store plugin is missing
/// or refused, `auth.signing_key` cannot be resolved, or the R0 import refuses.
pub fn migrate_store(config_path: &Path) -> Result<Option<Report>, ConfigRefusal> {
    let (settled, _) = busbar_config::load::load_as_with_catalog(config_path, None)?;
    let (module, raw_settings) = settled.store();
    if module == "memory" {
        return Ok(None);
    }
    if !settled.plugins.enabled {
        return Err(ConfigRefusal::new(
            9007,
            format!(
                "CONFIG: store.module is `{module}`, but plugins.enabled is false; enable plugins \
                 and place the signed store plugin archive in `{}` before running \
                 `busbar-migrate --store {}`",
                settled.plugins.dir,
                config_path.display()
            ),
        ));
    }

    let images = load_ready(&settled.plugins, 0, &[], &LoadFloors::default())?;
    let Some(store_img) = images
        .iter()
        .find(|i| i.kind == KindCode::Store && i.answers_to(&module))
    else {
        return Err(ConfigRefusal::new(
            9007,
            format!(
                "CONFIG: no admitted store plugin in `{}` answers to store.module `{module}`",
                settled.plugins.dir
            ),
        ));
    };

    let signing_key = resolve_signing_key(&settled)?;
    let settings = resolve_store_ref_paths(store_img, &raw_settings)?;
    let accept = Accept(settled.accept(&["store"]));
    let opening = Opening::network_only(Arc::new(settled.outbound.clone()))
        .reaching(settled.private_reach(&["store"]));
    let store = Store::open_with(
        store_img,
        settings.as_bytes(),
        Some(&opening),
        accept,
        signing_key.is_some(),
    )?;

    let host_store = HostStore::new(store)?;
    let mut inputs = Inputs {
        signing_key,
        self_provider: sole_self_key_provider(&settled.source.0),
        legacy: legacy_columns_from_images(&images),
    };
    let result = super::run(&host_store, &inputs).map_err(ConfigRefusal::from);
    if let Some(ref mut key) = inputs.signing_key {
        key.fill(0);
        let _ = std::hint::black_box(key);
    }
    result
}
