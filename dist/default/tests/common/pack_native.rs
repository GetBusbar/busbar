// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Test-only native plugin image inspector and manifest completion helper for `dist/default` tests.

#![allow(dead_code)]

use std::io::Read as _;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::OnceLock;

use busbar_artifact_verifier::metadata::settings_schema::MAX_SETTINGS_SCHEMA_BYTES;
use busbar_artifact_verifier::{kind_word, scan, sign, supported_abi};
use busbar_plugin_sdk::ffi::loader::Opened;
use busbar_plugin_sdk::ffi::os::worker::{run_on, Job};
use busbar_plugin_sdk::ffi::Status;
use busbar_plugin_sdk::host_side::entry::guard_fixed;
use busbar_plugin_sdk::host_side::watch::ENTRY_DESCRIBE;
use busbar_plugin_sdk::json;
use busbar_plugin_sdk::records::{tag, Records};
use busbar_plugin_sdk::stamp::Stamp;
use busbar_plugin_sdk::types::KindCode;

const MAX_IMAGE_BYTES: u64 = 256 * 1024 * 1024;

static WORKER: OnceLock<SyncSender<Job>> = OnceLock::new();
static NEXT_ID: AtomicU64 = AtomicU64::new(0);

fn on_worker<F: FnOnce() -> R + Send, R: Send>(f: F) -> Result<R, String> {
    let tx = WORKER.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel::<Job>(0);
        let _ = std::thread::Builder::new()
            .name("busbar-test-pack-worker".into())
            .spawn(move || {
                while let Ok(job) = rx.recv() {
                    job.run();
                }
            });
        tx
    });
    run_on(|job| _ = tx.send(job), f).map_err(|_| "native pack worker panicked".into())
}

/// Read one regular build artifact once, using admission's image-size bound.
pub fn read_image(path: &Path) -> Result<Vec<u8>, String> {
    let file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() || meta.len() > MAX_IMAGE_BYTES {
        return Err("pack requires a regular image of at most 256 MiB".into());
    }
    let mut bytes = Vec::new();
    file.take(MAX_IMAGE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > MAX_IMAGE_BYTES {
        return Err("pack image exceeds 256 MiB".into());
    }
    Ok(bytes)
}

/// Returns `(name, version, former_names)` read from a native image's stamp and header.
pub fn identity(bytes: &[u8]) -> Result<(String, String, Vec<String>), String> {
    let stamp = sign::native_stamp(bytes)?.ok_or("native image has no stamp")?;
    let name = scan::text(&stamp.name).to_owned();
    let version = scan::text(&stamp.version).to_owned();
    let (names, ()) = inspect(bytes, &name, |_| Ok(()))?;
    Ok((name, version, names))
}

/// Complete the native manifest from the stamp and header, signing its canonical Statement.
pub fn complete(
    bytes: &[u8],
    mut manifest: sign::Manifest,
    abi_assertion: Option<u32>,
) -> Result<sign::Manifest, String> {
    if bytes.len() as u64 > MAX_IMAGE_BYTES {
        return Err("pack image exceeds 256 MiB".into());
    }
    let stamp = sign::native_stamp(bytes)?.ok_or("native image has no stamp")?;
    let kind = KindCode::from_raw(stamp.kind).ok_or("native stamp names no known kind")?;
    let name = scan::text(&stamp.name);
    let version = scan::text(&stamp.version);
    if !manifest.version.is_empty() && manifest.version != version {
        return Err(format!(
            "--version {} is not the version plugin '{name}' states in its native stamp ({version})",
            manifest.version
        ));
    }
    if manifest.name != name
        || manifest.kind != kind_word(kind)
        || abi_assertion.is_some_and(|abi| abi != stamp.kind_abi)
    {
        return Err("pack identity assertion disagrees with the native image stamp".into());
    }
    let (names, statement) = inspect(bytes, name, |opened| stated(opened, &stamp))?;
    if names.iter().filter(|word| **word == manifest.alias).count() != 1 {
        return Err("--alias must occur exactly once in the native header's former_names".into());
    }
    if !manifest.former_names.is_empty()
        && !names
            .iter()
            .filter(|word| **word != manifest.alias)
            .eq(manifest.former_names.iter())
    {
        return Err(
            "--former-name assertions must equal the native header's ordered historical names"
                .into(),
        );
    }
    manifest.name = name.into();
    manifest.version = version.into();
    manifest.kind = kind_word(kind).into();
    manifest.abi_version = stamp.kind_abi;
    manifest.former_names = names;
    manifest.statement = Some(hex::encode(statement));
    manifest.sha256 = sign::sha256_hex(bytes);
    sign::validate_structure(&manifest, bytes, &supported_abi, sign::HOST_IDENTITY)?;
    Ok(manifest)
}

struct StagedTemp(std::path::PathBuf);

impl Drop for StagedTemp {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

struct Inspection {
    opened: Option<Opened>,
    _staged: StagedTemp,
}

impl Drop for Inspection {
    fn drop(&mut self) {
        if let Some(opened) = self.opened.take() {
            let _ = on_worker(move || opened.close());
        }
    }
}

enum Undescribed {
    Refused(String),
    Panicked,
}

fn inspect<T>(
    bytes: &[u8],
    name: &str,
    then: impl FnOnce(&Opened) -> Result<T, Undescribed>,
) -> Result<(Vec<String>, T), String> {
    let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "busbar-pack-native-{}-{seq}.{}",
        std::process::id(),
        std::env::consts::DLL_EXTENSION
    ));
    std::fs::write(&path, bytes).map_err(|e| format!("native pack staging: {e}"))?;
    let staged = StagedTemp(path.clone());
    let opened = on_worker(|| Opened::open(path.as_os_str(), bytes))?
        .map_err(|why| format!("native pack header: {why:?}"))?;
    let inspection = Inspection {
        opened: Some(opened),
        _staged: staged,
    };
    let opened = inspection
        .opened
        .as_ref()
        .ok_or("native pack inspection is closed")?;
    let words = opened
        .former_names()
        .map_err(|_| "native former_names is not UTF-8")?;
    let mut names = Vec::new();
    if !words.is_empty() {
        for word in words.split(',') {
            if names.len() == 8
                || word.len() > 64
                || !sign::valid_name(word)
                || word == name
                || names.iter().any(|prior| prior == word)
            {
                return Err(
                    "native header former_names contains an invalid, duplicate or canonical name"
                        .into(),
                );
            }
            names.push(word.to_owned());
        }
    }
    match then(opened) {
        Ok(read) => Ok((names, read)),
        Err(Undescribed::Refused(why)) => Err(why),
        Err(Undescribed::Panicked) => {
            core::mem::forget(inspection);
            Err("native pack describe panicked".into())
        }
    }
}

fn stated(opened: &Opened, stamp: &Stamp) -> Result<Vec<u8>, Undescribed> {
    let mut buf = vec![0u8; busbar_host::image::OUT_MAX];
    let raw = guard_fixed(0, ENTRY_DESCRIBE, &mut buf, |lease| {
        match opened.describe(&busbar_host::HOST, lease) {
            Status::OK => Ok(lease.with_answer(<[u8]>::to_vec)),
            other => Err(other),
        }
    })
    .ok_or(Undescribed::Panicked)?
    .map_err(|status| Undescribed::Refused(format!("native pack describe status {status:?}")))?;
    let mut schema: Option<String> = None;
    for item in Records::new(&raw) {
        let rec = item.map_err(|e| Undescribed::Refused(format!("describe record: {e:?}")))?;
        if rec.tag == tag::D_SCHEMA {
            if schema.is_some() {
                return Err(Undescribed::Refused("duplicate D_SCHEMA".into()));
            }
            if rec.body.len() > MAX_SETTINGS_SCHEMA_BYTES {
                return Err(Undescribed::Refused(format!(
                    "D_SCHEMA exceeds {MAX_SETTINGS_SCHEMA_BYTES} bytes"
                )));
            }
            let text = std::str::from_utf8(rec.body)
                .map_err(|_| Undescribed::Refused("D_SCHEMA is not UTF-8".into()))?;
            let val = json::parse_value(rec.body)
                .map_err(|e| Undescribed::Refused(format!("D_SCHEMA is not valid JSON: {e}")))?;
            if !val.is_object() && !val.is_boolean() {
                return Err(Undescribed::Refused(
                    "D_SCHEMA must be a JSON Schema object or boolean".into(),
                ));
            }
            schema = Some(text.to_owned());
        }
    }
    sign::native_statement(stamp, schema.as_deref().unwrap_or_default().as_bytes())
        .map_err(Undescribed::Refused)
}
