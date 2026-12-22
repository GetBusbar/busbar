// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Dynamic plugin staging and `dlopen` admission on a permanent FFI worker thread
//! (sealed Linux `memfd` or `0700` temp file with TOCTOU re-hash; admitted libraries stay mapped).

use std::sync::mpsc::{self, SyncSender};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::{borrow::Cow, fs::OpenOptions, io::Write as _, path::PathBuf};

use crate::errors::Refusal;
use busbar_artifact_verifier::sign::{self, Manifest};
use busbar_plugin_sdk::ffi::os::worker::{run_on, Job};
use busbar_plugin_sdk::ffi::{
    image::ImageError,
    loader::{name_still_loaded, Opened},
};
use zerocopy::IntoBytes as _;

use crate::image::{judge, parse_former_names, text, Image, PLUGIN_REFUSED};

const MAX_REASON_CHARS: usize = 512;

type Staged = Box<dyn std::any::Any + Send>;

static WORKER: OnceLock<SyncSender<Job>> = OnceLock::new();
static KEPT: Mutex<Vec<Staged>> = Mutex::new(Vec::new());

impl_one! { fn keep(staged: Staged) { KEPT.lock().unwrap_or_else(PoisonError::into_inner).push(staged); } }

fn format_image_error(err: &ImageError) -> String {
    match err {
        ImageError::Load(inner) => {
            let clean: String = inner
                .to_string()
                .chars()
                .take(MAX_REASON_CHARS)
                .map(|c| match c {
                    '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' => {
                        ' '
                    }
                    c if c.is_control() => ' ',
                    c => c,
                })
                .collect();
            format!("dlopen failed: {clean}")
        }
        ImageError::NoSymbol => "missing required `busbar_plugin` symbol".to_owned(),
        ImageError::Parse => "not a readable native library image".to_owned(),
        ImageError::Bounds(part) => format!("header part `{part}` lies outside image bounds"),
        ImageError::Kind => "stamp names no known plugin kind".to_owned(),
        ImageError::Null(field) => format!("header or entry table has null `{field}`"),
        ImageError::Header(why) => format!("invalid plugin header: {why}"),
    }
}

fn on_worker<F: FnOnce() -> R + Send, R: Send>(f: F) -> Result<R, String> {
    let tx = WORKER.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel::<Job>(0);
        let _ = std::thread::Builder::new()
            .name("busbar-ffi-worker".into())
            .spawn(move || {
                while let Ok(job) = rx.recv() {
                    job.run();
                }
            });
        tx
    });
    run_on(|job| _ = tx.send(job), f)
        .map_err(|_| "plugin initializer panicked during dlopen".to_owned())
}

fn hash_file(file: &mut std::fs::File) -> Result<[u8; 32], String> {
    use std::io::{Read as _, Seek as _};
    let mut buf = Vec::new();
    file.rewind()
        .and_then(|()| file.read_to_end(&mut buf))
        .map_err(|e| format!("staging file read failed: {e}"))?;
    Ok(busbar_crypto::sha256(&buf))
}

#[cfg(target_os = "linux")]
fn try_open_memfd(bytes: &[u8]) -> Result<(Opened, PathBuf, Staged), String> {
    use rustix::fs::{fcntl_add_seals, memfd_create, MemfdFlags, SealFlags};
    use std::os::fd::AsRawFd as _;
    let flags = MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING;
    let fd = memfd_create(c"busbar-plugin", flags)
        .map_err(|e| format!("memfd_create: {}", std::io::Error::from(e)))?;
    {
        use std::io::Seek as _;
        let mut f = std::fs::File::from(fd.try_clone().map_err(|e| format!("memfd dup: {e}"))?);
        f.write_all(bytes)
            .and_then(|()| f.flush())
            .and_then(|()| f.rewind())
            .map_err(|e| format!("memfd write: {e}"))?;
    }
    let seals = SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL;
    fcntl_add_seals(&fd, seals).map_err(|e| format!("memfd seal: {}", std::io::Error::from(e)))?;
    let path = PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd()));
    let opened =
        on_worker(|| Opened::open(path.as_os_str(), bytes))?.map_err(|e| format_image_error(&e))?;
    Ok((opened, path, Box::new(fd)))
}

fn open_staged_file(bytes: &[u8]) -> Result<(Opened, PathBuf, Staged), String> {
    #[cfg(unix)]
    use std::os::unix::fs::{
        DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
    };
    #[cfg(windows)]
    use std::os::windows::fs::OpenOptionsExt as _;
    #[cfg(unix)]
    let (dir, euid) = {
        let euid = rustix::process::geteuid().as_raw();
        let dir = std::env::temp_dir().join(format!("busbar-plugin-staging-{euid}"));
        if std::fs::symlink_metadata(&dir).is_err() {
            let _ = std::fs::DirBuilder::new().mode(0o700).create(&dir);
        }
        let dm = std::fs::symlink_metadata(&dir)
            .map_err(|e| format!("cannot stat plugin staging dir '{}': {e}", dir.display()))?;
        if dm.file_type().is_symlink()
            || !dm.is_dir()
            || dm.uid() != euid
            || (dm.mode() & 0o077) != 0
        {
            return Err(format!(
                "plugin staging dir '{}' must be a regular 0700 directory owned by euid {euid}",
                dir.display()
            ));
        }
        (dir, euid)
    };
    #[cfg(not(unix))]
    let dir = std::env::temp_dir();
    let rnd = busbar_crypto::random::<12>().map_err(|_| "random generator failed".to_owned())?;
    let hex = busbar_plugin_sdk::codec::hex_lower(&rnd);
    let path = dir.join(format!("plugin-{hex}.{}", std::env::consts::DLL_EXTENSION));
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    opts.mode(0o600);
    #[cfg(windows)]
    opts.share_mode(0);
    let drop_fail = |file: Option<std::fs::File>, why: String| {
        drop(file);
        let _ = std::fs::remove_file(&path);
        Err(why)
    };
    {
        let mut wf = opts
            .open(&path)
            .map_err(|e| format!("cannot create plugin staging file: {e}"))?;
        if let Err(e) = wf.write_all(bytes).and_then(|()| wf.sync_all()) {
            return drop_fail(Some(wf), format!("cannot write plugin staging file: {e}"));
        }
        #[cfg(unix)]
        if let Err(e) = wf.set_permissions(std::fs::Permissions::from_mode(0o400)) {
            let why = format!("cannot set 0400 mode on staging file: {e}");
            return drop_fail(Some(wf), why);
        }
    }
    let mut ro = OpenOptions::new();
    ro.read(true);
    #[cfg(windows)]
    ro.share_mode(1);
    let mut file = match ro.open(&path) {
        Ok(f) => f,
        Err(e) => return drop_fail(None, format!("cannot reopen plugin staging file: {e}")),
    };
    let expected = busbar_crypto::sha256(bytes);
    #[cfg(unix)]
    let (dev, ino) = {
        let Ok(om) = file.metadata() else {
            return drop_fail(Some(file), "cannot stat plugin staging handle".into());
        };
        if om.uid() != euid || (om.mode() & 0o7777) != 0o400 || om.nlink() != 1 {
            return drop_fail(
                Some(file),
                "staging file failed 0400 single-link ownership check".into(),
            );
        }
        (om.dev(), om.ino())
    };
    let pre = hash_file(&mut file);
    if pre.as_ref().ok() != Some(&expected) {
        return drop_fail(
            Some(file),
            pre.err()
                .unwrap_or_else(|| "staging hash mismatch before dlopen".into()),
        );
    }
    let opened = match on_worker(|| Opened::open(path.as_os_str(), bytes)) {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => return drop_fail(Some(file), format_image_error(&e)),
        Err(why) => return drop_fail(Some(file), why),
    };
    let post = (|| -> Result<(), String> {
        #[cfg(unix)]
        {
            let m = std::fs::symlink_metadata(&path)
                .map_err(|e| format!("staging file disappeared after dlopen: {e}"))?;
            if m.file_type().is_symlink()
                || m.dev() != dev
                || m.ino() != ino
                || m.uid() != euid
                || (m.mode() & 0o7777) != 0o400
                || m.nlink() != 1
            {
                return Err("staging file identity changed during dlopen (TOCTOU)".to_owned());
            }
        }
        if hash_file(&mut file)? != expected {
            return Err("staging file digest changed during dlopen (TOCTOU)".to_owned());
        }
        Ok(())
    })();
    if let Err(why) = post {
        let _ = on_worker(move || opened.close());
        return drop_fail(Some(file), why);
    }
    // The mapping and `file` hold the checked inode, so its name can go.
    #[cfg(unix)]
    let _ = std::fs::remove_file(&path);
    Ok((opened, path, Box::new(file)))
}

/// Stages verified `bytes`, opens on the permanent FFI worker, validates stamp/manifest/ABI, and admits or closes.
pub(crate) fn open_and_admit(
    bytes: &[u8],
    manifest: &Manifest,
    slot: u32,
    first_party: bool,
    trusted: bool,
    keys_version: Option<u64>,
) -> Result<Image, Refusal> {
    let refuse = |why: String| {
        let said = format!("plugin `{}` was refused: {why}", manifest.name);
        Refusal::new(PLUGIN_REFUSED, said)
    };
    let scanned = sign::native_stamp(bytes)
        .map_err(&refuse)?
        .ok_or_else(|| refuse("missing 1.6.0 native plugin stamp".to_owned()))?;
    // Judged before the library is opened: `dlopen` runs its initializers.
    let kind = judge(&scanned).map_err(|why| refuse(why.to_owned()))?;
    let (name, version) = (text(&scanned.name), text(&scanned.version));
    if name != manifest.name || version != manifest.version || kind.word() != manifest.kind {
        return Err(refuse(format!(
            "stamp ({name} {version} kind={}) disagrees with manifest ({} {} kind={})",
            kind.word(),
            manifest.name,
            manifest.version,
            manifest.kind
        )));
    }
    #[cfg(target_os = "linux")]
    let (opened, path, staged) = try_open_memfd(bytes)
        .or_else(|_| open_staged_file(bytes))
        .map_err(&refuse)?;
    #[cfg(not(target_os = "linux"))]
    let (opened, path, staged) = open_staged_file(bytes).map_err(&refuse)?;
    // A refused image the loader keeps mapped keeps its staged file: a reused name would resolve to its code.
    let abort = |opened: Opened, staged: Staged, why: String| {
        let at = path.to_string_lossy();
        let mapped = on_worker(|| {
            opened.close();
            name_still_loaded(&at)
        });
        if mapped.unwrap_or(true) {
            keep(staged);
        }
        refuse(why)
    };
    if opened.stamp().0.as_slice() != scanned.as_bytes() {
        let why = "loaded plugin stamp differs from verified library bytes".to_owned();
        return Err(abort(opened, staged, why));
    }
    if let Some(field) = opened.null_field() {
        let why = format!("header or entry table has null `{field}`");
        return Err(abort(opened, staged, why));
    }
    let admitted = match opened.admit() {
        Ok(a) => a,
        Err((opened, err)) => return Err(abort(opened, staged, format_image_error(&err))),
    };
    let former_names = parse_former_names(admitted.former_names());
    keep(staged);
    Ok(Image {
        alias: Cow::Owned(manifest.alias.clone()),
        name,
        version,
        kind,
        revision: scanned.kind_revision,
        slot,
        former_names,
        bundled: false,
        first_party,
        trusted,
        keys_version,
        admitted,
        describe_cache: std::sync::OnceLock::new(),
    })
}

#[cfg(test)]
mod fix1_tests {
    use super::*;

    #[test]
    fn fix1_a_stamp_for_another_target_is_refused_before_the_library_is_opened() {
        let linked = crate::Linked {
            alias: "host-test-stub",
            plugin: &crate::instance::test_stub::PLUGIN,
        };
        let stub = crate::admit(linked, 0).expect("admit the stub");
        // A whole stamp, stated for another target, in bytes no loader can open.
        let mut bytes = stub.admitted.stamp().0.to_vec();
        bytes[184..216].fill(0);
        bytes[184..196].copy_from_slice(b"other-target");
        let manifest = Manifest {
            name: stub.name.clone(),
            alias: "stub".to_owned(),
            kind: stub.kind.word().to_owned(),
            version: stub.version.clone(),
            ..Manifest::default()
        };
        let opened = open_and_admit(&bytes, &manifest, 0, false, false, None);
        let why = opened.expect_err("another target's image").text;
        assert!(why.contains("it was built for another target"), "{why}");
    }
}
