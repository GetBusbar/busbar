// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The loader's door to an image (IF §11.1 steps 8-9, UNSAFE-MIN §2.2, §2.5): core's one loading module, and
//! with busbar-plugin-sdk's `ffi` the only place `unsafe` is allowed for the plugin boundary.
//!
//! `Opened::open` dlopens the staged image, calls `busbar_plugin` and bounds-checks the header, the stamp,
//! the entry table and `former_names` against the image's own segments (H4: `object` over the bytes the
//! loader already holds; base = `busbar_plugin`'s address minus its symbol value). Every view before
//! admission borrows `&Opened`, and nothing `'static` exists until `Opened::admit` leaks the library
//! (exit a) and hands the sdk its admitted header; `Opened::close` drops it, on the loader's ffi worker
//! (exit b). Calling the image (describe, open, the kind entries) is the sdk's codec, never here.
//!
//! `unsafe` here (pinned in unsafe.yaml's `loader` row): `Library::new`, `Library::get`, the opened header view and
//! the admitted header view (`'static` once the library is leaked).

use std::ffi::OsStr;

use object::{Object, ObjectSegment};

use crate::header::{EntryFn, Plugin, STAMP_SIZE, SYMBOL, StampBytes, stamp_kind};
use crate::host::{OutLease, describe_header};
use crate::image::{Admitted, ImageError, null_field_of, stamp_of};
use crate::raw::{Bytes, Host, KindCode, Shared, Status};
use crate::vt::Entry;

/// The size in bytes of a table of `entries` entries. None: more than a kind may have.
fn table_size(entries: u32) -> Option<usize> {
    let entries = usize::try_from(entries).ok()?;
    (entries <= crate::header::ENTRIES_MAX).then(|| entries * size_of::<Option<Entry>>())
}

/// The image's mapped segments, at run time.
struct Segments(Vec<(usize, usize)>);

impl Segments {
    fn of(bytes: &[u8], entry: usize) -> Result<Segments, ImageError> {
        let file = object::File::parse(bytes).map_err(|_| ImageError::Parse)?;
        let exports = file.exports().map_err(|_| ImageError::Parse)?;
        let symbol = exports
            .iter()
            .find(|e| matches!(e.name(), b"busbar_plugin" | b"_busbar_plugin"))
            .ok_or(ImageError::NoSymbol)?;
        let base = entry.wrapping_sub(symbol.address() as usize);
        Ok(Segments(
            file.segments()
                .map(|segment| {
                    let start = base.wrapping_add(segment.address() as usize);
                    (start, start.saturating_add(segment.size() as usize))
                })
                .collect(),
        ))
    }
    /// `[addr, addr + len)` lies inside one segment and `addr` is `align`-aligned.
    fn check(
        &self,
        what: &'static str,
        addr: usize,
        len: usize,
        align: usize,
    ) -> Result<(), ImageError> {
        let Some(end) = addr.checked_add(len) else {
            return Err(ImageError::Bounds(what));
        };
        let inside = self
            .0
            .iter()
            .any(|&(start, stop)| addr >= start && end <= stop);
        if inside && addr.is_multiple_of(align) {
            Ok(())
        } else {
            Err(ImageError::Bounds(what))
        }
    }
}

/// A dlopened image, header checked, not admitted.
pub struct Opened {
    lib: libloading::Library,
    /// The header `busbar_plugin` returned, kept as that pointer (its provenance intact) for the views.
    plugin: Shared<Plugin>,
}

impl Opened {
    /// dlopen `path` (the staged image whose verified bytes are `bytes`), call `busbar_plugin` and
    /// bounds-check every header part (admit step 9). Runs the image's initializers: call it on the
    /// loader's ffi worker.
    pub fn open(path: &OsStr, bytes: &[u8]) -> Result<Opened, ImageError> {
        // SAFETY: `Library::new` runs the image's initializers, whose soundness no check here can prove;
        // native plugins are trusted code (UNSAFE-MIN §2.1 trust note). The one caller, plugin-loader's
        // admit step 8 (`stage::open_on_worker`), passes only a path it staged with the verified bytes
        // unchanged after checking their signature, stamp and manifest (admit steps 1-7), and calls this
        // on its permanent ffi worker, the only thread that runs an image's code before admission.
        let loaded = unsafe { libloading::Library::new(path) };
        let lib = loaded.map_err(|e| ImageError::Load(Box::new(e)))?;
        // SAFETY: `busbar_plugin` is emitted only by `export!`, with exactly this signature.
        let symbol = unsafe { lib.get::<EntryFn>(SYMBOL) };
        let entry = match symbol {
            Ok(symbol) => *symbol,
            Err(_) => return Err(ImageError::NoSymbol),
        };
        let segments = Segments::of(bytes, entry as usize)?;
        let plugin = entry();
        segments.check(
            "header",
            plugin.addr(),
            size_of::<Plugin>(),
            align_of::<Plugin>(),
        )?;
        let opened = Opened {
            lib,
            plugin: Shared::new(plugin),
        };
        let header = opened.header();
        segments.check(
            "stamp",
            header.stamp_ptr().addr(),
            STAMP_SIZE,
            align_of::<StampBytes>(),
        )?;
        if (header.size() as usize) < size_of::<Plugin>() {
            return Err(ImageError::Header("size"));
        }
        KindCode::from_raw(stamp_kind(stamp_of(header))).ok_or(ImageError::Kind)?;
        let table = table_size(header.entry_count()).ok_or(ImageError::Header("entries"))?;
        segments.check(
            "table",
            header.table_ptr().addr(),
            table,
            align_of::<usize>(),
        )?;
        let (names, len) = header.former_names_raw().bytes().span();
        if len > 0 {
            segments.check("former_names", names, len, 1)?;
        }
        Ok(opened)
    }

    /// The header (bounds-checked by `open`), borrowed from `self`.
    pub fn header(&self) -> &Plugin {
        let p = self.plugin.get();
        // SAFETY: `p` is the pointer `busbar_plugin` returned. `open` checked that the header lies, aligned,
        // inside the image's mapped segments; the image stays mapped while `self` holds the library, and
        // the view borrows `self`. The header is immutable.
        unsafe { &*p }
    }

    /// The stamp bytes (bounds-checked), borrowed from `self`.
    pub fn stamp(&self) -> &StampBytes {
        stamp_of(self.header())
    }

    /// `former_names` as checked UTF-8, borrowed from `self`.
    pub fn former_names(&self) -> Result<&str, core::str::Utf8Error> {
        let names: Bytes<'_> = self.header().former_names_raw().bytes();
        core::str::from_utf8(names.get())
    }

    /// The first null header or table entry, named, without admitting the image (DES-443 r3: inspect checks it
    /// on the opened image, then closes it). The same check `admit` runs; nothing it reads outlives the call.
    pub fn null_field(&self) -> Option<&'static str> {
        null_field_of(self.header())
    }

    /// Exit a: the image is admitted and never unloaded (I13). A null header or table entry refuses it
    /// and hands the image back for `close`.
    pub fn admit(self) -> Result<Admitted, (Opened, ImageError)> {
        let p = self.plugin.get();
        // SAFETY: `p` is the header `busbar_plugin` returned; `open` bounds-checked it, its stamp, its table and
        // `former_names` against the image's segments. On the one path that keeps the view (OK), the library is
        // leaked before this returns, so the image is never unloaded (I13) and the immutable header lives for the
        // rest of the process; on a refusal the view is dropped here, before the image goes back for `close`.
        let header: &'static Plugin = unsafe { &*p };
        match Admitted::from_header(header) {
            Ok(admitted) => {
                core::mem::forget(self.lib);
                Ok(admitted)
            }
            Err(refused) => Err((self, refused)),
        }
    }

    /// Exit b: unload a refused image. Call it on the loader's ffi worker.
    pub fn close(self) {
        drop(self.lib);
    }

    /// Cold: an opened image's describe items, borrowed from the opened image (no admission; DES-443 r3). The
    /// caller runs it on a permanent plugin worker and closes the image afterwards.
    pub fn describe(&self, host: &'static Host, lease: &mut OutLease) -> Status {
        describe_header(self.header(), host, lease)
    }
}

/// Whether the dynamic loader maps a library at `name`, asked without loading anything: `RTLD_NOLOAD` on unix, the
/// already-loaded module lookup (`GetModuleHandleExW`) on Windows. A found handle is released at once, which only
/// drops the reference the probe took. Call it on the loader's ffi worker, as every dlopen.
#[cfg(any(unix, windows))]
pub fn name_still_loaded(name: &str) -> bool {
    #[cfg(unix)]
    // SAFETY: libloading marks every `dlopen` unsafe because loading runs the library's initialisers. With
    // RTLD_NOLOAD the dynamic loader loads nothing and runs no initialiser: it only answers whether `name` is
    // already mapped, bumping that mapping's reference count, which dropping the handle below gives back. No safe
    // API asks the loader this (libloading's safe surface has no NOLOAD form on unix).
    let found = unsafe {
        libloading::os::unix::Library::open(Some(name), libc::RTLD_NOLOAD | libc::RTLD_LAZY)
    };
    #[cfg(windows)]
    let found = libloading::os::windows::Library::open_already_loaded(name);
    found.is_ok()
}

#[cfg(all(test, unix))]
mod name_tests {
    /// The NOLOAD probe answers for what the process maps, and loads nothing for what it does not: a library
    /// name no loader maps reads as not loaded (and stays unloaded: a second probe still answers false).
    #[test]
    fn the_noload_probe_loads_nothing() {
        let absent = "/nonexistent/busbar-ffi-noload-probe.so";
        assert!(!super::name_still_loaded(absent));
        assert!(!super::name_still_loaded(absent));
    }
}
