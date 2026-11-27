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
//! `unsafe` here: `Library::new`, `Library::get`, the opened header view, `Send` and `Sync` for `Opened`
//! and the hand-off of an admitted header (`Admitted::leaked`).

#![allow(unsafe_code)]

use std::ffi::OsStr;

use busbar_plugin_sdk::ffi::header::{stamp_kind, EntryFn, Plugin, StampBytes, STAMP_SIZE, SYMBOL};
use busbar_plugin_sdk::ffi::host::{describe_header, OutLease};
use busbar_plugin_sdk::ffi::image::{null_field_of, stamp_of, Admitted, ImageError};
use busbar_plugin_sdk::ffi::raw::{Bytes, Host, KindCode, Status};
use busbar_plugin_sdk::ffi::vt::Entry;

/// The size in bytes of a table of `entries` entries. None: more than a kind may have.
fn table_size(entries: u32) -> Option<usize> {
    let entries = usize::try_from(entries).ok()?;
    (entries <= busbar_plugin_sdk::ffi::header::ENTRIES_MAX)
        .then(|| entries * size_of::<Option<Entry>>())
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
    plugin: *const Plugin,
}

// SAFETY: `plugin` points into the image `lib` keeps mapped, at an immutable header, and is only read through
// a shared `&Plugin` borrowed from `self`; `Plugin` is `Sync` and `libloading::Library` is `Send`.
unsafe impl Send for Opened {}
// SAFETY: as above; sharing an `Opened` shares only reads of the header, and `Library` is `Sync`.
unsafe impl Sync for Opened {}

impl Opened {
    /// dlopen `path` (the staged image whose verified bytes are `bytes`), call `busbar_plugin` and
    /// bounds-check every header part (admit step 9). Runs the image's initializers: call it on the
    /// loader's ffi worker.
    pub fn open(path: &OsStr, bytes: &[u8]) -> Result<Opened, ImageError> {
        // SAFETY: loading runs the image's initializers. The loader calls this only for an image whose
        // signature, stamp and manifest it verified (admit steps 1-7), on its permanent ffi worker, and
        // native plugins are trusted code (UNSAFE-MIN §2.1 trust note).
        let lib =
            unsafe { libloading::Library::new(path) }.map_err(|e| ImageError::Load(Box::new(e)))?;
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
        let opened = Opened { lib, plugin };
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
        let p = self.plugin;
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
        if let Some(field) = self.null_field() {
            return Err((self, ImageError::Null(field)));
        }
        let plugin = self.plugin;
        core::mem::forget(self.lib);
        // SAFETY: `plugin` is the header `busbar_plugin` returned; `open` bounds-checked it, its stamp, its
        // table and `former_names` against the image's segments, the null check above found no null field,
        // and the library was just leaked, so the image is never unloaded (I13).
        Ok(unsafe { Admitted::leaked(plugin) })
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
