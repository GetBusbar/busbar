// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The admitted image (feature `host`; IF §11.1 step 9, UNSAFE-MIN §2.2, §2.5): the `'static` header core
//! calls through, its stamp and its kind table, and the null check admission runs.
//!
//! Opening an image is the loader's alone (busbar-plugin-loader `image`): it dlopens the staged image, calls
//! `busbar_plugin`, bounds-checks the header, the stamp, the entry table and `former_names` against the image's
//! own segments, and leaks the library on admission, so the header it hands [`Admitted::leaked`] is never
//! unmapped. Every view here reads only a checked header.
//!
//! `unsafe` here: the stamp view, the admitted header view and the entry table view.

#![allow(unsafe_code)]

use crate::ffi::header::{LinkedPlugin, Plugin, StampBytes, stamp_kind};
use crate::ffi::raw::{Bytes, KindCode, Shared};
use crate::ffi::vt::{Entry, Kind};

/// Why an image was not opened or admitted (the loader maps each to its `Refusal`).
#[derive(Debug)]
pub enum ImageError {
    /// dlopen failed: the loader's own error, as it reported it.
    Load(Box<dyn std::error::Error + Send + Sync + 'static>),
    /// No `busbar_plugin` symbol (in the loaded image or in its bytes).
    NoSymbol,
    /// The bytes are not an image `object` can read.
    Parse,
    /// A header part lies outside the image's segments or is misaligned (H4 `ImageBounds`), named.
    Bounds(&'static str),
    /// The stamp names no kind.
    Kind,
    /// A null header or table entry (step 9, `DoorStampMismatch`), named.
    Null(&'static str),
    /// The header states a size smaller than this host reads, or more table entries than a kind may have.
    Header(&'static str),
}

/// The stamp a checked header names.
pub fn stamp_of(header: &Plugin) -> &StampBytes {
    // SAFETY: every `Plugin` reached here is a checked one: an opened header whose stamp pointer the loader
    // bounds-checked (272 bytes, aligned, inside the mapped image, which stays mapped while the header is
    // borrowed), or a `LinkedPlugin` built by `plugin()` from a `&'static StampBytes`. Stamps are immutable.
    unsafe { &*header.stamp_ptr() }
}

/// The kind table of a checked header: `entries` entries, each nullable, borrowed with the header.
fn table_of(header: &Plugin) -> &[Option<Entry>] {
    let p = header.table_ptr();
    let Some(len) = usize::try_from(header.entry_count())
        .ok()
        .filter(|len| *len <= crate::ffi::header::ENTRIES_MAX && !p.is_null())
    else {
        return &[];
    };
    // SAFETY: the table is an array of `entries` nullable `Entry` pointers, the one table layout of
    // every kind: a `LinkedPlugin`'s by `plugin()` (a `&'static Table<M, N>` with `entries == N`), a
    // dropped-in image's by its build, and the loader checked it lies, aligned and at that size, inside
    // the image, which stays mapped while the header is borrowed. It is immutable.
    unsafe { core::slice::from_raw_parts(p, len) }
}

/// The first null header or table entry of a checked header, named (admit step 9). The loader runs it on an
/// opened image before admitting it (DES-443 r3: inspect checks it, then closes the image); nothing it reads
/// outlives the call.
pub fn null_field_of(header: &Plugin) -> Option<&'static str> {
    if let Some(field) = header.null_field() {
        return Some(field);
    }
    if (header.size() as usize) < size_of::<Plugin>() {
        return Some("size");
    }
    // The entries have no names here (this module knows no kind): the kind's contract names the
    // position (`<kind>::METHODS[slot]`) when the loader reports it.
    table_of(header)
        .iter()
        .any(Option::is_none)
        .then_some("table entry")
}

/// An admitted image: a compiled-in `LinkedPlugin`, or a dropped-in image whose library is never
/// unloaded. `Copy`: it is only a pointer to an immutable, `'static` header (`Send` and `Sync` through
/// `Shared`, as `Plugin` is `Sync`).
#[derive(Clone, Copy)]
pub struct Admitted {
    plugin: Shared<Plugin>,
}

impl core::fmt::Debug for Admitted {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Admitted")
            .field("plugin", &self.plugin.get())
            .finish()
    }
}

impl Admitted {
    /// A dropped-in image the loader admitted (exit a: its library is leaked, never unloaded, I13).
    ///
    /// # Safety
    ///
    /// `plugin` is the header `busbar_plugin` returned for an image whose library is never unloaded, and the
    /// loader bounds-checked the header, its stamp, its entry table and `former_names` against the image's
    /// mapped segments and found no null field ([`null_field_of`]).
    pub unsafe fn leaked(plugin: *const Plugin) -> Admitted {
        Admitted {
            plugin: Shared::new(plugin),
        }
    }

    /// A compiled-in plugin (replaces r34's `admit_linked(&'static Plugin)`).
    pub fn linked(plugin: &'static LinkedPlugin) -> Result<Admitted, ImageError> {
        let admitted = Admitted {
            plugin: Shared::new(core::ptr::from_ref(plugin.header())),
        };
        match admitted.null_field() {
            Some(field) => Err(ImageError::Null(field)),
            None => Ok(admitted),
        }
    }

    /// A compiled-in header held as the `&'static Plugin` the SDK suites' frozen signatures take (IF §14).
    /// Safe: `Plugin`'s fields are private, so a `'static` one is a `LinkedPlugin`'s (`plugin()`). It runs the
    /// null check `linked` runs, and the loader's admission still scans the stamp (A1).
    pub fn from_header(plugin: &'static Plugin) -> Result<Admitted, ImageError> {
        let admitted = Admitted {
            plugin: Shared::new(core::ptr::from_ref(plugin)),
        };
        match admitted.null_field() {
            Some(field) => Err(ImageError::Null(field)),
            None => Ok(admitted),
        }
    }

    /// The header.
    pub fn header(&self) -> &'static Plugin {
        let p = self.plugin.get();
        // SAFETY: `p` is derived from a `&'static LinkedPlugin` / `&'static Plugin`, or is the bounds-checked
        // header `busbar_plugin` returned for an image whose library the loader leaked (`leaked`), so it is never unmapped
        // (I13); the header is immutable.
        unsafe { &*p }
    }

    /// `former_names` as checked UTF-8 (`add` and the admit path compared it with the signed manifest already);
    /// empty when the header states bytes that are not UTF-8.
    pub fn former_names(&self) -> &'static str {
        let names: Bytes<'static> = self.header().former_names_raw().bytes();
        core::str::from_utf8(names.get()).unwrap_or("")
    }

    /// The stamp bytes.
    pub fn stamp(&self) -> &'static StampBytes {
        stamp_of(self.header())
    }

    /// The kind the stamp names.
    pub fn kind(&self) -> Option<KindCode> {
        KindCode::from_raw(stamp_kind(self.stamp()))
    }

    /// Whether the stamp names kind `K`.
    pub(crate) fn is<K: Kind>(&self) -> bool {
        stamp_kind(self.stamp()) == K::CODE as u32
    }

    /// The number of entries in the image's kind table.
    pub fn entries(&self) -> usize {
        self.table().len()
    }

    /// The kind table: `entries` entries, each nullable.
    pub(crate) fn table(&self) -> &'static [Option<Entry>] {
        table_of(self.header())
    }

    /// Entry `slot` of the kind table. None: the image has fewer entries, or that entry is null.
    pub(crate) fn entry(&self, slot: usize) -> Option<Entry> {
        self.table().get(slot).copied().flatten()
    }

    /// The first null header or table entry, named.
    pub fn null_field(&self) -> Option<&'static str> {
        null_field_of(self.header())
    }
}
