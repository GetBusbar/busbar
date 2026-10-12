// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Admitted plugin image views (stamp, vtable, and null-entry validation).
//! Admitted libraries are intentionally leaked so their `'static` headers stay mapped for process lifetime.

use crate::header::{LinkedPlugin, Plugin, StampBytes, stamp_kind};
use crate::raw::{KindCode, Shared};
use crate::vt::{Entry, Kind};

/// Reason an image failed to open or pass admission checks.
#[derive(Debug)]
pub enum ImageError {
    Load(Box<dyn std::error::Error + Send + Sync + 'static>),
    NoSymbol,
    Parse,
    /// Named header field lies outside mapped image segments or is misaligned.
    Bounds(&'static str),
    Kind,
    Null(&'static str),
    /// Header size is smaller than `Plugin` or entry count exceeds `ENTRIES_MAX`.
    Header(&'static str),
}

/// Returns the stamp referenced by a bounds-checked plugin header.
pub fn stamp_of(header: &Plugin) -> &StampBytes {
    // SAFETY: `header` is either a `LinkedPlugin` static or loader-checked (272 bytes, aligned,
    // inside a mapped image that outlives `header`). Stamps are immutable.
    unsafe { &*header.stamp_ptr() }
}

/// The bounds-checked header's entry table; empty when it states more than `ENTRIES_MAX` entries, which admission
/// refuses.
pub(crate) fn table_of(header: &Plugin) -> &[Option<Entry>] {
    let p = header.table_ptr();
    let Some(len) = usize::try_from(header.entry_count())
        .ok()
        .filter(|len| *len <= crate::header::ENTRIES_MAX && !p.is_null())
    else {
        return &[];
    };
    // SAFETY: `p` points to `len` immutable `Option<Entry>` items, validated by `plugin()` or
    // bounds- and alignment-checked by the loader against the mapped image.
    unsafe { core::slice::from_raw_parts(p, len) }
}

/// Returns the first null header or vtable entry name, if any.
pub fn null_field_of(header: &Plugin) -> Option<&'static str> {
    if let Some(field) = header.null_field() {
        return Some(field);
    }
    if (header.size() as usize) < size_of::<Plugin>() {
        return Some("size");
    }
    table_of(header)
        .iter()
        .any(Option::is_none)
        .then_some("table entry")
}

/// Handle to an admitted plugin image (compiled-in or permanently mapped).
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
    /// Admits a compiled-in plugin header.
    pub fn linked(plugin: &'static LinkedPlugin) -> Result<Admitted, ImageError> {
        Admitted::from_header(plugin.header())
    }

    /// Admits a `'static` plugin header (compiled-in or permanently leaked by the loader).
    pub fn from_header(plugin: &'static Plugin) -> Result<Admitted, ImageError> {
        if plugin.entry_count() > crate::header::ENTRIES_MAX as u32 {
            return Err(ImageError::Header("entries"));
        }
        let admitted = Admitted {
            plugin: Shared::new(core::ptr::from_ref(plugin)),
        };
        match admitted.null_field() {
            Some(field) => Err(ImageError::Null(field)),
            None => Ok(admitted),
        }
    }

    pub fn header(&self) -> &'static Plugin {
        let p = self.plugin.get();
        // SAFETY: `p` comes from a `'static` header or a loader-checked leaked library; immutable and never unmapped.
        unsafe { &*p }
    }

    /// Returns `former_names` as UTF-8, or empty if invalid UTF-8.
    pub fn former_names(&self) -> &'static str {
        core::str::from_utf8(self.header().former_names_raw().get()).unwrap_or("")
    }

    pub fn stamp(&self) -> &'static StampBytes {
        stamp_of(self.header())
    }

    pub fn kind(&self) -> Option<KindCode> {
        KindCode::from_raw(stamp_kind(self.stamp()))
    }

    pub(crate) fn is<K: Kind>(&self) -> bool {
        stamp_kind(self.stamp()) == K::CODE as u32
    }

    pub fn entries(&self) -> usize {
        self.table().len()
    }

    pub(crate) fn table(&self) -> &'static [Option<Entry>] {
        table_of(self.header())
    }

    pub(crate) fn entry(&self, slot: usize) -> Option<Entry> {
        self.table().get(slot).copied().flatten()
    }

    pub fn null_field(&self) -> Option<&'static str> {
        null_field_of(self.header())
    }
}
