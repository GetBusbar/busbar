// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Dynamic library loader and segment bounds validation for plugin images.
//! Views borrow `&Opened` until `Opened::admit` leaks the library mapping for `'static` lifetime.

use std::ffi::OsStr;

use object::{Object, ObjectSegment};

use crate::header::{EntryFn, Plugin, STAMP_SIZE, SYMBOL, StampBytes, stamp_kind};
use crate::host::{OutLease, describe_header};
use crate::image::{Admitted, ImageError, null_field_of, stamp_of};
use crate::raw::{Bytes, Host, KindCode, Shared, Status};
use crate::vt::Entry;

fn table_size(entries: u32) -> Option<usize> {
    let entries = usize::try_from(entries).ok()?;
    (entries <= crate::header::ENTRIES_MAX).then(|| entries * size_of::<Option<Entry>>())
}

struct Segments(Vec<(usize, usize)>);

impl Segments {
    fn from_object<'data, O: Object<'data>>(
        file: &O,
        entry: usize,
    ) -> Result<Segments, ImageError> {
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

    fn of(bytes: &[u8], entry: usize) -> Result<Segments, ImageError> {
        // Parse only the host OS native executable format so LTO dead-code-eliminates foreign
        // format parsers (Mach-O, PE/COFF, 32-bit ELF) from 64-bit Linux binaries.
        #[cfg(all(target_os = "linux", target_pointer_width = "64"))]
        {
            let file = object::read::elf::ElfFile64::<object::Endianness>::parse(bytes)
                .map_err(|_| ImageError::Parse)?;
            Self::from_object(&file, entry)
        }
        #[cfg(all(target_os = "macos", target_pointer_width = "64"))]
        {
            let file = object::read::macho::MachOFile64::<object::Endianness>::parse(bytes)
                .map_err(|_| ImageError::Parse)?;
            Self::from_object(&file, entry)
        }
        #[cfg(all(target_os = "windows", target_pointer_width = "64"))]
        {
            let file = object::read::pe::PeFile64::parse(bytes).map_err(|_| ImageError::Parse)?;
            Self::from_object(&file, entry)
        }
        #[cfg(not(any(
            all(target_os = "linux", target_pointer_width = "64"),
            all(target_os = "macos", target_pointer_width = "64"),
            all(target_os = "windows", target_pointer_width = "64"),
        )))]
        {
            let file = object::File::parse(bytes).map_err(|_| ImageError::Parse)?;
            Self::from_object(&file, entry)
        }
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

/// A dlopened plugin image with bounds-checked header, prior to admission.
pub struct Opened {
    lib: libloading::Library,
    /// Retains the provenance of the pointer returned by `busbar_plugin`.
    plugin: Shared<Plugin>,
}

impl Opened {
    /// Opens `path`, resolves `busbar_plugin`, and bounds-checks header structures against `bytes`.
    /// Must run on the loader's FFI worker thread because `dlopen` executes image initializers.
    pub fn open(path: &OsStr, bytes: &[u8]) -> Result<Opened, ImageError> {
        // SAFETY: `Library::new` runs image initializers; caller stages verified bytes after
        // signature, stamp, and manifest validation and invokes this on the dedicated FFI worker.
        let loaded = unsafe { libloading::Library::new(path) };
        let lib = loaded.map_err(|e| ImageError::Load(Box::new(e)))?;
        // SAFETY: `busbar_plugin` is emitted only by `export!` with the `EntryFn` signature.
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

    pub fn header(&self) -> &Plugin {
        let p = self.plugin.get();
        // SAFETY: `open` bounds- and alignment-checked `p` inside the mapped segments; the library
        // stays loaded for `&self` and the header is immutable.
        unsafe { &*p }
    }

    pub fn stamp(&self) -> &StampBytes {
        stamp_of(self.header())
    }

    pub fn former_names(&self) -> Result<&str, core::str::Utf8Error> {
        let names: Bytes<'_> = self.header().former_names_raw().bytes();
        core::str::from_utf8(names.get())
    }

    pub fn null_field(&self) -> Option<&'static str> {
        null_field_of(self.header())
    }

    /// Admits the image and permanently leaks its library mapping; returns `self` on refusal for `close`.
    pub fn admit(self) -> Result<Admitted, (Opened, ImageError)> {
        let p = self.plugin.get();
        // SAFETY: `open` bounds-checked `p` and its sub-structures. On `Ok`, `self.lib` is leaked so
        // the immutable header remains mapped for `'static`; on `Err`, the reference does not escape.
        let header: &'static Plugin = unsafe { &*p };
        match Admitted::from_header(header) {
            Ok(admitted) => {
                core::mem::forget(self.lib);
                Ok(admitted)
            }
            Err(refused) => Err((self, refused)),
        }
    }

    /// Unloads a refused image; call on the loader's FFI worker.
    pub fn close(self) {
        drop(self.lib);
    }

    /// Invokes `describe` on an opened (unadmitted) image.
    pub fn describe(&self, host: &'static Host, lease: &mut OutLease) -> Status {
        describe_header(self.header(), host, lease)
    }
}

/// Checks whether `name` is already mapped by the dynamic loader without loading it or running initializers.
#[cfg(any(unix, windows))]
pub fn name_still_loaded(name: &str) -> bool {
    #[cfg(unix)]
    // SAFETY: `RTLD_NOLOAD` probes existing mappings without loading code or running initializers,
    // and dropping the returned handle releases the probe's refcount bump.
    let found = unsafe {
        libloading::os::unix::Library::open(Some(name), libc::RTLD_NOLOAD | libc::RTLD_LAZY)
    };
    #[cfg(windows)]
    let found = libloading::os::windows::Library::open_already_loaded(name);
    found.is_ok()
}

#[cfg(all(test, unix))]
mod name_tests {
    #[test]
    fn the_noload_probe_loads_nothing() {
        let absent = "/nonexistent/busbar-ffi-noload-probe.so";
        assert!(!super::name_still_loaded(absent));
        assert!(!super::name_still_loaded(absent));
    }
}
