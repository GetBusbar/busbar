// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plugin ABI header, `LinkedPlugin`, `plugin()`, and the `export!` macro.

use crate::raw::{Shared, Str};
use crate::shim::{self, Image};
use crate::vt::{CancelFn, CloseFn, Entry, Kind, Table};

pub const STAMP_SIZE: usize = 272;
pub const STAMP_KIND_AT: usize = 24;
/// Maximum entries a kind vtable may hold (one method mask).
pub const ENTRIES_MAX: usize = 56;

/// Header entries in order: describe, open, resume, cancel, close.
#[cfg(feature = "host")]
pub(crate) type Entries = (
    Option<Entry>,
    Option<Entry>,
    Option<Entry>,
    Option<CancelFn>,
    Option<CloseFn>,
);
/// Generic lifecycle entries in order: health, drain.
#[cfg(feature = "host")]
pub type Lifecycle = (Option<Entry>, Option<Entry>);

mechanism! {
/// Raw 272-byte, 8-byte-aligned plugin stamp; `busbar-plugin-sdk::Stamp` provides the typed view.
#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct StampBytes(pub [u8; 272]);

/// C-layout header returned by `busbar_plugin`. Prefix-versioned by `size` (fields are only ever appended).
#[repr(C)]
pub struct Plugin {
    size: u32,
    entries: u32,
    stamp: Shared<StampBytes>,
    table: Shared<Option<Entry>>,
    describe: Option<Entry>,
    open: Option<Entry>,
    resume: Option<Entry>,
    cancel: Option<CancelFn>,
    close: Option<CloseFn>,
    former_names: Str<'static>,
    /// Sync health check returning one `HEALTH` record (no `Need`, no I/O).
    health: Option<Entry>,
    /// Idempotent drain notification (`DrainHead { deadline_ms }`); `close` follows.
    drain: Option<Entry>,
}

pub const OPEN_DRY_RUN: u32 = 1;
/// Sessionless pre-open `narrate` flag (used alongside `OPEN_DRY_RUN` when `FMT_NARRATES` is declared).
pub const OPEN_NARRATE: u32 = 2;
pub const SYMBOL: &[u8] = b"busbar_plugin\0";
}

/// Signature of the exported `busbar_plugin` symbol.
pub type EntryFn = extern "C" fn() -> *const Plugin;

// Private field offsets for C header static assertions.
pub const PLUGIN_SIZE_AT: usize = core::mem::offset_of!(Plugin, size);
pub const PLUGIN_ENTRIES_AT: usize = core::mem::offset_of!(Plugin, entries);
pub const PLUGIN_STAMP_AT: usize = core::mem::offset_of!(Plugin, stamp);
pub const PLUGIN_TABLE_AT: usize = core::mem::offset_of!(Plugin, table);
pub const PLUGIN_DESCRIBE_AT: usize = core::mem::offset_of!(Plugin, describe);
pub const PLUGIN_OPEN_AT: usize = core::mem::offset_of!(Plugin, open);
pub const PLUGIN_RESUME_AT: usize = core::mem::offset_of!(Plugin, resume);
pub const PLUGIN_CANCEL_AT: usize = core::mem::offset_of!(Plugin, cancel);
pub const PLUGIN_CLOSE_AT: usize = core::mem::offset_of!(Plugin, close);
pub const PLUGIN_FORMER_NAMES_AT: usize = core::mem::offset_of!(Plugin, former_names);
pub const PLUGIN_HEALTH_AT: usize = core::mem::offset_of!(Plugin, health);
pub const PLUGIN_DRAIN_AT: usize = core::mem::offset_of!(Plugin, drain);

// `Plugin` is `Sync` structurally: pointers target immutable image statics that remain mapped once admitted.

/// Validated plugin header constructed via `plugin()`.
#[repr(transparent)]
pub struct LinkedPlugin(Plugin);

impl LinkedPlugin {
    pub const fn as_ptr(&self) -> *const Plugin {
        &self.0
    }
    pub const fn plugin(&'static self) -> &'static Plugin {
        &self.0
    }
    #[cfg(feature = "host")]
    pub(crate) const fn header(&self) -> &Plugin {
        &self.0
    }
}

impl core::ops::Deref for LinkedPlugin {
    type Target = Plugin;
    fn deref(&self) -> &Plugin {
        &self.0
    }
}

pub const fn stamp_kind(stamp: &StampBytes) -> u32 {
    let b = &stamp.0;
    u32::from_le_bytes([
        b[STAMP_KIND_AT],
        b[STAMP_KIND_AT + 1],
        b[STAMP_KIND_AT + 2],
        b[STAMP_KIND_AT + 3],
    ])
}

/// Builds image `M`'s header for kind `K`, verifying at compile time that `stamp` matches `K`.
pub const fn plugin<M: Image, K: Kind, const N: usize>(
    table: &'static Table<M, N>,
    stamp: &'static StampBytes,
    former_names: Str<'static>,
) -> LinkedPlugin {
    assert!(
        stamp_kind(stamp) == K::CODE as u32,
        "the stamp names another kind"
    );
    assert!(N <= ENTRIES_MAX, "a kind table holds at most 56 entries");
    let describe: Entry = shim::describe::<M>;
    let open: Entry = shim::open::<M>;
    let resume: Entry = shim::resume::<M>;
    let health: Entry = shim::health::<M>();
    let drain: Entry = shim::drain::<M>();
    LinkedPlugin(Plugin {
        size: size_of::<Plugin>() as u32,
        entries: N as u32,
        stamp: Shared::new(core::ptr::from_ref(stamp)),
        table: Shared::new(table.as_ptr()),
        describe: Some(describe),
        open: Some(open),
        resume: Some(resume),
        cancel: Some(shim::cancel::<M>),
        close: Some(shim::close::<M>),
        former_names,
        health: Some(health),
        drain: Some(drain),
    })
}

impl Plugin {
    /// Returns the name of the first null header entry, if any.
    pub fn null_field(&self) -> Option<&'static str> {
        [
            ("stamp", self.stamp.get().is_null()),
            ("table", self.table.get().is_null()),
            ("describe", self.describe.is_none()),
            ("open", self.open.is_none()),
            ("resume", self.resume.is_none()),
            ("cancel", self.cancel.is_none()),
            ("close", self.close.is_none()),
            ("health", self.health.is_none()),
            ("drain", self.drain.is_none()),
        ]
        .into_iter()
        .find_map(|(name, null)| null.then_some(name))
    }
    /// Header size in bytes declared by the image (host never reads past this prefix).
    pub const fn size(&self) -> u32 {
        self.size
    }
    pub const fn entry_count(&self) -> u32 {
        self.entries
    }
    #[cfg(feature = "host")]
    pub fn stamp_ptr(&self) -> *const StampBytes {
        self.stamp.get()
    }
    #[cfg(feature = "host")]
    pub fn table_ptr(&self) -> *const Option<Entry> {
        self.table.get()
    }
    #[cfg(feature = "host")]
    pub(crate) fn entries(&self) -> Entries {
        (
            self.describe,
            self.open,
            self.resume,
            self.cancel,
            self.close,
        )
    }
    #[cfg(feature = "host")]
    pub fn lifecycle(&self) -> Lifecycle {
        (self.health, self.drain)
    }
    /// The former names as the image states them: bytes, since nothing has checked that they are UTF-8.
    #[cfg(feature = "host")]
    pub fn former_names_raw(&self) -> crate::raw::Bytes<'static> {
        self.former_names.bytes()
    }
}

/// Exports the `busbar_plugin` C entry symbol returning `$p`'s static header.
///
/// ```text
/// busbar_plugin_sdk::export!(my_logic_crate::PLUGIN);
/// ```
#[macro_export]
macro_rules! export {
    ($p:path) => {
        const _: () = {
            // SAFETY: reserved plugin entry symbol matching the loader's C signature; LinkedPlugin
            // binds the static header to its image's table and shims, and the host never frees it.
            #[unsafe(no_mangle)]
            pub extern "C" fn busbar_plugin() -> *const $crate::Plugin {
                $crate::LinkedPlugin::as_ptr(&$p)
            }
        };
    };
}

#[cfg(all(test, not(loom)))]
mod fixture {
    use super::*;
    use crate::raw::KindCode;
    use crate::raw::{Bytes, ChainBytes, Host, Out, Status, Token};
    use crate::shim::{ChainFut, Opening, Step};
    use crate::slots::{ChainBox, ChainRef, Slots};
    use crate::vt::{ChainArgs, kind};

    pub struct Fixture;
    static GLOBAL: Slots<ChainBox<(), ()>> = Slots::new();

    impl Image for Fixture {
        type Plugin = ();
        type Session = ();
        type Reply = ();
        type Inbox = ();
        fn global() -> &'static Slots<ChainBox<(), ()>> {
            &GLOBAL
        }
        fn describe(_h: &'static Host, _out: &mut Out<'_>) -> Status {
            Status::OK
        }
        fn open(
            _h: &'static Host,
            _config: Bytes<'_>,
            _chained: ChainBytes,
            _flags: u32,
            _out: &mut Out<'_>,
        ) -> Opening<(), ()> {
            Opening::Done(Status::OK)
        }
        fn poll(
            mut chain: ChainRef<'_, (), ()>,
            _results: Option<ChainBytes>,
            _out: &mut Out<'_>,
        ) -> Step {
            match chain.poll() {
                core::task::Poll::Ready(()) => Step::Ready(Status::OK),
                core::task::Poll::Pending => Step::Fault,
            }
        }
        fn parked(_token: Token, _out: &mut Out<'_>) -> Status {
            Status::NEED
        }
        fn opened(_token: Token, _out: &mut Out<'_>) -> Status {
            Status::OK
        }
        fn start<'i, const S: usize>(
            _p: &'i (),
            _h: &'static Host,
            args: ChainArgs<'_>,
        ) -> Option<(ChainFut<'i, ()>, ())> {
            let reference = args.blob(0)?;
            Some((
                Box::pin(async move {
                    let _ = reference.len();
                }),
                (),
            ))
        }
    }

    static TABLE: Table<Fixture, 1> = Table::new([shim::starts::<Fixture, 0>()]);
    static STAMP: StampBytes = {
        let mut bytes = [0u8; STAMP_SIZE];
        bytes[STAMP_KIND_AT] = KindCode::Secret as u8;
        StampBytes(bytes)
    };
    pub static PLUGIN: LinkedPlugin =
        plugin::<Fixture, kind::Secret, 1>(&TABLE, &STAMP, Str::EMPTY);

    crate::export!(PLUGIN);

    /// A header that states more entries than a table may hold.
    #[cfg(feature = "host")]
    static OVERFULL: Plugin = {
        let mut header = plugin::<Fixture, kind::Secret, 1>(&TABLE, &STAMP, Str::EMPTY).0;
        header.entries = ENTRIES_MAX as u32 + 1;
        header
    };

    #[test]
    fn the_fixture_header_has_every_entry() {
        assert_eq!(PLUGIN.plugin().null_field(), None);
        assert!(KindCode::from_raw(stamp_kind(&STAMP)).is_some());
        assert_eq!(stamp_kind(&STAMP), KindCode::Secret as u32);
        assert_eq!(PLUGIN.plugin().entry_count(), 1);
        // The frozen `bb_plugin`: its size, and where each field lies.
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!((size_of::<Plugin>(), align_of::<Plugin>()), (96, 8));
            assert_eq!(PLUGIN.plugin().size(), 96);
            assert_eq!(
                [
                    PLUGIN_SIZE_AT,
                    PLUGIN_ENTRIES_AT,
                    PLUGIN_STAMP_AT,
                    PLUGIN_TABLE_AT,
                    PLUGIN_DESCRIBE_AT,
                    PLUGIN_OPEN_AT,
                    PLUGIN_RESUME_AT,
                    PLUGIN_CANCEL_AT,
                    PLUGIN_CLOSE_AT,
                    PLUGIN_FORMER_NAMES_AT,
                    PLUGIN_HEALTH_AT,
                    PLUGIN_DRAIN_AT,
                ],
                [0, 4, 8, 16, 24, 32, 40, 48, 56, 64, 80, 88]
            );
        }
        #[cfg(feature = "host")]
        assert!(matches!(
            crate::image::Admitted::from_header(&OVERFULL),
            Err(crate::image::ImageError::Header("entries"))
        ));
    }
}
