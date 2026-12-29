// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `kind!` macro that declares a kind trait and its module (IF §7.6; core 2.0, interface revision C.3).
//! The macro writes no `unsafe` and no raw entry. Per kind it emits the trait, the module's items, one image
//! type `Shim<T>` with its one safe `crate::ffi::shim::Image` impl, one adapter per method (each unpacks the
//! one `Call` into the typed trait call the plugin author implements), the kind's table as an array of
//! entries, and the host-side packer of every method (`pack::<method>`), from the one signature.

/// Declares one kind: its trait, its module (views, pods, tags, consts, KIND, ABI, MINOR, REVISION, FP,
/// ADDITIONS_FP, tag::ADDED, ALL, ENTRIES,
/// METHODS, `slot`, `pack`, the table and the image's adapters) (IF §7.6).
///
/// ```text
/// **Grammar** (unchanged for a plugin author; `retired { .. }` is new and optional):
///
/// kind! {
///     $(#[doc = $d:literal])*
///     pub trait $Trait:ident : kind = $kind:literal, abi = $abi:literal $(, session)? {
///         views  { $( $(#[doc = $vd:literal])* pub struct $V:ident<'a> { $( pub $vf:ident : $vt:ty ),* $(,)? } )* }
///         pods   { $( $(#[doc = $pd:literal])* pub struct $P:ident { $( pub $pf:ident : $pt:ty ),* $(,)? } )* }
///         tags   { $( $(#[doc = $td:literal])* $TAG:ident = $tv:literal ; )* }
///         consts { $( $(#[doc = $cd:literal])* $C:ident : $ct:ty = $cv:expr ; )* }
///         $( retired { $( $rt:literal ),* $(,)? } )?
///         $( added {   // row 24 A: needs a `retired { .. }` before it, which may be empty; since in 2..=REVISION (Z8)
///             tags   { $( $(#[doc = $atd:literal])* $ATAG:ident = $atv:literal, since = $ats:literal, absent = (not_stated | strict) ; )* }
///             consts { $( $(#[doc = $acd:literal])* $AC:ident : $act:ty = $acv:expr, since = $acs:literal ; )* }
///         } )?
///         $(
///             sync fn $m ( &self, h: &Host $(, $a : $at)* , out: &mut Out<'_> ) -> Result<(), Fail> ($def | ;)
///         |   sync open fn $m ( &self, h: &Host $(, $a : $at)* , out: &mut Out<'_> ) -> Result<Session, Fail> ($def | ;)
///         |   sync fn $m ( &self, h: &Host, s: &mut Session $(, $a : $at)* , out: &mut Out<'_> ) -> Result<(), Fail> ($def | ;)
///         |   sync end fn $m ( &self, h: &Host, s: Session, out: &mut Out<'_> ) -> Result<(), Fail> ;
///         |   async fn $m ( &self, h: &'static Host $(, $a : $at)* ) -> Result<Reply, Fail> ($def | ;)
///         )*
///         $( extras { $($item)* } )?
///     }
/// }
/// ```
///
/// **Argument shapes.** Sync: `u32`, `u64`, `Bytes<'_>`, `Str<'_>`, `&View<'_>` (a `views` struct), and, as
/// the last argument only, `Slice<'_, Bytes<'_>>` (every remaining blob). Async: `u32`, `u64`, `ChainBytes`.
/// Anything else does not match and is a compile error. How each maps onto `Call` is `crate::call`'s one
/// rule; the layout of every method of the seven kinds is tabled in the interface revision's LAYOUT.
///
/// **What it emits**, for `pub trait Auth: kind = 3, ..`:
///
/// 1. `pub mod auth` with:
///    - `pub trait Auth: Send + Sync + 'static`, one method per entry, exactly as before the one call shape:
///      a sync method keeps its signature; an async one returns `impl Future<..> + Send`;
///    - each `views` struct as a plain borrowed struct with its own `read` (from a call) and `write` (into
///      one), field by field; the kind owns its views (busbar-ffi knows no kind);
///    - the `pods`, `pub mod tag` (each tag const-checked into the kind's ranges and against `retired`), the
///      consts;
///    - `KIND`, `ABI` (the first number), `MINOR` (the second), `FP` (the wire fingerprint: the FNV of the kind's
///      canonical section `include/busbar/<kind>.h`, SDK-CRATE-DESIGN §4), `ALL`, `ENTRIES`, `METHODS`, `Marker`;
///    - `slot::<method>`: the method's position in the table; `pack::<method>(mono_ns, args.., f)`: builds the
///      method's `Call` on the stack and hands it to `f`;
///    - `Shim<T>`, the image of plugin type `T`, with its one `crate::ffi::shim::Image` impl: the header
///      methods and one slot method per role (`call`, `begin`, `on`, `end`, `start`) that hands slot `S` to
///      that method's adapter (slot = declaration order), and
///      `pub const fn table<T>()`, the kind's table: an array of `ENTRIES` entries over `Shim<T>`.
///
/// `macro_rules` cannot change an identifier's case and the owner bans `paste`, so a kind block states its
/// `M_<METHOD>: u64 = 1 << i;` lines in `consts` and `kind!` emits `ALL` (and checks `REQUIRED` against it);
/// `slot` and `pack` items carry the method's own lower-case name. A kind block may end with
/// `extras { items }`, hand-written module items (typed helpers, the host proxies, unit tests) that sit in the
/// module and are not in `FP`.
///
/// **Pods and views take doc attributes only** (designer 2A-move Z3): `kind!` writes the one `#[repr(C)]`
/// itself, and any other attribute (on a struct or a field) is not in the canonical text, so it could change a
/// layout behind equal text; it does not compile. A doc comment does (the control: each refused block below is this
/// block with ONE attribute added):
///
/// ```
/// busbar_plugin_sdk::kind! {
///     pub trait B: kind = 2, abi = 2 {
///         views {
///             /// A view.
///             pub struct V<'a> {
///                 /// A field.
///                 pub a: Str<'a>,
///             }
///         }
///         pods {
///             /// A pod.
///             pub struct P {
///                 /// A field.
///                 pub a: u32,
///             }
///         }
///         tags {} consts { REQUIRED: u64 = 0b1; }
///         async fn resolve(&self, h: &'static Host, reference: ChainBytes) -> Result<Reply, Fail>;
///     }
/// }
/// fn main() {}
/// ```
/// An attribute on a pod:
/// ```compile_fail
/// busbar_plugin_sdk::kind! {
///     pub trait B: kind = 2, abi = 2 {
///         views {
///             /// A view.
///             pub struct V<'a> {
///                 /// A field.
///                 pub a: Str<'a>,
///             }
///         }
///         pods {
///             /// A pod.
///             #[allow(dead_code)]
///             pub struct P {
///                 /// A field.
///                 pub a: u32,
///             }
///         }
///         tags {} consts { REQUIRED: u64 = 0b1; }
///         async fn resolve(&self, h: &'static Host, reference: ChainBytes) -> Result<Reply, Fail>;
///     }
/// }
/// fn main() {}
/// ```
/// On a pod's field:
/// ```compile_fail
/// busbar_plugin_sdk::kind! {
///     pub trait B: kind = 2, abi = 2 {
///         views {
///             /// A view.
///             pub struct V<'a> {
///                 /// A field.
///                 pub a: Str<'a>,
///             }
///         }
///         pods {
///             /// A pod.
///             pub struct P {
///                 /// A field.
///                 #[allow(dead_code)]
///                 pub a: u32,
///             }
///         }
///         tags {} consts { REQUIRED: u64 = 0b1; }
///         async fn resolve(&self, h: &'static Host, reference: ChainBytes) -> Result<Reply, Fail>;
///     }
/// }
/// fn main() {}
/// ```
/// On a view:
/// ```compile_fail
/// busbar_plugin_sdk::kind! {
///     pub trait B: kind = 2, abi = 2 {
///         views {
///             /// A view.
///             #[allow(dead_code)]
///             pub struct V<'a> {
///                 /// A field.
///                 pub a: Str<'a>,
///             }
///         }
///         pods {
///             /// A pod.
///             pub struct P {
///                 /// A field.
///                 pub a: u32,
///             }
///         }
///         tags {} consts { REQUIRED: u64 = 0b1; }
///         async fn resolve(&self, h: &'static Host, reference: ChainBytes) -> Result<Reply, Fail>;
///     }
/// }
/// fn main() {}
/// ```
/// On a view's field:
/// ```compile_fail
/// busbar_plugin_sdk::kind! {
///     pub trait B: kind = 2, abi = 2 {
///         views {
///             /// A view.
///             pub struct V<'a> {
///                 /// A field.
///                 #[allow(dead_code)]
///                 pub a: Str<'a>,
///             }
///         }
///         pods {
///             /// A pod.
///             pub struct P {
///                 /// A field.
///                 pub a: u32,
///             }
///         }
///         tags {} consts { REQUIRED: u64 = 0b1; }
///         async fn resolve(&self, h: &'static Host, reference: ChainBytes) -> Result<Reply, Fail>;
///     }
/// }
/// fn main() {}
/// ```
///
/// **ADDED starts at revision 2** (designer 2A-move Z8): revision 1 is the base, every item of it is BASE (in
/// `FP`), so an ADDED item's `since` is in `2..=REVISION`; `since = 1` would let an addition land without a
/// revision bump and be sent to revision-1 images. It does not compile. The control, a tag and a constant at
/// revision 2 (`@at_revision` states a test declaration's own revision; every kind of this crate is at 1):
///
/// ```
/// busbar_plugin_sdk::kind! {
///     @at_revision 2
///     pub trait B: kind = 2, abi = 2 {
///         views {} pods {} tags {} consts { REQUIRED: u64 = 0b1; }
///         retired {}
///         added {
///             tags { LATER = 0x0300, since = 2, absent = not_stated; }
///             consts {}
///         }
///         async fn resolve(&self, h: &'static Host, reference: ChainBytes) -> Result<Reply, Fail>;
///     }
/// }
/// fn main() {}
/// ```
/// ```
/// busbar_plugin_sdk::kind! {
///     @at_revision 2
///     pub trait B: kind = 2, abi = 2 {
///         views {} pods {} tags {} consts { REQUIRED: u64 = 0b1; }
///         retired {}
///         added {
///             tags {}
///             consts { LATER: u32 = 1, since = 2; }
///         }
///         async fn resolve(&self, h: &'static Host, reference: ChainBytes) -> Result<Reply, Fail>;
///     }
/// }
/// fn main() {}
/// ```
/// The same tag at `since = 1`:
/// ```compile_fail
/// busbar_plugin_sdk::kind! {
///     @at_revision 2
///     pub trait B: kind = 2, abi = 2 {
///         views {} pods {} tags {} consts { REQUIRED: u64 = 0b1; }
///         retired {}
///         added {
///             tags { LATER = 0x0300, since = 1, absent = not_stated; }
///             consts {}
///         }
///         async fn resolve(&self, h: &'static Host, reference: ChainBytes) -> Result<Reply, Fail>;
///     }
/// }
/// fn main() {}
/// ```
/// The same constant at `since = 1`:
/// ```compile_fail
/// busbar_plugin_sdk::kind! {
///     @at_revision 2
///     pub trait B: kind = 2, abi = 2 {
///         views {} pods {} tags {} consts { REQUIRED: u64 = 0b1; }
///         retired {}
///         added {
///             tags {}
///             consts { LATER: u32 = 1, since = 1; }
///         }
///         async fn resolve(&self, h: &'static Host, reference: ChainBytes) -> Result<Reply, Fail>;
///     }
/// }
/// fn main() {}
/// ```
#[macro_export]
macro_rules! kind {
    // ---- the kind number names the module and the KindCode ----
    (@number 1 $($rest:tt)*) => { $crate::kind! { @module store Store $($rest)* } };
    (@number 2 $($rest:tt)*) => { $crate::kind! { @module secret Secret $($rest)* } };
    (@number 3 $($rest:tt)*) => { $crate::kind! { @module auth Auth $($rest)* } };
    (@number 4 $($rest:tt)*) => { $crate::kind! { @module hook Hook $($rest)* } };
    (@number 5 $($rest:tt)*) => { $crate::kind! { @module export Export $($rest)* } };
    (@number 6 $($rest:tt)*) => { $crate::kind! { @module plane Plane $($rest)* } };
    (@number 7 $($rest:tt)*) => { $crate::kind! { @module transport Transport $($rest)* } };

    (@module $m:ident $K:ident [$($rev:literal)?] [$(#[$doc:meta])*] $Trait:ident $kind:tt $abi:tt [$($session:ident)?]
        [$($views:tt)*] [$($pods:tt)*] [$($tags:tt)*] [$($consts:tt)*] [$($retired:tt)*] [$($atags:tt)*] [$($aconsts:tt)*]
        [$($methods:tt)*]
    ) => {
        pub mod $m {
            $crate::kind! { @views $($views)* }
            $crate::kind! { @pods $($pods)* }
            /// The kind's tags. Call records: 0x0100..=0x017F and 0x0200..=0x3FFF. Describe items:
            /// 0x0180..=0x01FF and 0x4000..=0x4FFF. 0x5000 and up is never used (interface revision D.2).
            pub mod tag {
                $crate::kind! { @tags $($tags)* }
                $crate::kind! { @added_tags $($atags)* }
            }
            $crate::kind! { @consts $($consts)* }
            $crate::kind! { @added_consts $($aconsts)* }

            /// This kind's interface revision (row 24): an image stamps it as `kind_revision`; the loader
            /// admits an image at or below it whose `FP` is equal, and sends it only the ADDED items whose
            /// `since` is at or below the image's revision.
            pub const REVISION: u32 = $crate::kind!(@revision [$($rev)?]);
            /// The kind's wire fingerprint (SDK-CRATE-DESIGN §4): the FNV of its canonical section
            /// `include/busbar/<kind>.h` (slots, method names, call layouts, records with their layouts, tags,
            /// constants; never a Rust spelling, a comment or a default body). the abi-canon renderer writes the
            /// section from this block and holds the file equal to it. This is what a stamp carries for the kind.
            pub const FP: u64 = $crate::fp::KIND_FP[$kind];
            /// The additions hash (row 24 A): the FNV of the kind's `include/busbar/<kind>.added.h`, its ADDED
            /// tags and constants with their `since`. `FP` does not cover them, so an addition moves this value
            /// and the pin beside the fingerprint, never the fingerprint.
            pub const ADDITIONS_FP: u64 = $crate::fp::KIND_ADDITIONS_FP[$kind];
            const _: () = assert!(
                !$crate::call::shares(tag::LIST, tag::ADDED_LIST),
                "an ADDED tag repeats a BASE tag"
            );
            const _: () = assert!(
                !$crate::call::shares(tag::ADDED_LIST, RETIRED_TAGS),
                "an ADDED tag is on the kind's retired list"
            );
            const _: () = assert!(
                tag::ADDED.len() <= $crate::versions::MAX_ADDED,
                "a kind has at most 64 ADDED tags"
            );
            const _: () = {
                let mut i = 0;
                while i < tag::ADDED.len() {
                    // Two asserts, not one `&&`: at REVISION 1 the joint range 2..=1 is empty, which clippy reports
                    // per instantiation as impossible_comparisons. Same check, same message.
                    assert!(
                        tag::ADDED[i].since >= 2,
                        "an ADDED tag's since is not in 2..=REVISION (revision 1 is the base)"
                    );
                    assert!(
                        tag::ADDED[i].since <= REVISION,
                        "an ADDED tag's since is not in 2..=REVISION (revision 1 is the base)"
                    );
                    i += 1;
                }
                let mut i = 0;
                while i < ADDED_CONST_SINCE.len() {
                    assert!(
                        ADDED_CONST_SINCE[i] >= 2,
                        "an ADDED constant's since is not in 2..=REVISION (revision 1 is the base)"
                    );
                    assert!(
                        ADDED_CONST_SINCE[i] <= REVISION,
                        "an ADDED constant's since is not in 2..=REVISION (revision 1 is the base)"
                    );
                    i += 1;
                }
            };

            /// Tags this kind once used and never will again: a declared tag on this list does not compile,
            /// and one seen in the field is a fault for ever (interface revision D.2).
            pub const RETIRED_TAGS: &[u16] = &[$($retired)*];
            const _: () = assert!(
                !$crate::call::shares(tag::LIST, RETIRED_TAGS),
                "a declared tag is on the kind's retired list"
            );

            /// The kind code a stamp of this kind carries.
            pub const KIND: $crate::types::KindCode = $crate::types::KindCode::$K;
            /// This kind's contract version, first number: it moves when something is changed or removed.
            pub const ABI: u32 = $abi;
            /// This kind's contract version, second number: it moves when something is added.
            pub const MINOR: u32 = $crate::versions::minor_of(KIND);
            const _: () = assert!(KIND as u32 == $kind, "the kind number names another kind");
            const _: () = assert!(
                ABI == $crate::versions::abi_of(KIND),
                "abi is not versions::<KIND>"
            );
            /// busbar-ffi's marker for this kind (its sealed `Kind`): the kind code, nothing else.
            pub type Marker = $crate::plugin::__rt::kind::$K;

            /// The image of plugin type `T`: busbar-ffi's shims call `T` through it.
            pub struct Shim<T>(::core::marker::PhantomData<fn() -> T>);

            $crate::kind! { @methods [$Trait [$($session)?] [$(#[$doc])*]] [0] [] [] $($methods)* }
        }
        pub use $m::$Trait;
    };

    // ---- a kind's REVISION: the engine's (`versions::revision_of`), or a test declaration's own (`@at_revision`) ----
    (@revision []) => { $crate::versions::revision_of(KIND) };
    (@revision [$rev:literal]) => { $rev };

    (@session [] $Trait:ident $T:ident) => { () };
    (@session [session] $Trait:ident $T:ident) => { <$T as $Trait>::Session };

    // ---- views: the kind's own borrowed structs, read from and written into a call field by field. A view
    // and its fields take doc attributes only (designer 2A-move Z3): any other attribute does not match ----
    (@views $(
        $(#[doc = $vd:literal])* pub struct $V:ident < $lt:lifetime > { $( $(#[doc = $vfd:literal])* pub $vf:ident : $vt:ty ),* $(,)? }
    )*) => {
        /// The kind's views, declared where `Str`, `Bytes`, `Slice` and `Pair` are in scope, so a view
        /// block names its field types as it always did.
        #[doc(hidden)]
        pub mod __views {
            pub use $crate::types::{Bytes, Pair, Slice, Str};
            $(
                $(#[doc = $vd])*
                #[derive(Clone, Copy)]
                pub struct $V<$lt> { $( $(#[doc = $vfd])* pub $vf: $vt ),* }
                impl<$lt> $V<$lt> {
                    /// Reads the view from a call, field by field (the shim adapter's half).
                    #[doc(hidden)]
                    pub fn read(r: &mut $crate::call::Reader<$lt>) -> ::core::option::Option<Self> {
                        ::core::option::Option::Some($V {
                            $( $vf: <$vt as $crate::call::Get<$lt>>::get(r)?, )*
                        })
                    }
                    /// Writes the view into a call, field by field (`pack`'s half).
                    #[doc(hidden)]
                    pub fn write(&self, w: &mut $crate::call::Packer<$lt>) {
                        $( <$vt as $crate::call::Put<$lt>>::put(self.$vf, w); )*
                    }
                    /// Each field's type size and alignment, in order (Z3b): a field type may be an alias
                    /// from outside the block, whose text is equal while its wire (`Get` / `Put`) is not. A
                    /// view's own field offsets are not wire (no `repr(C)`; it crosses field by field).
                    #[doc(hidden)]
                    pub const LAYOUT: &'static [u64] = &[
                        $(
                            ::core::mem::size_of::<$vt>() as u64,
                            ::core::mem::align_of::<$vt>() as u64,
                        )*
                    ];
                    /// The parts the view puts in a call, one per field, in order: its `call::Parts`
                    /// impl, written beside the `kind!` block, names this list.
                    #[doc(hidden)]
                    pub const FIELD_PARTS: &'static [$crate::call::Part] =
                        &[$( <$vt as $crate::call::Parts>::PARTS[0], )*];
                }
            )*
        }
        $( pub use self::__views::$V; )*
        /// The views' field layouts, one list per view, in order: the abi-canon renderer holds them equal to the
        /// call layouts its section states.
        #[doc(hidden)]
        pub const VIEW_LAYOUT: &[&[u64]] = &[$( <$V<'static>>::LAYOUT ),*];
    };

    // ---- pods: `#[repr(C)]` records. A pod and its fields take doc attributes only (designer 2A-move Z3):
    // the macro's own `repr(C)` and derives are the whole layout, and any other attribute does not match ----
    (@pods $(
        $(#[doc = $pd:literal])* pub struct $P:ident { $( $(#[doc = $fd:literal])* pub $pf:ident : $pt:ty ),* $(,)? }
    )*) => {
        $(
            $(#[doc = $pd])*
            #[repr(C)]
            #[derive(
                Clone,
                Copy,
                Debug,
                PartialEq,
                $crate::plugin::__rt::zerocopy::FromBytes,
                $crate::plugin::__rt::zerocopy::IntoBytes,
                $crate::plugin::__rt::zerocopy::Immutable,
                $crate::plugin::__rt::zerocopy::KnownLayout,
            )]
            pub struct $P { $( $(#[doc = $fd])* pub $pf: $pt ),* }
            impl $crate::records::Pod for $P {}
        )*
        /// The records' layouts (Z3b), in order: per pod its size and alignment, then per field its offset
        /// (`offset_of!`), its type's size and alignment. The abi-canon renderer holds them equal to the layouts the
        /// kind's section states, so a field type that is an alias from outside the block cannot change a
        /// layout behind equal text.
        #[doc(hidden)]
        pub const POD_LAYOUT: &[u64] = &[$(
            ::core::mem::size_of::<$P>() as u64,
            ::core::mem::align_of::<$P>() as u64,
            $(
                ::core::mem::offset_of!($P, $pf) as u64,
                ::core::mem::size_of::<$pt>() as u64,
                ::core::mem::align_of::<$pt>() as u64,
            )*
        )*];
    };

    // ---- tags and consts ----
    (@tags $( $(#[$td:meta])* $TAG:ident = $tv:literal ; )*) => {
        $( $(#[$td])* pub const $TAG: u16 = $tv; )*
        $( const _: () = assert!(
            ($TAG >= 0x0100 && $TAG <= 0x01FF) || ($TAG >= 0x0200 && $TAG <= 0x4FFF),
            "a kind tag is outside 0x0100..=0x4FFF"
        ); )*
        /// Every tag the kind declares, in declaration order.
        pub const LIST: &[u16] = &[$($TAG),*];
    };
    (@consts $( $(#[$cd:meta])* $C:ident : $ct:ty = $cv:expr ; )*) => {
        $( $(#[$cd])* pub const $C: $ct = $cv; )*
    };
    // ---- ADDED items (row 24 A): declared like BASE ones plus `since = n`; hashed into ADDITIONS_FP only ----
    (@added_tags $( $(#[$td:meta])* $TAG:ident = $tv:literal , since = $ts:literal , absent = $ab:ident ; )*) => {
        $( $(#[$td])* pub const $TAG: u16 = $tv; )*
        $( const _: () = assert!(
            ($TAG >= 0x0100 && $TAG <= 0x01FF) || ($TAG >= 0x0200 && $TAG <= 0x4FFF),
            "a kind tag is outside 0x0100..=0x4FFF"
        ); )*
        /// The ADDED tags with the revision each arrived in, in declaration order (ADDED starts at 2).
        pub const ADDED: &[$crate::versions::Added] = &[
            $( $crate::versions::Added { tag: $TAG, since: $ts, absent: $crate::kind!(@absent $ab) } ),*
        ];
        /// The ADDED tags' numbers, in declaration order.
        pub const ADDED_LIST: &[u16] = &[$($TAG),*];
    };
    // How an ADDED tag reads when absent: optional (`not_stated`) or authority (`strict`, d2A binding b).
    (@absent not_stated) => { $crate::versions::Absent::NotStated };
    (@absent strict) => { $crate::versions::Absent::Strict };
    (@added_consts $( $(#[$cd:meta])* $C:ident : $ct:ty = $cv:expr , since = $cs:literal ; )*) => {
        $( $(#[$cd])* pub const $C: $ct = $cv; )*
        /// Each ADDED constant's `since`, in declaration order.
        const ADDED_CONST_SINCE: &[u32] = &[$($cs),*];
    };

    // ---- methods: one at a time, in declaration order (= slot = M_ bit) ----
    (@methods $ctx:tt [$($slot:tt)*] [$($items:tt)*] [$($gen:tt)*]) => {
        $crate::kind! { @trait $ctx [$($items)*] }
        /// Every method bit of the kind (`M_*` = `1 << slot`, in declaration order).
        pub const ALL: u64 = (1u64 << ($($slot)*)) - 1;
        /// How many entries this kind's table has in this version.
        pub const ENTRIES: usize = $($slot)*;
        const _: () = assert!(ENTRIES <= 56, "a kind has at most 56 methods (one mask)");
        const _: () = assert!(REQUIRED & !ALL == 0, "REQUIRED names a bit no method has");
        $crate::kind! { @finish $ctx $($gen)* }
    };
    // ---- `extras { items }`, after the last method: hand-written module items (the typed helpers, the host-side
    // proxies, unit tests). They sit in the kind's module beside the emitted ones and are not in the canonical text ----
    (@methods $ctx:tt $slot:tt $items:tt $gen:tt
        extras { $($extra:item)* }
    ) => {
        $($extra)*
        $crate::kind! { @methods $ctx $slot $items $gen }
    };
    (@methods $ctx:tt $slot:tt $items:tt $gen:tt
        $(#[$md:meta])* sync open fn $name:ident ( & $slf:ident , $h:ident : &Host $($args:tt)* )
            -> Result<Session, Fail> $def:block
        $($rest:tt)*
    ) => {
        $crate::kind! { @args [open $ctx $slot $items $gen [$(#[$md])*] $name $slf $h [] [$def] [$($rest)*]] [] $($args)* }
    };
    (@methods $ctx:tt $slot:tt $items:tt $gen:tt
        $(#[$md:meta])* sync open fn $name:ident ( & $slf:ident , $h:ident : &Host $($args:tt)* )
            -> Result<Session, Fail> ;
        $($rest:tt)*
    ) => {
        $crate::kind! { @args [open $ctx $slot $items $gen [$(#[$md])*] $name $slf $h [] [] [$($rest)*]] [] $($args)* }
    };
    (@methods $ctx:tt $slot:tt $items:tt $gen:tt
        $(#[$md:meta])* sync end fn $name:ident ( & $slf:ident , $h:ident : &Host , $s:ident : Session $($args:tt)* )
            -> Result<(), Fail> ;
        $($rest:tt)*
    ) => {
        $crate::kind! { @args [end $ctx $slot $items $gen [$(#[$md])*] $name $slf $h [$s] [] [$($rest)*]] [] $($args)* }
    };
    (@methods $ctx:tt $slot:tt $items:tt $gen:tt
        $(#[$md:meta])* sync fn $name:ident ( & $slf:ident , $h:ident : &Host , $s:ident : &mut Session $($args:tt)* )
            -> Result<(), Fail> $def:block
        $($rest:tt)*
    ) => {
        $crate::kind! { @args [on $ctx $slot $items $gen [$(#[$md])*] $name $slf $h [$s] [$def] [$($rest)*]] [] $($args)* }
    };
    (@methods $ctx:tt $slot:tt $items:tt $gen:tt
        $(#[$md:meta])* sync fn $name:ident ( & $slf:ident , $h:ident : &Host , $s:ident : &mut Session $($args:tt)* )
            -> Result<(), Fail> ;
        $($rest:tt)*
    ) => {
        $crate::kind! { @args [on $ctx $slot $items $gen [$(#[$md])*] $name $slf $h [$s] [] [$($rest)*]] [] $($args)* }
    };
    (@methods $ctx:tt $slot:tt $items:tt $gen:tt
        $(#[$md:meta])* sync fn $name:ident ( & $slf:ident , $h:ident : &Host $($args:tt)* )
            -> Result<(), Fail> $def:block
        $($rest:tt)*
    ) => {
        $crate::kind! { @args [call $ctx $slot $items $gen [$(#[$md])*] $name $slf $h [] [$def] [$($rest)*]] [] $($args)* }
    };
    (@methods $ctx:tt $slot:tt $items:tt $gen:tt
        $(#[$md:meta])* sync fn $name:ident ( & $slf:ident , $h:ident : &Host $($args:tt)* )
            -> Result<(), Fail> ;
        $($rest:tt)*
    ) => {
        $crate::kind! { @args [call $ctx $slot $items $gen [$(#[$md])*] $name $slf $h [] [] [$($rest)*]] [] $($args)* }
    };
    (@methods $ctx:tt $slot:tt $items:tt $gen:tt
        $(#[$md:meta])* async fn $name:ident ( & $slf:ident , $h:ident : &'static Host $($args:tt)* )
            -> Result<Reply, Fail> $def:block
        $($rest:tt)*
    ) => {
        $crate::kind! { @args [start $ctx $slot $items $gen [$(#[$md])*] $name $slf $h [] [$def] [$($rest)*]] [] $($args)* }
    };
    (@methods $ctx:tt $slot:tt $items:tt $gen:tt
        $(#[$md:meta])* async fn $name:ident ( & $slf:ident , $h:ident : &'static Host $($args:tt)* )
            -> Result<Reply, Fail> ;
        $($rest:tt)*
    ) => {
        $crate::kind! { @args [start $ctx $slot $items $gen [$(#[$md])*] $name $slf $h [] [] [$($rest)*]] [] $($args)* }
    };

    // ---- arguments: each shape as (name mode [the author's type] [the read type] [the host's type]);
    // anything else does not match ----
    (@args $st:tt [$($acc:tt)*] , $o:ident : &mut Out<'_> $(,)?) => {
        $crate::kind! { @gen $st [$($acc)*] [$o] }
    };
    (@args $st:tt [$($acc:tt)*] $(,)?) => {
        $crate::kind! { @gen $st [$($acc)*] [] }
    };
    (@args $st:tt [$($acc:tt)*] , $a:ident : u32 $($rest:tt)*) => {
        $crate::kind! { @args $st [$($acc)* ($a val [u32] [u32] [u32])] $($rest)* }
    };
    (@args $st:tt [$($acc:tt)*] , $a:ident : u64 $($rest:tt)*) => {
        $crate::kind! { @args $st [$($acc)* ($a val [u64] [u64] [u64])] $($rest)* }
    };
    (@args $st:tt [$($acc:tt)*] , $a:ident : Bytes<'_> $($rest:tt)*) => {
        $crate::kind! { @args $st [$($acc)* ($a val [$crate::types::Bytes<'_>] [$crate::types::Bytes<'_>] [$crate::types::Bytes<'_>])] $($rest)* }
    };
    (@args $st:tt [$($acc:tt)*] , $a:ident : Str<'_> $($rest:tt)*) => {
        $crate::kind! { @args $st [$($acc)* ($a val [$crate::types::Str<'_>] [$crate::types::Str<'_>] [$crate::types::Str<'_>])] $($rest)* }
    };
    (@args $st:tt [$($acc:tt)*] , $a:ident : Slice<'_, Bytes<'_>> $($rest:tt)*) => {
        $crate::kind! { @args $st [$($acc)* ($a val
            [$crate::types::Slice<'_, $crate::types::Bytes<'_>>]
            [$crate::types::Slice<'_, $crate::types::Bytes<'_>>]
            [$crate::types::Slice<'_, $crate::types::Bytes<'_>>])] $($rest)* }
    };
    (@args $st:tt [$($acc:tt)*] , $a:ident : ChainBytes $($rest:tt)*) => {
        $crate::kind! { @args $st [$($acc)* ($a val [$crate::need::ChainBytes] [$crate::need::ChainBytes] [$crate::types::Bytes<'_>])] $($rest)* }
    };
    (@args $st:tt [$($acc:tt)*] , $a:ident : & $V:ident <'_> $($rest:tt)*) => {
        $crate::kind! { @args $st [$($acc)* ($a view [&$V<'_>] [$V<'_>] [&$V<'_>])] $($rest)* }
    };

    // ---- one method: its trait item and its generation record (accumulated) and its adapter (emitted) ----
    (@gen [call $ctx:tt [$($slot:tt)*] [$($items:tt)*] [$($gen:tt)*] [$(#[$md:meta])*] $name:ident $slf:ident $h:ident [] [$($def:block)?] [$($rest:tt)*]]
        [$(($a:ident $mode:ident [$($ty:tt)*] [$($rty:tt)*] [$($hty:tt)*]))*] [$o:ident]
    ) => {
        $crate::kind! { @adapter call $ctx [$($slot)*] $name [$(($a $mode [$($rty)*]))*] }
        $crate::kind! { @methods $ctx [$($slot)* + 1]
            [$($items)* $crate::kind! { @fn [$($def)?] $(#[$md])*
                fn $name(&$slf, $h: &$crate::host::Host, $($a: $($ty)*,)* $o: &mut $crate::records::Out<'_>)
                    -> ::core::result::Result<(), $crate::fail::Fail> }]
            [$($gen)* (plain $name [$($slot)*] [$(($a $mode [$($hty)*]))*])]
            $($rest)*
        }
    };
    (@gen [on $ctx:tt [$($slot:tt)*] [$($items:tt)*] [$($gen:tt)*] [$(#[$md:meta])*] $name:ident $slf:ident $h:ident [$s:ident] [$($def:block)?] [$($rest:tt)*]]
        [$(($a:ident $mode:ident [$($ty:tt)*] [$($rty:tt)*] [$($hty:tt)*]))*] [$o:ident]
    ) => {
        $crate::kind! { @adapter on $ctx [$($slot)*] $name [$(($a $mode [$($rty)*]))*] }
        $crate::kind! { @methods $ctx [$($slot)* + 1]
            [$($items)* $crate::kind! { @fn [$($def)?] $(#[$md])*
                fn $name(&$slf, $h: &$crate::host::Host, $s: &mut Self::Session, $($a: $($ty)*,)* $o: &mut $crate::records::Out<'_>)
                    -> ::core::result::Result<(), $crate::fail::Fail> }]
            [$($gen)* (on_session $name [$($slot)*] [$(($a $mode [$($hty)*]))*])]
            $($rest)*
        }
    };
    (@gen [end $ctx:tt [$($slot:tt)*] [$($items:tt)*] [$($gen:tt)*] [$(#[$md:meta])*] $name:ident $slf:ident $h:ident [$s:ident] [] [$($rest:tt)*]]
        [] [$o:ident]
    ) => {
        $crate::kind! { @adapter end $ctx [$($slot)*] $name [] }
        $crate::kind! { @methods $ctx [$($slot)* + 1]
            [$($items)* $crate::kind! { @fn [] $(#[$md])*
                fn $name(&$slf, $h: &$crate::host::Host, $s: Self::Session, $o: &mut $crate::records::Out<'_>)
                    -> ::core::result::Result<(), $crate::fail::Fail> }]
            [$($gen)* (ends $name [$($slot)*] [])]
            $($rest)*
        }
    };
    (@gen [open $ctx:tt [$($slot:tt)*] [$($items:tt)*] [$($gen:tt)*] [$(#[$md:meta])*] $name:ident $slf:ident $h:ident [] [$($def:block)?] [$($rest:tt)*]]
        [$(($a:ident $mode:ident [$($ty:tt)*] [$($rty:tt)*] [$($hty:tt)*]))*] [$o:ident]
    ) => {
        $crate::kind! { @adapter open $ctx [$($slot)*] $name [$(($a $mode [$($rty)*]))*] }
        $crate::kind! { @methods $ctx [$($slot)* + 1]
            [$($items)* $crate::kind! { @fn [$($def)?] $(#[$md])*
                fn $name(&$slf, $h: &$crate::host::Host, $($a: $($ty)*,)* $o: &mut $crate::records::Out<'_>)
                    -> ::core::result::Result<Self::Session, $crate::fail::Fail> }]
            [$($gen)* (opens $name [$($slot)*] [$(($a $mode [$($hty)*]))*])]
            $($rest)*
        }
    };
    (@gen [start $ctx:tt [$($slot:tt)*] [$($items:tt)*] [$($gen:tt)*] [$(#[$md:meta])*] $name:ident $slf:ident $h:ident [] [$($def:block)?] [$($rest:tt)*]]
        [$(($a:ident $mode:ident [$($ty:tt)*] [$($rty:tt)*] [$($hty:tt)*]))*] []
    ) => {
        $crate::kind! { @adapter start $ctx [$($slot)*] $name [$(($a $mode [$($rty)*]))*] }
        $crate::kind! { @methods $ctx [$($slot)* + 1]
            [$($items)* $crate::kind! { @async [$($def)?] $(#[$md])*
                fn $name(&$slf, $h: &'static $crate::host::Host $(, $a: $($ty)*)*)
                    -> impl ::core::future::Future<
                        Output = ::core::result::Result<$crate::records::Reply, $crate::fail::Fail>,
                    > + Send }]
            [$($gen)* (starts $name [$($slot)*] [$(($a $mode [$($hty)*]))*])]
            $($rest)*
        }
    };

    // ---- a trait item with or without its default body ----
    (@fn [] $($sig:tt)*) => { $($sig)*; };
    (@fn [$def:block] $($sig:tt)*) => { $($sig)* $def };
    (@async [] $($sig:tt)*) => { $($sig)*; };
    (@async [$def:block] $($sig:tt)*) => { $($sig)* { async move $def } };

    (@trait [$Trait:ident [$($session:ident)?] [$(#[$doc:meta])*]] [$($items:tt)*]) => {
        $(#[$doc])*
        pub trait $Trait: Send + Sync + 'static {
            $(
                #[doc = concat!("One live `", stringify!($session), "`: what a session token names (IF §6.5).")]
                type Session: Send + 'static;
            )?
            $($items)*
        }
    };

    // ---- how an unpacked argument is handed to the author's method ----
    (@pass val $a:ident) => { $a };
    (@pass view $a:ident) => { &$a };

    // ---- how an argument is read from a call: a value by its `call::Get`, a view by its own `read` ----
    (@read val [$($rty:tt)*] $r:ident) => { $crate::call::Get::get(&mut *$r) };
    (@read view [$V:ident <$lt:lifetime>] $r:ident) => { $V::read(&mut *$r) };

    // ---- adapters: one per method, an associated fn of `Shim<T>` the image's slot methods dispatch to.
    // Each unpacks the call (`call::Reader`, by position) into the typed trait call; a call off its layout
    // is FAULT ----
    (@adapter call [$Trait:ident $($x:tt)*] [$($slot:tt)*] $name:ident [$(($a:ident $mode:ident [$($rty:tt)*]))*]) => {
        impl<T: $Trait + $crate::plugin::Glue> Shim<T> {
            fn $name(
                p: &T,
                h: &'static $crate::host::Host,
                args: $crate::plugin::__rt::Args<'_>,
                out: &mut $crate::plugin::__rt::Out<'_>,
            ) -> $crate::types::Status {
                let _r = &mut $crate::call::Reader::new(args);
                $(
                    let $a: $($rty)* = match $crate::kind!(@read $mode [$($rty)*] _r) {
                        ::core::option::Option::Some(v) => v,
                        ::core::option::Option::None => return $crate::types::Status::FAULT,
                    };
                )*
                $crate::plugin::sync(out, |o| {
                    <T as $Trait>::$name(p, h, $($crate::kind!(@pass $mode $a),)* o)
                })
            }
        }
    };
    (@adapter open [$Trait:ident $($x:tt)*] [$($slot:tt)*] $name:ident [$(($a:ident $mode:ident [$($rty:tt)*]))*]) => {
        impl<T: $Trait + $crate::plugin::Glue> Shim<T> {
            fn $name(
                p: &T,
                h: &'static $crate::host::Host,
                args: $crate::plugin::__rt::Args<'_>,
                out: &mut $crate::plugin::__rt::Out<'_>,
            ) -> ::core::result::Result<<Self as $crate::plugin::__rt::shim::Image>::Session, $crate::types::Status> {
                let _r = &mut $crate::call::Reader::new(args);
                $(
                    let $a: $($rty)* = match $crate::kind!(@read $mode [$($rty)*] _r) {
                        ::core::option::Option::Some(v) => v,
                        ::core::option::Option::None => {
                            return ::core::result::Result::Err($crate::types::Status::FAULT);
                        }
                    };
                )*
                $crate::plugin::opener(out, |o| {
                    <T as $Trait>::$name(p, h, $($crate::kind!(@pass $mode $a),)* o)
                })
            }
        }
    };
    (@adapter on [$Trait:ident $($x:tt)*] [$($slot:tt)*] $name:ident [$(($a:ident $mode:ident [$($rty:tt)*]))*]) => {
        impl<T: $Trait + $crate::plugin::Glue> Shim<T> {
            fn $name(
                p: &T,
                h: &'static $crate::host::Host,
                s: &mut <Self as $crate::plugin::__rt::shim::Image>::Session,
                args: $crate::plugin::__rt::Args<'_>,
                out: &mut $crate::plugin::__rt::Out<'_>,
            ) -> $crate::types::Status {
                let _r = &mut $crate::call::Reader::new(args);
                $(
                    let $a: $($rty)* = match $crate::kind!(@read $mode [$($rty)*] _r) {
                        ::core::option::Option::Some(v) => v,
                        ::core::option::Option::None => return $crate::types::Status::FAULT,
                    };
                )*
                $crate::plugin::sync(out, |o| {
                    <T as $Trait>::$name(p, h, s, $($crate::kind!(@pass $mode $a),)* o)
                })
            }
        }
    };
    (@adapter end [$Trait:ident $($x:tt)*] [$($slot:tt)*] $name:ident []) => {
        impl<T: $Trait + $crate::plugin::Glue> Shim<T> {
            fn $name(
                p: &T,
                h: &'static $crate::host::Host,
                s: <Self as $crate::plugin::__rt::shim::Image>::Session,
                _args: $crate::plugin::__rt::Args<'_>,
                out: &mut $crate::plugin::__rt::Out<'_>,
            ) -> $crate::types::Status {
                $crate::plugin::sync(out, |o| <T as $Trait>::$name(p, h, s, o))
            }
        }
    };
    (@adapter start [$Trait:ident $($x:tt)*] [$($slot:tt)*] $name:ident [$(($a:ident $mode:ident [$($rty:tt)*]))*]) => {
        impl<T: $Trait + $crate::plugin::Glue> Shim<T> {
            fn $name<'i>(
                p: &'i T,
                h: &'static $crate::host::Host,
                args: $crate::plugin::__rt::ChainArgs<'_>,
            ) -> ::core::option::Option<(
                $crate::plugin::__rt::ChainFut<'i, $crate::plugin::Outcome<T>>,
                $crate::bridge::Inbox,
            )> {
                let _r = &mut $crate::call::ChainReader::new(args);
                $( let $a: $($rty)* = $crate::call::ChainGet::get(&mut *_r)?; )*
                ::core::option::Option::Some($crate::plugin::chain(<T as $Trait>::$name(p, h $(, $a)*)))
            }
        }
    };

    // ---- one table entry, by the method's role ----
    (@entry plain $T:ident [$($slot:tt)*]) => { $crate::plugin::__rt::shim::plain::<Shim<$T>, { $($slot)* }>() };
    (@entry opens $T:ident [$($slot:tt)*]) => { $crate::plugin::__rt::shim::opens::<Shim<$T>, { $($slot)* }>() };
    (@entry on_session $T:ident [$($slot:tt)*]) => { $crate::plugin::__rt::shim::on_session::<Shim<$T>, { $($slot)* }>() };
    (@entry ends $T:ident [$($slot:tt)*]) => { $crate::plugin::__rt::shim::ends::<Shim<$T>, { $($slot)* }>() };
    (@entry starts $T:ident [$($slot:tt)*]) => { $crate::plugin::__rt::shim::starts::<Shim<$T>, { $($slot)* }>() };

    // ---- after the last method: the table, the names, the slots and the host-side packers ----
    (@finish [$Trait:ident $($x:tt)*]
        $( ($role:ident $name:ident [$($slot:tt)*] [$(($a:ident $mode:ident [$($hty:tt)*]))*]) )*
    ) => {
        $crate::kind! { @image [$Trait $($x)*] [] [] [] [] [] $( ($role $name) )* }

        /// The method names, by table position.
        pub const METHODS: [&str; ENTRIES] = [$(stringify!($name)),*];

        /// Each method's call shape, by table position, from its signature (the rule `pack` writes by): what a host
        /// holds a crossing to.
        pub fn shapes() -> [$crate::call::Shape; ENTRIES] {
            [$(
                $crate::call::Shape::of(
                    $crate::kind!(@role $role),
                    &[$( <$($hty)* as $crate::call::Parts>::PARTS ),*],
                ),
            )*]
        }

        /// Each method's position in the kind's table (= its `M_*` bit number).
        #[allow(non_upper_case_globals)]
        pub mod slot {
            $( pub const $name: usize = $($slot)*; )*
        }

        /// The kind's table built over `Shim<T>`: an array of `ENTRIES` entries, every one busbar-ffi's
        /// shim for this image, in declaration order.
        pub const fn table<T: $Trait + $crate::plugin::Glue>(
        ) -> $crate::plugin::__rt::Table<Shim<T>, ENTRIES> {
            $crate::plugin::__rt::Table::new([
                $( $crate::kind!(@entry $role T [$($slot)*]), )*
            ])
        }

        /// The host's half of every method: build the method's `Call` on the stack (numbers into `head`,
        /// texts and blobs by position, nothing copied) and hand it to `f` for the one crossing. `mono_ns`
        /// is the host's one clock reading for the operation. The session of a session method is not an
        /// argument: the host's session handle puts its own token in the call.
        pub mod pack {
            use super::*;
            /// Ties this import to the kind's own table size, so it is used even when no method names a kind type.
            const _: usize = ENTRIES;
            $(
                #[allow(clippy::too_many_arguments)]
                pub fn $name<R>(
                    mono_ns: u64,
                    $( $a: $($hty)*, )*
                    f: impl ::core::ops::FnOnce(&$crate::types::Call<'_>) -> R,
                ) -> R {
                    let w = &mut $crate::call::Packer::new();
                    $( $crate::kind!(@put $mode $a w); )*
                    w.with(mono_ns, f)
                }
            )*
        }
    };

    // ---- a method's role in its shape ----
    (@role plain) => { $crate::call::Role::Plain };
    (@role opens) => { $crate::call::Role::Opens };
    (@role on_session) => { $crate::call::Role::OnSession };
    (@role ends) => { $crate::call::Role::Ends };
    (@role starts) => { $crate::call::Role::Start };

    // ---- how an argument is written into a call: a value by its `call::Put`, a view by its own `write` ----
    (@put val $a:ident $w:ident) => { $crate::call::Put::put($a, &mut *$w) };
    (@put view $a:ident $w:ident) => { $a.write(&mut *$w) };

    // ---- the image: its header methods and, per role, one slot method over that role's methods (each
    // record sorted into its role's list first; a role with no method keeps `Image`'s FAULT default) ----
    (@image $ctx:tt [$($pl:ident)*] $op:tt $on:tt $en:tt $st:tt (plain $name:ident) $($rest:tt)*) => {
        $crate::kind! { @image $ctx [$($pl)* $name] $op $on $en $st $($rest)* }
    };
    (@image $ctx:tt $pl:tt [$($op:ident)*] $on:tt $en:tt $st:tt (opens $name:ident) $($rest:tt)*) => {
        $crate::kind! { @image $ctx $pl [$($op)* $name] $on $en $st $($rest)* }
    };
    (@image $ctx:tt $pl:tt $op:tt [$($on:ident)*] $en:tt $st:tt (on_session $name:ident) $($rest:tt)*) => {
        $crate::kind! { @image $ctx $pl $op [$($on)* $name] $en $st $($rest)* }
    };
    (@image $ctx:tt $pl:tt $op:tt $on:tt [$($en:ident)*] $st:tt (ends $name:ident) $($rest:tt)*) => {
        $crate::kind! { @image $ctx $pl $op $on [$($en)* $name] $st $($rest)* }
    };
    (@image $ctx:tt $pl:tt $op:tt $on:tt $en:tt [$($st:ident)*] (starts $name:ident) $($rest:tt)*) => {
        $crate::kind! { @image $ctx $pl $op $on $en [$($st)* $name] $($rest)* }
    };
    (@image [$Trait:ident [$($session:ident)?] $doc:tt] $pl:tt $op:tt $on:tt $en:tt $st:tt) => {
        impl<T: $Trait + $crate::plugin::Glue> $crate::plugin::__rt::shim::Image for Shim<T> {
            type Plugin = T;
            type Session = $crate::kind!(@session [$($session)?] $Trait T);
            type Reply = $crate::plugin::Outcome<T>;
            type Inbox = $crate::bridge::Inbox;
            const SUPPORTS_FINISH_CLOSED: bool = matches!(KIND, $crate::types::KindCode::Plane);
            fn global() -> &'static $crate::plugin::Slab<T> {
                <T as $crate::plugin::Glue>::global()
            }
            fn describe(
                _: &'static $crate::host::Host,
                out: &mut $crate::plugin::__rt::Out<'_>,
            ) -> $crate::types::Status {
                $crate::plugin::describe::<T>(REQUIRED, out)
            }
            fn open(
                h: &'static $crate::host::Host,
                config: $crate::types::Bytes<'_>,
                chained: $crate::need::ChainBytes,
                flags: u32,
                out: &mut $crate::plugin::__rt::Out<'_>,
            ) -> $crate::plugin::__rt::shim::Opening<$crate::plugin::Outcome<T>, $crate::bridge::Inbox> {
                $crate::plugin::open::<T>(h, config, chained, flags, out)
            }
            fn poll(
                chain: $crate::plugin::__rt::ChainRef<'_, $crate::plugin::Outcome<T>, $crate::bridge::Inbox>,
                results: ::core::option::Option<$crate::need::ChainBytes>,
                out: &mut $crate::plugin::__rt::Out<'_>,
            ) -> $crate::plugin::__rt::shim::Step {
                $crate::bridge::poll(chain, results, out)
            }
            fn parked(
                token: $crate::types::Token,
                out: &mut $crate::plugin::__rt::Out<'_>,
            ) -> $crate::types::Status {
                $crate::bridge::parked(token, out)
            }
            fn opened(
                token: $crate::types::Token,
                out: &mut $crate::plugin::__rt::Out<'_>,
            ) -> $crate::types::Status {
                $crate::bridge::opened(token, out)
            }
            fn health(
                p: &T,
                h: &'static $crate::host::Host,
                out: &mut $crate::plugin::__rt::Out<'_>,
            ) -> $crate::types::Status {
                $crate::plugin::health::<T>(p, h, out)
            }
            fn drain(
                p: &T,
                h: &'static $crate::host::Host,
                args: $crate::plugin::__rt::Args<'_>,
                out: &mut $crate::plugin::__rt::Out<'_>,
            ) -> $crate::types::Status {
                $crate::plugin::drain::<T>(p, h, args, out)
            }
            $crate::kind! { @slots plain T $pl }
            $crate::kind! { @slots opens T $op }
            $crate::kind! { @slots on_session T $on }
            $crate::kind! { @slots ends T $en }
            $crate::kind! { @slots starts T $st }
        }
    };
    (@slots $role:ident $T:ident []) => {};
    (@slots plain $T:ident [$($name:ident)+]) => {
        fn call<const S: usize>(
            p: &$T,
            h: &'static $crate::host::Host,
            args: $crate::plugin::__rt::Args<'_>,
            out: &mut $crate::plugin::__rt::Out<'_>,
        ) -> $crate::types::Status {
            $( if S == slot::$name { Shim::<$T>::$name(p, h, args, out) } else )+ {
                $crate::types::Status::FAULT
            }
        }
    };
    (@slots opens $T:ident [$($name:ident)+]) => {
        fn begin<const S: usize>(
            p: &$T,
            h: &'static $crate::host::Host,
            args: $crate::plugin::__rt::Args<'_>,
            out: &mut $crate::plugin::__rt::Out<'_>,
        ) -> ::core::result::Result<<Self as $crate::plugin::__rt::shim::Image>::Session, $crate::types::Status> {
            $( if S == slot::$name { Shim::<$T>::$name(p, h, args, out) } else )+ {
                ::core::result::Result::Err($crate::types::Status::FAULT)
            }
        }
    };
    (@slots on_session $T:ident [$($name:ident)+]) => {
        fn on<const S: usize>(
            p: &$T,
            h: &'static $crate::host::Host,
            s: &mut <Self as $crate::plugin::__rt::shim::Image>::Session,
            args: $crate::plugin::__rt::Args<'_>,
            out: &mut $crate::plugin::__rt::Out<'_>,
        ) -> $crate::types::Status {
            $( if S == slot::$name { Shim::<$T>::$name(p, h, s, args, out) } else )+ {
                $crate::types::Status::FAULT
            }
        }
    };
    (@slots ends $T:ident [$($name:ident)+]) => {
        fn end<const S: usize>(
            p: &$T,
            h: &'static $crate::host::Host,
            s: <Self as $crate::plugin::__rt::shim::Image>::Session,
            args: $crate::plugin::__rt::Args<'_>,
            out: &mut $crate::plugin::__rt::Out<'_>,
        ) -> $crate::types::Status {
            $( if S == slot::$name { Shim::<$T>::$name(p, h, s, args, out) } else )+ {
                $crate::types::Status::FAULT
            }
        }
    };
    (@slots starts $T:ident [$($name:ident)+]) => {
        fn start<'i, const S: usize>(
            p: &'i $T,
            h: &'static $crate::host::Host,
            args: $crate::plugin::__rt::ChainArgs<'_>,
        ) -> ::core::option::Option<(
            $crate::plugin::__rt::ChainFut<'i, $crate::plugin::Outcome<$T>>,
            $crate::bridge::Inbox,
        )> {
            $( if S == slot::$name { Shim::<$T>::$name(p, h, args) } else )+ {
                ::core::option::Option::None
            }
        }
    };

    // ---- a declaration at its own REVISION (Z8): for tests of ADDED items only. ADDED starts at revision 2,
    // and every kind of this crate is at 1, so a test kind that declares one states the revision it is at. A
    // real kind's REVISION is `versions::revision_of` (tests/kind_additions.rs holds every kind to it) ----
    (
        @at_revision $rev:literal
        $(#[$doc:meta])*
        pub trait $Trait:ident : kind = $kind:tt , abi = $abi:tt $(, $session:ident)? {
            views { $($views:tt)* }
            pods { $($pods:tt)* }
            tags { $($tags:tt)* }
            consts { $($consts:tt)* }
            retired { $($retired:tt)* }
            added { tags { $($atags:tt)* } consts { $($aconsts:tt)* } }
            $($methods:tt)*
        }
    ) => {
        $crate::kind! { @number $kind [$rev] [$(#[$doc])*] $Trait $kind $abi [$($session)?]
            [$($views)*] [$($pods)*] [$($tags)*] [$($consts)*] [$($retired)*] [$($atags)*] [$($aconsts)*]
            [$($methods)*] }
    };

    // ---- the entry: the IF §7.6 grammar, with or without a retired list, and with an optional `added`
    // block after it (row 24 A; `retired {}` may be empty) ----
    (
        $(#[$doc:meta])*
        pub trait $Trait:ident : kind = $kind:tt , abi = $abi:tt $(, $session:ident)? {
            views { $($views:tt)* }
            pods { $($pods:tt)* }
            tags { $($tags:tt)* }
            consts { $($consts:tt)* }
            retired { $($retired:tt)* }
            added { tags { $($atags:tt)* } consts { $($aconsts:tt)* } }
            $($methods:tt)*
        }
    ) => {
        $crate::kind! { @number $kind [] [$(#[$doc])*] $Trait $kind $abi [$($session)?]
            [$($views)*] [$($pods)*] [$($tags)*] [$($consts)*] [$($retired)*] [$($atags)*] [$($aconsts)*]
            [$($methods)*] }
    };
    (
        $(#[$doc:meta])*
        pub trait $Trait:ident : kind = $kind:tt , abi = $abi:tt $(, $session:ident)? {
            views { $($views:tt)* }
            pods { $($pods:tt)* }
            tags { $($tags:tt)* }
            consts { $($consts:tt)* }
            retired { $($retired:tt)* }
            $($methods:tt)*
        }
    ) => {
        $crate::kind! { @number $kind [] [$(#[$doc])*] $Trait $kind $abi [$($session)?]
            [$($views)*] [$($pods)*] [$($tags)*] [$($consts)*] [$($retired)*] [] [] [$($methods)*] }
    };
    (
        $(#[$doc:meta])*
        pub trait $Trait:ident : kind = $kind:tt , abi = $abi:tt $(, $session:ident)? {
            views { $($views:tt)* }
            pods { $($pods:tt)* }
            tags { $($tags:tt)* }
            consts { $($consts:tt)* }
            $($methods:tt)*
        }
    ) => {
        $crate::kind! { @number $kind [] [$(#[$doc])*] $Trait $kind $abi [$($session)?]
            [$($views)*] [$($pods)*] [$($tags)*] [$($consts)*] [] [] [] [$($methods)*] }
    };
}

/// `kind!` and `plugin!` over every one of busbar-ffi's seven layouts: each test kind states its kind's full
/// method list (its table needs every slot), a fixture plugin implements it, and `plugin!` builds the header.
#[cfg(test)]
pub mod tests {
    use crate::fail::{Fail, refused};
    use crate::host::Host;
    use crate::need::ChainBytes;
    use crate::plugin::{Describe, Endpoints, Open};
    use crate::records::{Out, Reply, Writer};

    crate::kind! {
        /// A store-shaped test kind.
        pub trait TStore: kind = 1, abi = 3 {
            views {}
            pods {
                /// One row head.
                pub struct RowRec { pub key_len: u32, pub _r: u32 }
            }
            tags {
                /// A row.
                ROW = 0x0100;
                D_ROWS = 0x0180;
            }
            consts {
                REQUIRED: u64 = 0b1_1111;
                M_READ: u64 = 1 << 0;
            }
            async fn read(&self, h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
                let _ = (h, req);
                Err(crate::fail::Fail::unsupported())
            }
            async fn scan(&self, h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
                let _ = (h, req);
                Err(crate::fail::Fail::unsupported())
            }
            async fn commit(&self, h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
                let _ = (h, req);
                Err(crate::fail::Fail::unsupported())
            }
            async fn clock(&self, h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
                let _ = (h, req);
                Err(crate::fail::Fail::unsupported())
            }
            sync fn info(&self, h: &Host, out: &mut Out<'_>) -> Result<(), Fail> {
                let _ = (h, out);
                Ok(())
            }
        }
    }

    crate::kind! {
        /// A secret-shaped test kind.
        pub trait TSecret: kind = 2, abi = 2 {
            views {}
            pods {}
            tags { VALUE = 0x0100; }
            consts { REQUIRED: u64 = 0b1; }
            async fn resolve(&self, h: &'static Host, reference: ChainBytes) -> Result<Reply, Fail>;
        }
    }

    crate::kind! {
        /// An auth-shaped test kind.
        pub trait TAuth: kind = 3, abi = 3 {
            views {
                pub struct AuthReq<'a> {
                    pub flags: u32,
                    pub _r: u32,
                    pub method: crate::types::Str<'a>,
                    pub path: crate::types::Str<'a>,
                    pub query: crate::types::Str<'a>,
                    pub authority: crate::types::Str<'a>,
                    pub headers: crate::types::Slice<'a, crate::types::Pair<'a>>,
                    pub peer: crate::types::Str<'a>,
                    pub tls_peer_cert: crate::types::Bytes<'a>,
                    pub body: crate::types::Bytes<'a>,
                    pub issued: crate::types::Bytes<'a>,
                    pub now_s: u64,
                }
            }
            pods {}
            tags { GRANT = 0x010A; }
            consts { REQUIRED: u64 = 0b1; }
            /// The sync verify.
            sync fn verify(&self, h: &Host, req: &AuthReq<'_>, out: &mut Out<'_>) -> Result<(), Fail>;
            async fn verify_io(&self, h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
                let _ = (h, req);
                Err(crate::fail::Fail::unsupported())
            }
            async fn login(&self, h: &'static Host, step: u32, input: ChainBytes) -> Result<Reply, Fail> {
                let _ = (h, step, input);
                Err(crate::fail::Fail::unsupported())
            }
            async fn outbound(&self, h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
                let _ = (h, req);
                Err(crate::fail::Fail::unsupported())
            }
            async fn refresh(&self, h: &'static Host) -> Result<Reply, Fail> {
                let _ = h;
                Err(crate::fail::Fail::unsupported())
            }
            async fn serve(&self, h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
                let _ = (h, req);
                Err(crate::fail::Fail::unsupported())
            }
        }
    }

    crate::kind! {
        /// A hook-shaped test kind.
        pub trait THook: kind = 4, abi = 2 {
            views {}
            pods {}
            tags {}
            consts { REQUIRED: u64 = 0b1; }
            sync fn on(&self, h: &Host, point: u32, view: Bytes<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
                let _ = (h, point, view, out);
                Ok(())
            }
            async fn on_io(&self, h: &'static Host, point: u32, view: ChainBytes) -> Result<Reply, Fail> {
                let _ = (h, point, view);
                Err(crate::fail::Fail::unsupported())
            }
        }
    }

    crate::kind! {
        /// An export-shaped test kind.
        pub trait TExport: kind = 5, abi = 3 {
            views {}
            pods {}
            tags {}
            consts { REQUIRED: u64 = 0b1; }
            async fn deliver(
                &self, h: &'static Host, stream: u32, delivery: u64, attempt: u32, batch: ChainBytes
            ) -> Result<Reply, Fail> {
                let _ = (h, stream, delivery, attempt, batch);
                Ok(crate::records::Reply::new())
            }
            sync fn render(&self, h: &Host, stream: u32, snapshot: Bytes<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
                let _ = (h, stream, snapshot, out);
                Err(crate::fail::Fail::unsupported())
            }
            async fn confirm(&self, h: &'static Host, delivery: u64) -> Result<Reply, Fail> {
                let _ = (h, delivery);
                Err(crate::fail::Fail::unsupported())
            }
        }
    }

    crate::kind! {
        /// A plane-shaped test kind.
        pub trait TPlane: kind = 6, abi = 1, session {
            views {
                pub struct PlaneReq<'a> {
                    pub route: u32,
                    pub flags: u32,
                    pub auth: u32,
                    pub _r: u32,
                    pub method: crate::types::Str<'a>,
                    pub path: crate::types::Str<'a>,
                    pub query: crate::types::Str<'a>,
                    pub headers: crate::types::Slice<'a, crate::types::Pair<'a>>,
                    pub identity: crate::types::Bytes<'a>,
                    pub request_id: u64,
                    pub carrier: u64,
                    pub work: crate::types::Str<'a>,
                    pub ticket_record: crate::types::Bytes<'a>,
                }
                pub struct Target<'a> {
                    pub attempt: u32,
                    pub flags: u32,
                    pub dialect: crate::types::Str<'a>,
                    pub model: crate::types::Str<'a>,
                    pub base_path: crate::types::Str<'a>,
                    pub upstream: crate::types::Str<'a>,
                    pub provider: crate::types::Str<'a>,
                    pub params: crate::types::Slice<'a, crate::types::Pair<'a>>,
                    pub admission: crate::types::Bytes<'a>,
                }
            }
            pods {}
            tags {}
            consts { REQUIRED: u64 = 0b1111; }
            sync open fn request(&self, h: &Host, req: &PlaneReq<'_>, body: Bytes<'_>, out: &mut Out<'_>) -> Result<Session, Fail>;
            sync fn upstream(&self, h: &Host, s: &mut Session, t: &Target<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
                let _ = (h, s, t, out);
                Ok(())
            }
            sync fn piece(
                &self, h: &Host, s: &mut Session, stream: u32, kind: u32, flags: u32, bytes: Bytes<'_>, out: &mut Out<'_>
            ) -> Result<(), Fail> {
                let _ = (h, s, stream, kind, flags, bytes, out);
                Ok(())
            }
            sync end fn end(&self, h: &Host, s: Session, out: &mut Out<'_>) -> Result<(), Fail>;
            sync fn rewrite(&self, h: &Host, s: &mut Session, bytes: Bytes<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
                let _ = (h, s, bytes, out);
                Err(crate::fail::Fail::unsupported())
            }
            sync fn render(&self, h: &Host, req: &PlaneReq<'_>, code: u32, body: Bytes<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
                let _ = (h, req, code, body, out);
                Err(crate::fail::Fail::unsupported())
            }
            async fn admin(&self, h: &'static Host, op: u32, body: ChainBytes) -> Result<Reply, Fail> {
                let _ = (h, op, body);
                Err(crate::fail::Fail::unsupported())
            }
            sync open fn probe(&self, h: &Host, t: &Target<'_>, out: &mut Out<'_>) -> Result<Session, Fail> {
                let _ = (h, t, out);
                Err(crate::fail::Fail::unsupported())
            }
            sync fn demux(&self, h: &Host, path: Str<'_>, body: Bytes<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
                let _ = (h, path, body, out);
                Err(crate::fail::Fail::unsupported())
            }
            sync fn select_resources(&self, h: &Host, mode: u32, req: &PlaneReq<'_>, body: Bytes<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
                let _ = (h, mode, req, body, out);
                Err(crate::fail::Fail::unsupported())
            }
            sync fn channel(&self, h: &Host, s: &mut Session, target: &Target<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
                let _ = (h, s, target, out);
                Err(crate::fail::Fail::unsupported())
            }
        }
    }

    crate::kind! {
        /// A transport-shaped test kind.
        pub trait TTransport: kind = 7, abi = 1, session {
            views {
                pub struct ConnInfo<'a> {
                    pub role: u32,
                    pub flags: u32,
                    pub alpn: crate::types::Str<'a>,
                    pub sni: crate::types::Str<'a>,
                    pub peer: crate::types::Str<'a>,
                    pub local: crate::types::Str<'a>,
                    pub tls_peer_cert: crate::types::Bytes<'a>,
                    pub leftover: crate::types::Bytes<'a>,
                    pub head: crate::types::Bytes<'a>,
                    pub local_fingerprint: crate::types::Str<'a>,
                    pub mono_ns: u64,
                }
            }
            pods {}
            tags {}
            consts { REQUIRED: u64 = 0b111_1111; }
            sync open fn begin(&self, h: &Host, conn: &ConnInfo<'_>, out: &mut Out<'_>) -> Result<Session, Fail>;
            sync fn ingest(&self, h: &Host, s: &mut Session, bytes: Bytes<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
                let _ = (h, s, bytes, out);
                Ok(())
            }
            sync fn emit(
                &self, h: &Host, s: &mut Session, stream: u64, kind: u32, flags: u32, bytes: Bytes<'_>, out: &mut Out<'_>
            ) -> Result<(), Fail> {
                let _ = (h, s, stream, kind, flags, bytes, out);
                Ok(())
            }
            sync fn timer(&self, h: &Host, s: &mut Session, out: &mut Out<'_>) -> Result<(), Fail> {
                let _ = (h, s, out);
                Ok(())
            }
            sync fn datagram(
                &self, h: &Host, s: &mut Session, from: u32, flags: u32, bytes: Bytes<'_>, out: &mut Out<'_>
            ) -> Result<(), Fail> {
                let _ = (h, s, from, flags, bytes, out);
                Ok(())
            }
            sync fn event(&self, h: &Host, s: &mut Session, ev: u32, arg: Bytes<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
                let _ = (h, s, ev, arg, out);
                Ok(())
            }
            sync fn offer(&self, h: &Host, role: u32, out: &mut Out<'_>) -> Result<(), Fail> {
                let _ = (h, role, out);
                Ok(())
            }
        }
    }

    // The parts each view puts in a call: its fields', in order (`kind!` lists them as `FIELD_PARTS`).
    impl crate::call::Parts for auth::AuthReq<'_> {
        const PARTS: &'static [crate::call::Part] = Self::FIELD_PARTS;
    }
    impl crate::call::Parts for plane::PlaneReq<'_> {
        const PARTS: &'static [crate::call::Part] = Self::FIELD_PARTS;
    }
    impl crate::call::Parts for plane::Target<'_> {
        const PARTS: &'static [crate::call::Part] = Self::FIELD_PARTS;
    }
    impl crate::call::Parts for transport::ConnInfo<'_> {
        const PARTS: &'static [crate::call::Part] = Self::FIELD_PARTS;
    }

    std::thread_local! {
        /// The lifecycle events the fixtures saw on this thread, in order ("drain", "close").
        pub static EVENTS: ::core::cell::RefCell<Vec<&'static str>> = const { ::core::cell::RefCell::new(Vec::new()) };
    }

    /// One fixture per kind: `Open` that answers at once, the kind's required methods, and `plugin!`. The generic
    /// part (`Open`, health and drain included) is the same text for every kind; only the kind body differs.
    macro_rules! fixture {
        ($m:ident, $kind:ident, { $($body:tt)* }) => {
            mod $m {
                use super::*;
                pub struct Fx {
                    /// The deadline the last `drain` named (0: never drained).
                    drained: ::core::sync::atomic::AtomicU64,
                }
                impl super::$kind::Trait for Fx { $($body)* }
                impl Drop for Fx {
                    fn drop(&mut self) {
                        EVENTS.with(|events| events.borrow_mut().push("close"));
                    }
                }
                impl Open for Fx {
                    async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
                        Ok(Fx {
                            drained: ::core::sync::atomic::AtomicU64::new(0),
                        })
                    }
                    fn health(&self, _h: &Host) -> crate::plugin::Health {
                        if self.drained.load(::core::sync::atomic::Ordering::Relaxed) == 0 {
                            crate::plugin::Health::Degraded("warming")
                        } else {
                            crate::plugin::Health::Down("draining")
                        }
                    }
                    fn drain(&self, _h: &Host, deadline_ms: u64) {
                        EVENTS.with(|events| events.borrow_mut().push("drain"));
                        self.drained
                            .store(deadline_ms, ::core::sync::atomic::Ordering::Relaxed);
                    }
                    fn check(_h: &Host, config: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
                        if config == b"dial" {
                            ends.open("db.internal:5432", crate::need::need_flag::TLS_REQUIRED, 2);
                        }
                        Ok(())
                    }
                    fn describe(d: &mut Describe<'_>) {
                        d.errors(&[7070, 7071]);
                    }
                }
                crate::plugin!(@kind [super::$kind] Fx);
            }
        };
    }

    // `kind!` re-exports each trait beside its module; the fixture macro names it through an alias module.
    mod store_k {
        pub use super::TStore as Trait;
        pub use super::store::*;
    }
    mod secret_k {
        pub use super::TSecret as Trait;
        pub use super::secret::*;
    }
    mod auth_k {
        pub use super::TAuth as Trait;
        pub use super::auth::*;
    }
    mod hook_k {
        pub use super::THook as Trait;
        pub use super::hook::*;
    }
    mod export_k {
        pub use super::TExport as Trait;
        pub use super::export::*;
    }
    mod plane_k {
        pub use super::TPlane as Trait;
        pub use super::plane::*;
    }
    mod transport_k {
        pub use super::TTransport as Trait;
        pub use super::transport::*;
    }

    fixture!(store_fx, store_k, {});
    fixture!(secret_fx, secret_k, {
        async fn resolve(&self, _h: &'static Host, _reference: ChainBytes) -> Result<Reply, Fail> {
            let mut value = Reply::new();
            value
                .put(super::secret::tag::VALUE, b"s3cret")
                .map_err(Fail::from)?;
            Ok(value)
        }
    });
    fixture!(auth_fx, auth_k, {
        fn verify(
            &self,
            _h: &Host,
            req: &super::auth::AuthReq<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            if req.flags == 1 {
                // Written, then discarded by the shim (§6.4 step 2).
                out.put(super::auth::tag::GRANT, b"secret grant")
                    .map_err(Fail::from)?;
                return Err(
                    Fail::refused_because(refused::R_BAD_CREDENTIAL, "bad").with_error(7071)
                );
            }
            out.put(super::auth::tag::GRANT, b"ok").map_err(Fail::from)
        }
    });
    fixture!(hook_fx, hook_k, {});
    fixture!(export_fx, export_k, {});
    fixture!(plane_fx, plane_k, {
        type Session = u32;
        fn request(
            &self,
            _h: &Host,
            _req: &super::plane::PlaneReq<'_>,
            _body: crate::types::Bytes<'_>,
            _out: &mut Out<'_>,
        ) -> Result<u32, Fail> {
            Ok(1)
        }
        fn end(&self, _h: &Host, _s: u32, _out: &mut Out<'_>) -> Result<(), Fail> {
            Ok(())
        }
    });
    fixture!(transport_fx, transport_k, {
        type Session = ();
        fn begin(
            &self,
            _h: &Host,
            _conn: &super::transport::ConnInfo<'_>,
            _out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            Ok(())
        }
    });

    /// The macros expand for every kind (WBS W1-A4 "Done"): each table is built over its fixture's image and
    /// each kind module states its numbers.
    #[test]
    fn every_kind_expands_and_builds_its_header() {
        use crate::types::KindCode;
        let kinds = [
            (
                store::KIND,
                store::ABI,
                store::ALL,
                store::FP,
                KindCode::Store,
            ),
            (
                secret::KIND,
                secret::ABI,
                secret::ALL,
                secret::FP,
                KindCode::Secret,
            ),
            (auth::KIND, auth::ABI, auth::ALL, auth::FP, KindCode::Auth),
            (hook::KIND, hook::ABI, hook::ALL, hook::FP, KindCode::Hook),
            (
                export::KIND,
                export::ABI,
                export::ALL,
                export::FP,
                KindCode::Export,
            ),
            (
                plane::KIND,
                plane::ABI,
                plane::ALL,
                plane::FP,
                KindCode::Plane,
            ),
            (
                transport::KIND,
                transport::ABI,
                transport::ALL,
                transport::FP,
                KindCode::Transport,
            ),
        ];
        for (kind, abi, _, fp, code) in kinds {
            assert_eq!(kind, code);
            assert_eq!(abi, crate::versions::abi_of(code));
            assert_ne!(fp, 0, "{code:?}: kind! computes FP");
        }
        let alls: Vec<u64> = kinds.iter().map(|k| k.2).collect();
        assert_eq!(
            alls,
            [
                0b1_1111,
                0b1,
                0b11_1111,
                0b11,
                0b111,
                // Plane: slots 0-8, select_resources at 9 (880432c87e) and channel at 10 (d1f06e6381).
                0b111_1111_1111,
                0b111_1111
            ]
        );
        let mut fps: Vec<u64> = kinds.iter().map(|k| k.3).collect();
        fps.sort();
        fps.dedup();
        assert_eq!(fps.len(), 7, "every kind block hashes to its own FP");
        assert_eq!(store::tag::ROW, 0x0100);
        assert_eq!(core::mem::size_of::<store::RowRec>(), 8);
        for header in [
            store_fx::PLUGIN.as_ptr(),
            secret_fx::PLUGIN.as_ptr(),
            auth_fx::PLUGIN.as_ptr(),
            hook_fx::PLUGIN.as_ptr(),
            export_fx::PLUGIN.as_ptr(),
            plane_fx::PLUGIN.as_ptr(),
            transport_fx::PLUGIN.as_ptr(),
        ] {
            assert!(!header.is_null());
        }
    }

    // Three declarations of one kind, differing only in a default body or a doc line (see the test below). They
    // sit at module level so the module is reachable like a real kind's, and its items are not dead code.
    pub mod fp_a {
        crate::kind! {
            pub trait B: kind = 2, abi = 2 {
                views {} pods {} tags {} consts { REQUIRED: u64 = 0b1; }
                async fn resolve(&self, h: &'static Host, reference: ChainBytes) -> Result<Reply, Fail> {
                    let _ = (h, reference);
                    Ok(crate::records::Reply::new())
                }
            }
        }
    }
    pub mod fp_b {
        crate::kind! {
            pub trait B: kind = 2, abi = 2 {
                views {} pods {} tags {} consts { REQUIRED: u64 = 0b1; }
                async fn resolve(&self, h: &'static Host, reference: ChainBytes) -> Result<Reply, Fail> {
                    let _ = (h, reference);
                    Err(crate::fail::Fail::unsupported())
                }
            }
        }
    }
    pub mod fp_c {
        crate::kind! {
            pub trait B: kind = 2, abi = 2 {
                views {} pods {} tags {} consts { REQUIRED: u64 = 0b1; }
                /// A doc line does not move the fingerprint.
                async fn resolve(&self, h: &'static Host, reference: ChainBytes) -> Result<Reply, Fail> {
                    let _ = (h, reference);
                    Err(crate::fail::Fail::unsupported())
                }
            }
        }
    }

    // Two declarations whose pod text is the same token for token (`pub a: super::Inner`) and whose layout is
    // not: `Inner` is a 4-byte type in one and an 8-byte type in the other (designer 2A-move Z3).
    pub mod lay_a {
        pub type Inner = u32;
        crate::kind! {
            pub trait B: kind = 2, abi = 2 {
                views {}
                pods {
                    /// One field whose type is named, not spelled.
                    pub struct P { pub a: super::Inner }
                }
                tags {} consts { REQUIRED: u64 = 0b1; }
                async fn resolve(&self, h: &'static Host, reference: ChainBytes) -> Result<Reply, Fail>;
            }
        }
    }
    pub mod lay_b {
        pub type Inner = u64;
        crate::kind! {
            pub trait B: kind = 2, abi = 2 {
                views {}
                pods {
                    /// One field whose type is named, not spelled.
                    pub struct P { pub a: super::Inner }
                }
                tags {} consts { REQUIRED: u64 = 0b1; }
                async fn resolve(&self, h: &'static Host, reference: ChainBytes) -> Result<Reply, Fail>;
            }
        }
    }

    /// Z3: each pod's size and alignment are in the kind's layout words, which tools/abi-canon holds equal to
    /// the layouts its canonical section states (and so to the fingerprint), so two kinds whose text is equal and
    /// whose pod layout differs cannot share a section.
    #[test]
    fn a_pods_layout_moves_its_layout_words_where_its_text_does_not() {
        assert_eq!(core::mem::size_of::<lay_a::secret::P>(), 4);
        assert_eq!(core::mem::size_of::<lay_b::secret::P>(), 8);
        assert_ne!(
            lay_a::secret::POD_LAYOUT,
            lay_b::secret::POD_LAYOUT,
            "a pod's size and alignment are in the layout words"
        );
    }

    // Z3b: two declarations equal token for token whose pods have the same size and alignment and whose field
    // offsets differ: `b` sits at 1 in one and at 3 in the other (`X` and `Y` swap a 1-byte and a 3-byte type).
    pub mod lay_c {
        pub type X = u8;
        pub type Y = [u8; 3];
        crate::kind! {
            pub trait B: kind = 2, abi = 2 {
                views {}
                pods {
                    /// Fields whose types are named, not spelled.
                    pub struct P { pub a: super::X, pub b: super::Y, pub c: u32 }
                }
                tags {} consts { REQUIRED: u64 = 0b1; }
                async fn resolve(&self, h: &'static Host, reference: ChainBytes) -> Result<Reply, Fail>;
            }
        }
    }
    pub mod lay_d {
        pub type X = [u8; 3];
        pub type Y = u8;
        crate::kind! {
            pub trait B: kind = 2, abi = 2 {
                views {}
                pods {
                    /// Fields whose types are named, not spelled.
                    pub struct P { pub a: super::X, pub b: super::Y, pub c: u32 }
                }
                tags {} consts { REQUIRED: u64 = 0b1; }
                async fn resolve(&self, h: &'static Host, reference: ChainBytes) -> Result<Reply, Fail>;
            }
        }
    }

    /// Z3b: each pod field's offset is folded into the kind fingerprint: equal size and alignment do not make
    /// two layouts equal.
    #[test]
    fn a_pod_fields_offset_moves_its_layout_words_where_size_and_alignment_do_not() {
        assert_eq!(
            core::mem::size_of::<lay_c::secret::P>(),
            core::mem::size_of::<lay_d::secret::P>()
        );
        assert_eq!(
            core::mem::align_of::<lay_c::secret::P>(),
            core::mem::align_of::<lay_d::secret::P>()
        );
        assert_ne!(
            core::mem::offset_of!(lay_c::secret::P, b),
            core::mem::offset_of!(lay_d::secret::P, b)
        );
        assert_ne!(
            lay_c::secret::POD_LAYOUT,
            lay_d::secret::POD_LAYOUT,
            "a pod field's offset is in the layout words"
        );
    }

    // Z3b, views: a view field's type may be an outside alias too (`ty` takes any path); the wire is the view's
    // fields read and written one by one (`Get` / `Put` per field type), so a 4-byte and an 8-byte field under
    // one spelled name differ on the wire with equal text. (`__views` sits inside the kind's module, so the
    // alias is two modules up.)
    pub mod lay_e {
        pub type Inner = u32;
        crate::kind! {
            pub trait B: kind = 2, abi = 2 {
                views {
                    /// One field whose type is named, not spelled.
                    pub struct V<'a> { pub a: super::super::Inner, pub s: Str<'a> }
                }
                pods {}
                tags {} consts { REQUIRED: u64 = 0b1; }
                async fn resolve(&self, h: &'static Host, reference: ChainBytes) -> Result<Reply, Fail>;
            }
        }
    }
    pub mod lay_f {
        pub type Inner = u64;
        crate::kind! {
            pub trait B: kind = 2, abi = 2 {
                views {
                    /// One field whose type is named, not spelled.
                    pub struct V<'a> { pub a: super::super::Inner, pub s: Str<'a> }
                }
                pods {}
                tags {} consts { REQUIRED: u64 = 0b1; }
                async fn resolve(&self, h: &'static Host, reference: ChainBytes) -> Result<Reply, Fail>;
            }
        }
    }

    /// Z3b, views: each view field's type size and alignment are in the layout words tools/abi-canon holds
    /// equal to the call layouts the kind's section states.
    #[test]
    fn a_view_fields_type_moves_its_layout_words_where_its_text_does_not() {
        assert_ne!(
            core::mem::size_of::<lay_e::Inner>(),
            core::mem::size_of::<lay_f::Inner>()
        );
        assert_ne!(
            lay_e::secret::VIEW_LAYOUT,
            lay_f::secret::VIEW_LAYOUT,
            "a view field's type layout is in the layout words"
        );
    }

    // `fp_a` with one ADDED tag and one ADDED const (row 24): the base fingerprint must not move. It is
    // declared at revision 2: ADDED starts there (Z8).
    pub mod fp_d {
        crate::kind! {
            @at_revision 2
            pub trait B: kind = 2, abi = 2 {
                views {} pods {} tags {} consts { REQUIRED: u64 = 0b1; }
                retired {}
                added {
                    tags {
                        /// An optional record introduced at revision 2.
                        LATER = 0x0300, since = 2, absent = not_stated;
                        /// An added authority limit: absent reads strict (d2A binding b).
                        LIMIT = 0x0301, since = 2, absent = strict;
                    }
                    consts {
                        FB_LATER: u32 = 0b10, since = 2;
                    }
                }
                async fn resolve(&self, h: &'static Host, reference: ChainBytes) -> Result<Reply, Fail> {
                    let _ = (h, reference);
                    Ok(crate::records::Reply::new())
                }
            }
        }
    }

    /// Row 24 (A): an ADDED item is declared apart from the BASE items. Its text lands in the kind's `.added`
    /// section (ADDITIONS_FP) and never in the kind's own (FP): tools/abi-canon
    /// `an_added_item_moves_the_added_section_not_the_kind` proves it on the rendering.
    #[test]
    fn an_added_item_moves_the_additions_hash_not_the_fingerprint() {
        assert_eq!(
            fp_a::secret::FP,
            fp_d::secret::FP,
            "an ADDED item is not hashed into the kind fingerprint"
        );
        assert_ne!(
            fp_a::secret::tag::ADDED,
            fp_d::secret::tag::ADDED,
            "an ADDED item is an addition"
        );
        assert_eq!(fp_a::secret::ADDITIONS_FP, fp_b::secret::ADDITIONS_FP);
        assert_eq!(fp_d::secret::tag::LATER, 0x0300);
        assert_eq!(fp_d::secret::FB_LATER, 0b10);
        assert_eq!(
            fp_d::secret::tag::ADDED,
            &[
                crate::versions::Added {
                    tag: 0x0300,
                    since: 2,
                    absent: crate::versions::Absent::NotStated,
                },
                crate::versions::Added {
                    tag: 0x0301,
                    since: 2,
                    absent: crate::versions::Absent::Strict,
                },
            ]
        );
        assert!(fp_a::secret::tag::ADDED.is_empty());
        // A declaration's REVISION is the engine's; `@at_revision` (tests of ADDED items only, Z8) states its own.
        assert_eq!(
            fp_a::secret::REVISION,
            crate::versions::revision_of(fp_a::secret::KIND)
        );
        assert_eq!(fp_d::secret::REVISION, 2);
        // A real kind's ADDED items come from its own block: the plane states one ADDED tag (UP_ORIGIN_PATH, since
        // 2, DESIGN-RULING XD-MCP-4) and the ADDED constant W_PROVIDER (since 3, RULING S-LLM-PROVIDER-MISMATCH);
        // every real kind but the plane, auth and the hook is at 1 with nothing ADDED.
        // Plane revision 4 adds the ADDED constant F_MEMBER_REFUSAL (since 4, H-OUTBOUND-AUTHZ); auth revision 2 adds
        // the ADDED tags L_CHALLENGE and L_PRIOR_GRANT and the ADDED constant STYLE_CHALLENGE (since 2).
        // Plane revision 5 adds D_ANSWER_SLAB (since 5, OWNER-ANSWERSLAB-ABI-2026-12-22) on top of
        // revisions 2..=4 (UP_ORIGIN_PATH, W_PROVIDER, F_MEMBER_REFUSAL, CH_WATCH, F_ASK_PENDING,
        // and the single-ask tags).
        assert_eq!(crate::plane::REVISION, 6);
        assert_eq!(
            (
                crate::plane::F_ASK_PENDING,
                crate::plane::F_ASK_PENDING_SINCE
            ),
            (0x20F, 4)
        );
        assert_eq!(
            (crate::plane::CH_WATCH, crate::plane::CH_WATCH_SINCE),
            (4, 4)
        );
        assert_eq!(
            (crate::plane::W_PROVIDER, crate::plane::W_PROVIDER_SINCE),
            (0x10A, 3)
        );
        assert_eq!(
            (
                crate::plane::F_MEMBER_REFUSAL,
                crate::plane::F_MEMBER_REFUSAL_SINCE
            ),
            (0x20E, 4)
        );
        assert_eq!(
            (
                crate::plane::RQ_INLINE_TARGET,
                crate::plane::RQ_INLINE_TARGET_SINCE
            ),
            (32, 4)
        );
        assert_eq!(crate::auth::REVISION, 2);
        assert_eq!(
            (
                crate::auth::STYLE_CHALLENGE,
                crate::auth::STYLE_CHALLENGE_SINCE
            ),
            (16, 2)
        );
        assert_eq!(
            crate::auth::tag::ADDED_LIST,
            &[
                crate::auth::tag::L_CHALLENGE,
                crate::auth::tag::L_PRIOR_GRANT,
                crate::auth::tag::L_CHALLENGE_STATUS,
                crate::auth::tag::O_CHALLENGE,
                crate::auth::tag::O_CHALLENGE_STATUS,
                crate::auth::tag::CHALLENGE_STATUS,
                crate::auth::tag::CHALLENGE_FIELD,
                crate::auth::tag::CHALLENGE_BODY,
                crate::auth::tag::SETTLE_CTX,
                crate::auth::tag::S_STATUS,
                crate::auth::tag::S_CONTEXT,
                crate::auth::tag::S_FIELD,
                crate::auth::tag::SETTLE_FIELD,
                crate::auth::tag::D_CHALLENGE_STATUS,
            ]
        );
        assert_eq!(
            crate::plane::tag::ADDED,
            &[
                crate::versions::Added {
                    tag: crate::plane::tag::UP_ORIGIN_PATH,
                    since: 2,
                    absent: crate::versions::Absent::NotStated,
                },
                crate::versions::Added {
                    tag: crate::plane::tag::D_SINGLE_ASK,
                    since: 4,
                    absent: crate::versions::Absent::NotStated,
                },
                crate::versions::Added {
                    tag: crate::plane::tag::UP_BODY_UNCHANGED,
                    since: 4,
                    absent: crate::versions::Absent::NotStated,
                },
                crate::versions::Added {
                    tag: crate::plane::tag::CL_BODY_UNCHANGED,
                    since: 4,
                    absent: crate::versions::Absent::NotStated,
                },
                crate::versions::Added {
                    tag: crate::plane::tag::CANDIDATE_TARGET,
                    since: 4,
                    absent: crate::versions::Absent::NotStated,
                },
                crate::versions::Added {
                    tag: crate::plane::tag::FINISH_CLOSED,
                    since: 4,
                    absent: crate::versions::Absent::NotStated,
                },
                crate::versions::Added {
                    tag: crate::plane::tag::D_ANSWER_SLAB,
                    since: 5,
                    absent: crate::versions::Absent::NotStated,
                },
                crate::versions::Added {
                    tag: crate::plane::tag::TR_MANIFEST_DOC,
                    since: 6,
                    absent: crate::versions::Absent::NotStated,
                },
                crate::versions::Added {
                    tag: crate::plane::tag::TR_MANIFEST_ITEM,
                    since: 6,
                    absent: crate::versions::Absent::NotStated,
                },
            ]
        );
        assert_eq!(
            crate::plane::tag::ADDED_LIST,
            &[
                0x0205_u16, 0x01D0, 0x0206, 0x0207, 0x0208, 0x0209, 0x01D1, 0x020A, 0x020B
            ]
        );
        // Hook revision 2 (guardrails E2) adds the ADDED tag PRIOR_TAIL and the ADDED constants STAGE_SEND, the
        // send/output facts and their values (since 2).
        assert_eq!(crate::hook::REVISION, 2);
        assert_eq!(
            crate::hook::tag::ADDED_LIST,
            &[crate::hook::tag::PRIOR_TAIL, crate::hook::tag::RSP_HEADER]
        );
        assert_eq!(
            (crate::hook::STAGE_SEND, crate::hook::STAGE_SEND_SINCE),
            (5, 2)
        );
        assert!(crate::secret::tag::ADDED.is_empty() && crate::secret::REVISION == 1);
    }

    // `fp_d` with its authority item read `not_stated` instead of `strict`: the downgrade d2A binding (b)
    // forbids, which the `.added` pin in `crates/busbar-plugin-sdk/abi.pin` must catch (d2A R1).
    pub mod fp_e {
        crate::kind! {
            @at_revision 2
            pub trait B: kind = 2, abi = 2 {
                views {} pods {} tags {} consts { REQUIRED: u64 = 0b1; }
                retired {}
                added {
                    tags {
                        /// An optional record introduced at revision 2.
                        LATER = 0x0300, since = 2, absent = not_stated;
                        /// The same limit, its absence downgraded to `not_stated`.
                        LIMIT = 0x0301, since = 2, absent = not_stated;
                    }
                    consts {
                        FB_LATER: u32 = 0b10, since = 2;
                    }
                }
                async fn resolve(&self, h: &'static Host, reference: ChainBytes) -> Result<Reply, Fail> {
                    let _ = (h, reference);
                    Ok(crate::records::Reply::new())
                }
            }
        }
    }

    /// d2A R1: an ADDED item's `absent` reading is part of the item, so flipping `strict` to `not_stated` changes
    /// it (and never the kind's own items). Its text is in the `.added` section, so the flip moves the pinned
    /// additions hash: tools/abi-canon `an_added_item_moves_the_added_section_not_the_kind`.
    #[test]
    fn a_flip_of_an_added_items_absent_reading_moves_the_additions_hash() {
        assert_eq!(fp_d::secret::FP, fp_e::secret::FP);
        assert_ne!(fp_d::secret::tag::ADDED, fp_e::secret::tag::ADDED);
    }

    /// Neither a default body nor a doc line is wire (IF §7.5): the canonical text has neither (tools/abi-canon
    /// `a_default_body_or_a_comment_moves_nothing`), so the fingerprints stay equal.
    #[test]
    fn the_fingerprint_covers_signatures_not_default_bodies() {
        // a and b differ only in a default body; b and c only by one doc line. Neither is wire: a wording
        // fix must not move a pin or refuse a plugin (interface revision C.1 cause 3, C.7).
        assert_eq!(
            fp_a::secret::FP,
            fp_b::secret::FP,
            "a default body is not hashed"
        );
        assert_eq!(
            fp_b::secret::FP,
            fp_c::secret::FP,
            "a comment is not hashed"
        );
    }

    #[cfg(feature = "host")]
    mod run {
        use super::*;
        use crate::host::HostFns;
        use crate::plugin::__rt::host::{OpenAnswer, OutLease};
        use crate::plugin::__rt::image::Admitted;
        use crate::plugin::__rt::kind as marker;
        use crate::records::{FailRec, MaskRec, Records, U32Rec, tag};
        use crate::types::{Bytes, Slice, Status, Str};

        static HOST: Host = Host::new(
            0,
            HostFns {
                now: None,
                mono: None,
                random: None,
                crypto: None,
                log: None,
                log_level: None,
                grow: None,
                deployment: None,
                service: None,
            },
        );

        fn lease() -> OutLease<'static> {
            OutLease::new(vec![0; 4096], 1 << 20).expect("a free ACTIVE slot")
        }

        fn tags(lease: &OutLease) -> Vec<u16> {
            lease.with_answer(|answer| {
                Records::new(answer)
                    .map(|rec| rec.expect("framing").tag)
                    .collect()
            })
        }

        fn admitted(plugin: &'static crate::plugin::__rt::LinkedPlugin) -> Admitted {
            match Admitted::linked(plugin) {
                Ok(admitted) => admitted,
                Err(e) => panic!("admit: {e:?}"),
            }
        }

        /// Every table is whole (no null entry) and the stamp names the kind.
        #[test]
        fn every_header_admits() {
            for plugin in [
                &store_fx::PLUGIN,
                &secret_fx::PLUGIN,
                &auth_fx::PLUGIN,
                &hook_fx::PLUGIN,
                &export_fx::PLUGIN,
                &plane_fx::PLUGIN,
                &transport_fx::PLUGIN,
            ] {
                assert_eq!(admitted(plugin).null_field(), None);
            }
            assert_eq!(
                admitted(&auth_fx::PLUGIN).kind(),
                Some(crate::types::KindCode::Auth)
            );
        }

        /// describe: the plugin's D_ERRORS, then the default D_METHODS = REQUIRED.
        #[test]
        fn describe_declares_required_methods_by_default() {
            let mut out = lease();
            let status = admitted(&transport_fx::PLUGIN).describe(&HOST, &mut out);
            assert_eq!(status, Status::OK);
            assert_eq!(tags(&out), [tag::D_ERRORS, tag::D_METHODS]);
            out.with_answer(|answer| {
                let recs: Vec<_> = Records::new(answer).map(|r| r.expect("rec")).collect();
                assert_eq!(
                    recs[0].body,
                    [0x9E, 0x1B, 0x9F, 0x1B],
                    "7070, 7071 little-endian"
                );
                assert_eq!(
                    recs[1].pod::<MaskRec>().expect("mask").mask,
                    transport::REQUIRED
                );
            });
        }

        /// A sync method's Ok keeps its records; its Err discards them and answers FAIL then ERROR (§6.4 step 2).
        #[test]
        fn a_sync_err_is_one_fail_and_its_error_number() {
            let mut out = lease();
            let OpenAnswer::Done(Status::OK, Some(inst)) =
                admitted(&auth_fx::PLUGIN).open::<marker::Auth>(&HOST, b"{}".to_vec(), 0, &mut out)
            else {
                panic!("open answers OK with INSTANCE");
            };
            assert_eq!(tags(&out), [tag::INSTANCE]);
            drop(out);
            let mut req = super::auth::AuthReq {
                flags: 0,
                _r: 0,
                method: Str::EMPTY,
                path: Str::EMPTY,
                query: Str::EMPTY,
                authority: Str::EMPTY,
                headers: Slice::EMPTY,
                peer: Str::EMPTY,
                tls_peer_cert: Bytes::EMPTY,
                body: Bytes::EMPTY,
                issued: Bytes::EMPTY,
                now_s: 0,
            };
            let mut out = lease();
            assert_eq!(
                super::auth::pack::verify(0, &req, |call| inst.call(
                    super::auth::slot::verify,
                    call,
                    &mut out
                )),
                Status::OK
            );
            assert_eq!(tags(&out), [super::auth::tag::GRANT]);
            drop(out);
            req.flags = 1;
            let mut out = lease();
            assert_eq!(
                super::auth::pack::verify(0, &req, |call| inst.call(
                    super::auth::slot::verify,
                    call,
                    &mut out
                )),
                Status::REFUSED
            );
            assert_eq!(tags(&out), [tag::FAIL, tag::ERROR]);
            out.with_answer(|answer| {
                let recs: Vec<_> = Records::new(answer).map(|r| r.expect("rec")).collect();
                let (head, text) = recs[0].pod_tail::<FailRec>().expect("fail");
                assert_eq!(
                    (head.status, head.code, text),
                    (1, refused::R_BAD_CREDENTIAL, &b"bad"[..])
                );
                assert_eq!(recs[1].pod::<U32Rec>().expect("error").value, 7071);
            });
        }

        /// DRY_RUN runs `check`: its endpoints are the answer (round 32).
        #[test]
        fn dry_run_answers_the_declared_endpoints() {
            let mut out = lease();
            let OpenAnswer::Done(status, None) = admitted(&store_fx::PLUGIN).open::<marker::Store>(
                &HOST,
                b"dial".to_vec(),
                crate::plugin::OPEN_DRY_RUN,
                &mut out,
            ) else {
                panic!("DRY_RUN has no instance");
            };
            assert_eq!(status, Status::OK);
            assert_eq!(tags(&out), [tag::ENDPOINT]);
        }

        /// HANDSHAKE (rc.2, "a plugin is generic + kind"): the loading conversation is the one generic part, the
        /// same steps with the same answers for every kind, before any kind call. who (the stamp names the kind)
        /// -> what (describe) -> settings (DRY_RUN check over the bag) -> lifecycle: start (open answers
        /// INSTANCE), health (one HEALTH), drain (OK, no records; the next health sees it), stop (close).
        #[test]
        fn the_generic_handshake_is_identical_for_every_kind() {
            handshake::<marker::Store>(&store_fx::PLUGIN, "store");
            handshake::<marker::Secret>(&secret_fx::PLUGIN, "secret");
            handshake::<marker::Auth>(&auth_fx::PLUGIN, "auth");
            handshake::<marker::Hook>(&hook_fx::PLUGIN, "hook");
            handshake::<marker::Export>(&export_fx::PLUGIN, "export");
            handshake::<marker::Plane>(&plane_fx::PLUGIN, "plane");
            handshake::<marker::Transport>(&transport_fx::PLUGIN, "transport");
        }

        fn handshake<K: crate::plugin::__rt::Kind>(
            plugin: &'static crate::plugin::__rt::LinkedPlugin,
            kind: &str,
        ) {
            use crate::generic::{HEALTH_DEGRADED, HEALTH_DOWN};
            let image = admitted(plugin);
            // who
            assert_eq!(
                image.kind(),
                Some(K::CODE),
                "{kind}: the stamp names the kind"
            );
            // what
            let mut out = lease();
            assert_eq!(image.describe(&HOST, &mut out), Status::OK, "{kind}");
            assert_eq!(tags(&out), [tag::D_ERRORS, tag::D_METHODS], "{kind}");
            drop(out);
            // settings
            let mut out = lease();
            let OpenAnswer::Done(Status::OK, None) = image.open::<K>(
                &HOST,
                b"dial".to_vec(),
                crate::plugin::OPEN_DRY_RUN,
                &mut out,
            ) else {
                panic!("{kind}: check answers OK and opens nothing");
            };
            assert_eq!(tags(&out), [tag::ENDPOINT], "{kind}");
            drop(out);
            // lifecycle: start
            let mut out = lease();
            let OpenAnswer::Done(Status::OK, Some(inst)) =
                image.open::<K>(&HOST, b"{}".to_vec(), 0, &mut out)
            else {
                panic!("{kind}: open answers OK with INSTANCE");
            };
            assert_eq!(tags(&out), [tag::INSTANCE], "{kind}");
            drop(out);
            // lifecycle: health
            let health = |inst: &crate::plugin::__rt::host::Instance<K>| {
                let mut out = lease();
                assert_eq!(inst.health(&mut out), Status::OK, "{kind}: health");
                out.with_answer(|answer| {
                    crate::generic::decode_health(answer)
                        .map(|h| (h.state, h.reason.to_owned()))
                        .unwrap_or_else(|e| panic!("{kind}: one HEALTH: {e:?}"))
                })
            };
            assert_eq!(
                health(&inst),
                (HEALTH_DEGRADED, "warming".to_owned()),
                "{kind}"
            );
            // lifecycle: drain
            let mut out = lease();
            assert_eq!(inst.drain(250, &mut out), Status::OK, "{kind}: drain");
            assert!(tags(&out).is_empty(), "{kind}: drain answers no records");
            drop(out);
            assert_eq!(
                health(&inst),
                (HEALTH_DOWN, "draining".to_owned()),
                "{kind}"
            );
            // lifecycle: stop (close runs in Drop)
            drop(inst);
        }

        /// HANDSHAKE, lifecycle: core stops every instance it holds, on reload and on shutdown, the one way: the
        /// instance is told to drain, then it closes. Dropping the host's instance handle (what a reload does to the
        /// replaced instance and shutdown to every one) runs `drain` first and `close` after it, for every kind.
        #[test]
        fn a_host_instance_drains_before_it_closes() {
            drains_before_close::<marker::Store>(&store_fx::PLUGIN, "store");
            drains_before_close::<marker::Transport>(&transport_fx::PLUGIN, "transport");
        }

        fn drains_before_close<K: crate::plugin::__rt::Kind>(
            plugin: &'static crate::plugin::__rt::LinkedPlugin,
            kind: &str,
        ) {
            use crate::host_side::caller::InstanceLimits;
            use crate::host_side::driver::{Image, Instance, InstanceParts, SlotCell};
            use crate::host_side::scrub::Scrub;
            use std::sync::Arc;
            let mut out = lease();
            let OpenAnswer::Done(Status::OK, Some(live)) =
                admitted(plugin).open::<K>(&HOST, b"{}".to_vec(), 0, &mut out)
            else {
                panic!("{kind}: open answers OK with INSTANCE");
            };
            drop(out);
            let hosted = Instance::new(
                InstanceParts {
                    image: Arc::new(Image::Linked),
                    identity: Arc::from("fixture"),
                    name: Arc::from("lifecycle"),
                    id: 1,
                    slot: 0x00FF_FF02,
                    cell: Arc::new(SlotCell::new(1, &[0; 64])),
                    epoch: 1,
                    limits: InstanceLimits::default(),
                    max_out: 4096,
                    methods: 0,
                    facts: 0,
                    scrub: Arc::new(Scrub::new()),
                    tether: Box::new(()),
                },
                live,
            );
            super::EVENTS.with(|events| events.borrow_mut().clear());
            drop(hosted);
            assert_eq!(
                super::EVENTS.with(|events| events.borrow().clone()),
                ["drain", "close"],
                "{kind}: drain, then close"
            );
        }

        /// An async method that answers at once: its Reply is the answer, with no chain left behind.
        #[test]
        fn an_async_method_ready_at_once_answers_its_reply() {
            use crate::plugin::__rt::host::Started;
            let mut out = lease();
            let OpenAnswer::Done(Status::OK, Some(inst)) =
                admitted(&secret_fx::PLUGIN).open::<marker::Secret>(&HOST, Vec::new(), 0, &mut out)
            else {
                panic!("open answers OK with INSTANCE");
            };
            drop(out);
            let mut out = lease();
            let started = inst.start(
                super::secret::slot::resolve,
                Default::default(),
                |_, cross| super::secret::pack::resolve(0, Bytes::EMPTY, cross),
                &mut out,
            );
            assert!(matches!(started, Started::Done(Status::OK)));
            assert_eq!(tags(&out), [super::secret::tag::VALUE]);
        }
    }
}
