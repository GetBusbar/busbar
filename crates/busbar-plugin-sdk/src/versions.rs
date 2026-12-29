// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The contract versions (interface revision C.4) and the engine version.
//!
//! A version is `first.second` per contract: the core contract and each of the seven kind contracts has
//! its own. The first number moves only when something existing is changed or removed (images of that
//! contract are rebuilt); the second moves when something is added (images built earlier keep loading and
//! are never sent what they do not know). There is no shared number: a change to one kind's contract
//! alters nothing an image of another kind carries.

use crate::types::KindCode;

/// The core (generic) contract's numbers and the stamp's engine-range type are identity, so they are declared in
/// the stamp's core contract block (hashed by `fp::GENERIC_FP`) and re-exported here.
pub use crate::stamp::{CORE, CORE_MINOR, ENGINE_ANY_MAX, ENGINE_ANY_MIN, EngineVersion};
/// Each kind's first number is its 1.5.5 number plus one (store 2, secret 1, auth 2, hook 1, export 2 in
/// 1.5.5); a kind 1.5.5 did not have (plane, transport) starts at 1.
pub const STORE: u32 = 3;
pub const SECRET: u32 = 2;
pub const AUTH: u32 = 3;
pub const HOOK: u32 = 2;
pub const EXPORT: u32 = 3;
pub const PLANE: u32 = 1;
pub const TRANSPORT: u32 = 1;

/// The second number this source speaks, per contract. Until a contract's first line is cut at a qa
/// promotion this is 0 and unreleased: a dev build stamps `first.0` with the fingerprint of the interface
/// it was built from, and an engine built for release, which knows only released lines, refuses it.
pub const STORE_MINOR: u32 = 0;
pub const SECRET_MINOR: u32 = 0;
const AUTH_MINOR: u32 = 0;
const HOOK_MINOR: u32 = 0;
const EXPORT_MINOR: u32 = 0;
pub const PLANE_MINOR: u32 = 0;
const TRANSPORT_MINOR: u32 = 0;

/// The interface revision each kind's contract speaks (INTERFACE-MOVE row 24, ABI-CHANGE-FLOW 2 A-C). A
/// kind's items are BASE (hashed into `<kind>::FP`) or ADDED with `since = n` (hashed into
/// `<kind>::ADDITIONS_FP` instead). An image states the revision it was built against in the stamp's
/// `kind_revision`; the loader admits it when the kind fingerprint is equal and that revision is not above
/// this one, and never sends it an ADDED item whose `since` is above it. Revision 1: every item is BASE.
/// The next addition moves its kind's number here to 2 and states `since = 2`; the fingerprint stays.
pub const STORE_REVISION: u32 = 1;
pub const SECRET_REVISION: u32 = 1;
/// Auth revision 2: L_CHALLENGE, L_PRIOR_GRANT and STYLE_CHALLENGE (H-OUTBOUND-AUTHZ, the member-challenge seam, §12.12
/// C1-C6).
pub const AUTH_REVISION: u32 = 2;
/// Hook revision 2: the send stage STAGE_SEND, the send/output facts and the view record PRIOR_TAIL (packaged
/// guardrails, DESIGN v12 E2; owner ruling 1 Dec: in the rev-4 lock).
pub const HOOK_REVISION: u32 = 2;
pub const EXPORT_REVISION: u32 = 1;
/// Plane revision 2: UP_ORIGIN_PATH (2A-sec ruling), the first routine ADDED item. Plane revision 3:
/// the want W_PROVIDER (2A-sec ruling, 25 Nov). Plane revision 4: the fact F_MEMBER_REFUSAL (H-OUTBOUND-AUTHZ),
/// the hold role CH_WATCH (F2 §C.1), the fact F_ASK_PENDING (F4 asks on output-gated routes, owner ruling R6.15 (ii)),
/// and the single-ask plane contract items D_SINGLE_ASK, UP_BODY_UNCHANGED, CL_BODY_UNCHANGED, CANDIDATE_TARGET,
/// FINISH_CLOSED, and RQ_INLINE_TARGET (owner ruling OWNER-SINGLE-ASK-ABI-2026-12-21).
/// Plane revision 5: D_ANSWER_SLAB (owner ruling OWNER-ANSWERSLAB-ABI-2026-12-22).
/// Plane revision 6: FB_VERIFY_MANIFEST, TR_MANIFEST_DOC, TR_MANIFEST_ITEM, SIGHT_RAW_JSON, SIGHT_STALE.
pub const PLANE_REVISION: u32 = 6;
/// Transport revision 2: D_ANSWER_SLAB (owner ruling OWNER-ANSWERSLAB-ABI-2026-12-22).
pub const TRANSPORT_REVISION: u32 = 2;

/// The interface revision of `kind`'s contract this source speaks (`<kind>::REVISION`).
pub const fn revision_of(kind: KindCode) -> u32 {
    match kind {
        KindCode::Store => STORE_REVISION,
        KindCode::Secret => SECRET_REVISION,
        KindCode::Auth => AUTH_REVISION,
        KindCode::Hook => HOOK_REVISION,
        KindCode::Export => EXPORT_REVISION,
        KindCode::Plane => PLANE_REVISION,
        KindCode::Transport => TRANSPORT_REVISION,
    }
}

/// The lowest revision of each kind this engine admits (d2A binding c): judged once at load, an image
/// below it is refused with a coded refusal. A floor moves up only when an ADDED item becomes one no
/// image may lack (it then becomes BASE at the next fingerprint, or the floor is raised to its `since`).
/// 1.6.0: 1 for every kind (a stamp stating 0 predates revisions).
pub const STORE_MIN_REVISION: u32 = 1;
pub const SECRET_MIN_REVISION: u32 = 1;
pub const AUTH_MIN_REVISION: u32 = 1;
pub const HOOK_MIN_REVISION: u32 = 1;
pub const EXPORT_MIN_REVISION: u32 = 1;
pub const PLANE_MIN_REVISION: u32 = 1;
pub const TRANSPORT_MIN_REVISION: u32 = 1;

/// The lowest revision of `kind` this engine admits.
pub const fn min_revision_of(kind: KindCode) -> u32 {
    match kind {
        KindCode::Store => STORE_MIN_REVISION,
        KindCode::Secret => SECRET_MIN_REVISION,
        KindCode::Auth => AUTH_MIN_REVISION,
        KindCode::Hook => HOOK_MIN_REVISION,
        KindCode::Export => EXPORT_MIN_REVISION,
        KindCode::Plane => PLANE_MIN_REVISION,
        KindCode::Transport => TRANSPORT_MIN_REVISION,
    }
}
const _: () = {
    let kinds = [
        KindCode::Store,
        KindCode::Secret,
        KindCode::Auth,
        KindCode::Hook,
        KindCode::Export,
        KindCode::Plane,
        KindCode::Transport,
    ];
    let mut i = 0;
    while i < kinds.len() {
        assert!(
            min_revision_of(kinds[i]) >= 1 && min_revision_of(kinds[i]) <= revision_of(kinds[i]),
            "a kind's floor is not in 1..=REVISION"
        );
        i += 1;
    }
};

/// How an ADDED item reads when an image does not state it (d2A binding b: no downgrade).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Absent {
    /// Absent = not stated: the item adds something optional, and its absence takes nothing away.
    NotStated,
    /// The item narrows or proves authority: absent (an older image that cannot state it, or one that
    /// does not) reads as the STRICT case, never the permissive one.
    Strict,
}

/// One ADDED tag of a kind (`kind!`'s `added { tags { NAME = 0x.., since = n, absent = not_stated |
/// strict; } }`): the revision that introduced it and how its absence reads. An image built at a lower
/// revision is never sent it and cannot state it; its absence reads as `absent` says.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Added {
    pub tag: u16,
    pub since: u32,
    pub absent: Absent,
}

/// At most this many ADDED tags per kind (one mask). A kind that needs more starts a new fingerprint:
/// its additions become BASE.
pub const MAX_ADDED: usize = 64;

/// `kind`'s ADDED tags (`<kind>::tag::ADDED`), in declaration order.
pub const fn added_of(kind: KindCode) -> &'static [Added] {
    match kind {
        KindCode::Store => crate::kinds::store::store::tag::ADDED,
        KindCode::Secret => crate::secret::tag::ADDED,
        KindCode::Auth => crate::auth::tag::ADDED,
        KindCode::Hook => crate::hook::tag::ADDED,
        KindCode::Export => crate::export::tag::ADDED,
        KindCode::Plane => crate::plane::tag::ADDED,
        KindCode::Transport => crate::transport::tag::ADDED,
    }
}

/// `kind`'s BASE tags (`<kind>::tag::LIST`), in declaration order: every image of the fingerprint knows
/// them.
pub const fn base_of(kind: KindCode) -> &'static [u16] {
    match kind {
        KindCode::Store => crate::kinds::store::store::tag::LIST,
        KindCode::Secret => crate::secret::tag::LIST,
        KindCode::Auth => crate::auth::tag::LIST,
        KindCode::Hook => crate::hook::tag::LIST,
        KindCode::Export => crate::export::tag::LIST,
        KindCode::Plane => crate::plane::tag::LIST,
        KindCode::Transport => crate::transport::tag::LIST,
    }
}

/// The common record tags (`records::tag`, 0x0000..=0x00FF; same meaning in every kind): every image of every
/// kind understands them, so `Additions::knows` answers true for each. Kept here, not in `records.rs`, so the
/// hashed core block is unchanged. Retired numbers (0x000A, 0x0048, 0x004A, 0x004B, 0x004D) are not listed.
/// A new common tag adds its line here in the same commit that adds it to `records::tag` (test
/// `common_lists_each_live_common_tag_once_and_no_retired_or_kind_tag` holds the list's shape).
pub const COMMON: &[u16] = &[
    crate::records::tag::TEXT,
    crate::records::tag::FAIL,
    crate::records::tag::TOKEN,
    crate::records::tag::NEED,
    crate::records::tag::NEED_RES,
    crate::records::tag::FACT,
    crate::records::tag::FACT_TEXT,
    crate::records::tag::PAIR,
    crate::records::tag::INSTANCE,
    crate::records::tag::CONFIG,
    crate::records::tag::CORE_CFG,
    crate::records::tag::ERROR,
    crate::records::tag::D_METHODS,
    crate::records::tag::D_FACTS,
    crate::records::tag::D_SCHEMA,
    crate::records::tag::D_MAX_OUT,
    crate::records::tag::D_CEILING,
    crate::records::tag::D_SECRET_PATH,
    crate::records::tag::D_TRUST_PATH,
    crate::records::tag::D_METRIC,
    crate::records::tag::D_REF_PATH,
    crate::records::tag::D_ERRORS,
    crate::records::tag::D_FORMATS,
    crate::records::tag::D_ENDPOINT_PATH,
    crate::records::tag::D_LEDGER,
    crate::records::tag::D_LEDGER_SUM,
    crate::records::tag::METRIC,
    crate::records::tag::LEDGER,
    crate::records::tag::LEDGER_UNREAD,
    crate::records::tag::ANSWER_SLAB,
    crate::records::tag::REC_PRED,
    crate::records::tag::REC_PUT,
    crate::records::tag::REC_DEL,
    crate::records::tag::ENDPOINT,
    crate::records::tag::BOOT_LINE,
    crate::records::tag::HEALTH,
];

/// The ADDED items one admitted image may receive (row 24 C), assembled once at load from its kind's
/// BASE tags, its ADDED table and the revision its stamp states; consulted where the instance is
/// assembled, never per request. Copy, no allocation.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Additions {
    /// The kind's BASE tags: known to every image of the fingerprint.
    base: &'static [u16],
    items: &'static [Added],
    /// Bit i: `items[i]` arrived at or below the image's revision.
    mask: u64,
    /// The revision the image was built against (0 for [`Self::NONE`]): what an ADDED constant (a want key, a
    /// fact bit) is judged by, its `since` at or below it.
    revision: u32,
}

impl Additions {
    /// The empty set: no BASE tag and no ADDED item, (it still knows the `COMMON` record tags).
    pub const NONE: Additions = Additions {
        base: &[],
        items: &[],
        mask: 0,
        revision: 0,
    };

    /// The set of an image of a kind whose BASE tags are `base` and whose ADDED table is `items`, built
    /// at `revision`: every BASE tag, and the items of `items` at or below `revision`.
    pub const fn for_image(base: &'static [u16], items: &'static [Added], revision: u32) -> Self {
        assert!(items.len() <= MAX_ADDED, "a kind has at most 64 ADDED tags");
        let mut mask = 0u64;
        let mut i = 0;
        while i < items.len() {
            if items[i].since <= revision {
                mask |= 1u64 << i;
            }
            i += 1;
        }
        Additions {
            base,
            items,
            mask,
            revision,
        }
    }

    /// The revision the image was built against (0 for [`Self::NONE`]). An ADDED constant (a want key such as
    /// `plane::W_PROVIDER`) reaches, and may be stated by, only an image whose revision is at or above its
    /// `since`.
    pub const fn revision(&self) -> u32 {
        self.revision
    }

    /// Whether the image knows `tag`: a common record tag (`COMMON`, understood by every image of every
    /// kind: R4), a BASE tag of its kind, which every image of the fingerprint knows, or an ADDED one that
    /// arrived at or below the image's revision. Any other tag (another kind's, or a number the kind never
    /// declared) is not known (d2A R2). Core never sends an unknown one, and an unknown tag in an answer
    /// stays a grammar fault.
    pub const fn knows(&self, tag: u16) -> bool {
        let mut c = 0;
        while c < COMMON.len() {
            if COMMON[c] == tag {
                return true;
            }
            c += 1;
        }
        let mut i = 0;
        while i < self.items.len() {
            if self.items[i].tag == tag {
                return self.mask & (1u64 << i) != 0;
            }
            i += 1;
        }
        let mut i = 0;
        while i < self.base.len() {
            if self.base[i] == tag {
                return true;
            }
            i += 1;
        }
        false
    }

    /// How `tag` reads when this image does not state it: its declared reading for an ADDED tag (an
    /// authority item reads `Strict` whether or not the image knows it), `NotStated` for a BASE tag.
    pub const fn when_absent(&self, tag: u16) -> Absent {
        let mut i = 0;
        while i < self.items.len() {
            if self.items[i].tag == tag {
                return self.items[i].absent;
            }
            i += 1;
        }
        Absent::NotStated
    }

    /// The authority items (`Absent::Strict`) this image cannot state, being built before them: the
    /// assembly applies each in its strict reading for this image, once, at load.
    pub fn strict_unknown(&self) -> impl Iterator<Item = Added> + '_ {
        let mask = self.mask;
        self.items
            .iter()
            .enumerate()
            .filter(move |&(i, added)| mask & (1u64 << i) == 0 && added.absent == Absent::Strict)
            .map(|(_, added)| *added)
    }

    /// No ADDED item reaches this image.
    pub const fn is_empty(&self) -> bool {
        self.mask == 0
    }

    /// How many ADDED items reach this image.
    pub const fn len(&self) -> u32 {
        self.mask.count_ones()
    }

    /// The ADDED items that reach this image, in declaration order.
    pub fn iter(&self) -> impl Iterator<Item = Added> + '_ {
        let mask = self.mask;
        self.items
            .iter()
            .enumerate()
            .filter(move |&(i, _)| mask & (1u64 << i) != 0)
            .map(|(_, added)| *added)
    }
}

/// The set an image of `kind` built at `revision` receives.
pub const fn additions_of(kind: KindCode, revision: u32) -> Additions {
    Additions::for_image(base_of(kind), added_of(kind), revision)
}

/// The revision half of admission (row 24 B), beside `Contract::agree`'s equal fingerprint: an image built
/// within `floor..=engine` is admitted; one above the engine's revision is refused naming both, one below
/// the kind's floor is refused naming the floor (d2A binding c).
pub const fn admit_revision(image: u32, floor: u32, engine: u32) -> Result<(), Disagree> {
    if image > engine {
        Err(Disagree::Revision { image, engine })
    } else if image < floor {
        Err(Disagree::RevisionBelow { image, floor })
    } else {
        Ok(())
    }
}

/// The engine version, which is this crate's package version.
pub const ENGINE: EngineVersion = EngineVersion {
    major: number(env!("CARGO_PKG_VERSION_MAJOR")),
    minor: number(env!("CARGO_PKG_VERSION_MINOR")),
    patch: number(env!("CARGO_PKG_VERSION_PATCH")),
    _reserved: 0,
};
/// THE RELEASE STAMP (RC1-VERSION-STRINGS, PM 24 Nov 2026), one definition for core and plugins: a crate built
/// with `BUSBAR_RELEASE_VERSION` (busbar-release hands cargo the tag's version) reports that version; core reads it
/// through busbar-artifact-metadata `release::RELEASE`, a plugin states it in its stamp ([`crate::stamp::pick_version`]).
///
/// The version a crate of version `package` reports when built with `stamp` (`BUSBAR_RELEASE_VERSION`): the stamp,
/// which must be `package` itself or a pre-release of it (`<package>-<identifiers>`, each identifier non-empty and
/// of `[0-9A-Za-z-]`); `package` when unstamped. A stamp of another release panics (in a const: does not compile).
#[must_use]
pub const fn release<'a>(package: &'a str, stamp: Option<&'a str>) -> &'a str {
    match stamp {
        None => package,
        Some(stamp) => {
            assert!(
                stamps(package, stamp),
                "BUSBAR_RELEASE_VERSION is not this crate's version or a pre-release of it"
            );
            stamp
        }
    }
}

/// Whether `stamp` is `package` or a pre-release of it (no build metadata, no other core).
#[must_use]
pub const fn stamps(package: &str, stamp: &str) -> bool {
    let (p, s) = (package.as_bytes(), stamp.as_bytes());
    if s.len() < p.len() {
        return false;
    }
    let mut i = 0;
    while i < p.len() {
        if p[i] != s[i] {
            return false;
        }
        i += 1;
    }
    if s.len() == p.len() {
        return true;
    }
    if s[i] != b'-' {
        return false;
    }
    i += 1;
    let mut start = i;
    while i < s.len() {
        let b = s[i];
        if b == b'.' {
            if i == start {
                return false;
            }
            start = i + 1;
        } else if !(b.is_ascii_alphanumeric() || b == b'-') {
            return false;
        }
        i += 1;
    }
    i > start
}

/// One contract version, `first.second`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Version {
    pub first: u32,
    pub second: u32,
}

impl core::fmt::Display for Version {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}.{}", self.first, self.second)
    }
}

/// One released line of a contract's lock file (`pins/<contract>.pin`, interface revision C.7): the
/// version and the wire fingerprint a stamp of that version carries. A released line is never edited.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Line {
    pub version: Version,
    pub wire: u64,
}

/// What an engine knows of one contract: the version its source speaks, that version's fingerprint, and
/// every released line of the first number it speaks (compiled in from the lock file).
#[derive(Clone, Copy, Debug)]
pub struct Contract {
    /// The lock file's word: `core`, or the kind's manifest word.
    pub name: &'static str,
    pub speaks: Version,
    /// The fingerprint of `speaks` as this source computes it.
    pub wire: u64,
    pub released: &'static [Line],
    /// The earlier, unreleased lines this source still stamps (core 2.1 beside core 2.2: stamping follows use), each
    /// at its own fingerprint. A dev engine admits an image of one of them as it admits the version it speaks; an
    /// engine built for release admits released lines only. Empty for every kind.
    pub stamped: &'static [Line],
}

/// Why an image and an engine do not agree on a contract (interface revision C.4). The loader's refusal
/// text names both numbers.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Disagree {
    /// A different first number: "built for transport 1.x; this engine speaks 2.y".
    First { image: Version, engine: Version },
    /// The image is newer than the engine (B6): "built for transport 2.4; this engine speaks 2.3: upgrade
    /// the engine or use the plugin's build for 2.3".
    Newer { image: Version, engine: Version },
    /// The image's fingerprint is not the engine's record of that version: it was built from an
    /// unreleased or altered contract.
    Fingerprint { version: Version },
    /// The image carries a version no released line names, and this engine accepts only released lines
    /// (a dev-built plugin on a release engine).
    Unreleased { version: Version },
    /// The image was built against a later interface revision of its kind than this engine speaks (row 24):
    /// "built for plane revision 3; this engine speaks plane revision 2".
    Revision { image: u32, engine: u32 },
    /// The image was built against a revision below the lowest this engine admits for its kind (d2A
    /// binding c): "built for plane revision 0; this engine admits plane revision 1 and above".
    RevisionBelow { image: u32, floor: u32 },
}

/// Whether an engine may accept an image stamped with the next unreleased version of a contract.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Build {
    /// A dev engine: the latest interface, released or not (B12: "just latest in dev").
    Dev,
    /// An engine built for release: released lines only.
    Release,
}

impl Contract {
    /// The load check of one contract, in the order of interface revision C.4: first equal; second not
    /// above the engine's; the fingerprint equal to the engine's record of exactly that version.
    pub const fn agree(&self, build: Build, image: Version, wire: u64) -> Result<(), Disagree> {
        if image.first != self.speaks.first {
            return Err(Disagree::First {
                image,
                engine: self.speaks,
            });
        }
        if image.second > self.speaks.second {
            return Err(Disagree::Newer {
                image,
                engine: self.speaks,
            });
        }
        let mut i = 0;
        while i < self.released.len() {
            let line = self.released[i];
            if line.version.first == image.first && line.version.second == image.second {
                return if line.wire == wire {
                    Ok(())
                } else {
                    Err(Disagree::Fingerprint { version: image })
                };
            }
            i += 1;
        }
        // No released line names this version: it is the unreleased one this source speaks, an earlier one it still
        // stamps, or nothing.
        if let Build::Dev = build {
            let mut i = 0;
            while i < self.stamped.len() {
                let line = self.stamped[i];
                if line.version.first == image.first && line.version.second == image.second {
                    return if line.wire == wire {
                        Ok(())
                    } else {
                        Err(Disagree::Fingerprint { version: image })
                    };
                }
                i += 1;
            }
        }
        match build {
            Build::Dev if image.second == self.speaks.second => {
                if wire == self.wire {
                    Ok(())
                } else {
                    Err(Disagree::Fingerprint { version: image })
                }
            }
            _ => Err(Disagree::Unreleased { version: image }),
        }
    }
    /// Whether an image at second number `image_second` knows an element that arrived in `since`: the
    /// engine never sends an older image what it does not know (skip), and refuses a use that needs it.
    pub const fn knows(image_second: u32, since: u32) -> bool {
        since <= image_second
    }
}

/// The core contract as this source speaks it, with no released line: the loader adds the released lines,
/// compiled in from `pins/core.pin` (busbar-plugin-loader `released::core`).
pub const CORE_CONTRACT: Contract = Contract {
    name: "core",
    speaks: Version {
        first: CORE,
        second: CORE_MINOR,
    },
    wire: crate::fp::GENERIC_FP,
    released: &[],
    stamped: &[
        Line {
            version: Version {
                first: CORE,
                second: crate::stamp::CORE_2_1_MINOR,
            },
            wire: crate::stamp::CORE_2_1_FP,
        },
        Line {
            version: Version {
                first: CORE,
                second: crate::stamp::CORE_2_2_MINOR,
            },
            wire: crate::stamp::CORE_2_2_FP,
        },
    ],
};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AbiVersion {
    pub kind: KindCode,
    pub version: u32,
}
/// The first number of `kind`'s contract.
pub const fn abi_of(kind: KindCode) -> u32 {
    match kind {
        KindCode::Store => STORE,
        KindCode::Secret => SECRET,
        KindCode::Auth => AUTH,
        KindCode::Hook => HOOK,
        KindCode::Export => EXPORT,
        KindCode::Plane => PLANE,
        KindCode::Transport => TRANSPORT,
    }
}
/// The second number of `kind`'s contract as this source speaks it.
pub const fn minor_of(kind: KindCode) -> u32 {
    match kind {
        KindCode::Store => STORE_MINOR,
        KindCode::Secret => SECRET_MINOR,
        KindCode::Auth => AUTH_MINOR,
        KindCode::Hook => HOOK_MINOR,
        KindCode::Export => EXPORT_MINOR,
        KindCode::Plane => PLANE_MINOR,
        KindCode::Transport => TRANSPORT_MINOR,
    }
}
/// `kind`'s contract version as this source speaks it.
pub const fn version_of(kind: KindCode) -> Version {
    Version {
        first: abi_of(kind),
        second: minor_of(kind),
    }
}
/// `kind`'s contract with fingerprint `wire` (`<kind>::FP`) and no released line: what the loader
/// checks an image's kind words against, with its released lines added from `pins/<kind>.pin` (`released::kind`).
pub const fn contract_of(kind: KindCode, wire: u64) -> Contract {
    Contract {
        name: kind.word(),
        speaks: version_of(kind),
        wire,
        released: &[],
        stamped: &[],
    }
}
impl AbiVersion {
    pub const fn current(kind: KindCode) -> Self {
        AbiVersion {
            kind,
            version: abi_of(kind),
        }
    }
    /// The first number must be equal; the second is judged by `Contract::agree`.
    pub const fn accepts(self, have: u32) -> bool {
        have == self.version
    }
}

const fn number(digits: &str) -> u16 {
    let bytes = digits.as_bytes();
    assert!(!bytes.is_empty(), "an empty package version component");
    let mut value: u16 = 0;
    let mut i = 0;
    while i < bytes.len() {
        let digit = bytes[i];
        assert!(
            digit.is_ascii_digit(),
            "a package version component is decimal"
        );
        value = value * 10 + (digit - b'0') as u16;
        i += 1;
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;

    const V20: Version = Version {
        first: 2,
        second: 0,
    };
    const V21: Version = Version {
        first: 2,
        second: 1,
    };
    const ENGINE_21: Contract = Contract {
        name: "transport",
        speaks: V21,
        wire: 0xB,
        released: &[Line {
            version: V20,
            wire: 0xA,
        }],
        stamped: &[],
    };

    #[test]
    fn an_older_second_number_loads_and_a_newer_one_is_refused() {
        assert_eq!(ENGINE_21.agree(Build::Release, V20, 0xA), Ok(()));
        let v22 = Version {
            first: 2,
            second: 2,
        };
        assert_eq!(
            ENGINE_21.agree(Build::Dev, v22, 0xC),
            Err(Disagree::Newer {
                image: v22,
                engine: V21
            })
        );
        let v10 = Version {
            first: 1,
            second: 0,
        };
        assert!(matches!(
            ENGINE_21.agree(Build::Dev, v10, 0xA),
            Err(Disagree::First { .. })
        ));
    }

    #[test]
    fn a_released_line_must_match_and_a_dev_stamp_needs_a_dev_engine() {
        assert_eq!(
            ENGINE_21.agree(Build::Release, V20, 0xF),
            Err(Disagree::Fingerprint { version: V20 })
        );
        assert_eq!(ENGINE_21.agree(Build::Dev, V21, 0xB), Ok(()));
        assert_eq!(
            ENGINE_21.agree(Build::Release, V21, 0xB),
            Err(Disagree::Unreleased { version: V21 })
        );
        assert!(Contract::knows(1, 1) && !Contract::knows(0, 1));
    }

    /// Row 24 (B): the kind fingerprint is judged by `Contract::agree`; the revision beside it admits an
    /// image built at or below the engine's revision and refuses one built above it, naming both.
    #[test]
    fn a_revision_above_the_engines_is_refused_and_an_equal_or_lower_one_admitted() {
        assert_eq!(admit_revision(3, 1, 3), Ok(()));
        assert_eq!(admit_revision(2, 1, 3), Ok(()));
        assert_eq!(
            admit_revision(4, 1, 3),
            Err(Disagree::Revision {
                image: 4,
                engine: 3
            })
        );
    }

    /// d2A binding (c): core holds a minimum revision per kind (1.6.0: 1), judged once at load; an image
    /// below it is refused with a coded refusal naming the floor.
    #[test]
    fn a_revision_below_the_kinds_floor_is_refused() {
        assert_eq!(
            admit_revision(1, 2, 3),
            Err(Disagree::RevisionBelow { image: 1, floor: 2 })
        );
        assert_eq!(admit_revision(2, 2, 3), Ok(()));
        for kind in [
            KindCode::Store,
            KindCode::Secret,
            KindCode::Auth,
            KindCode::Hook,
            KindCode::Export,
            KindCode::Plane,
            KindCode::Transport,
        ] {
            assert_eq!(min_revision_of(kind), 1, "{}: the 1.6.0 floor", kind.word());
            assert!(min_revision_of(kind) <= revision_of(kind));
            assert_eq!(
                admit_revision(0, min_revision_of(kind), revision_of(kind)),
                Err(Disagree::RevisionBelow { image: 0, floor: 1 }),
                "a stamp that states no revision (0) is below every floor"
            );
        }
    }

    /// d2A binding (b): no downgrade. An ADDED item that narrows or proves authority reads STRICT when an
    /// image does not state it, and an image built before it can never state it: its set names the item as
    /// one assembly applies strictly. A plain addition absent is only "not stated".
    #[test]
    fn an_absent_authority_item_reads_strict_never_permissive() {
        const BASE: &[u16] = &[0x0100];
        const TABLE: &[Added] = &[
            Added {
                tag: 0x0310,
                since: 2,
                absent: Absent::NotStated,
            },
            Added {
                tag: 0x0311,
                since: 2,
                absent: Absent::Strict,
            },
        ];
        let older = Additions::for_image(BASE, TABLE, 1);
        assert!(!older.knows(0x0311));
        assert_eq!(older.when_absent(0x0311), Absent::Strict);
        assert_eq!(older.when_absent(0x0310), Absent::NotStated);
        assert_eq!(
            older.strict_unknown().collect::<Vec<_>>(),
            [TABLE[1]],
            "the authority item this image cannot state is applied strictly"
        );
        let current = Additions::for_image(BASE, TABLE, 2);
        assert!(current.knows(0x0311));
        assert_eq!(
            current.when_absent(0x0311),
            Absent::Strict,
            "an image that knows the item and does not state it still reads strict"
        );
        assert_eq!(current.strict_unknown().count(), 0);
        assert_eq!(older.when_absent(0x0100), Absent::NotStated, "a BASE tag");
    }

    /// Row 24 (C): the per-image set of ADDED items, assembled once at load from the kind's table and the
    /// image's revision. An image built before an item was added is never sent it; a BASE tag (not in the
    /// table) is known to every image of the fingerprint.
    #[test]
    fn an_image_built_before_an_added_item_is_never_sent_it() {
        const BASE: &[u16] = &[0x0100];
        const TABLE: &[Added] = &[
            Added {
                tag: 0x0300,
                since: 2,
                absent: Absent::NotStated,
            },
            Added {
                tag: 0x0301,
                since: 3,
                absent: Absent::NotStated,
            },
        ];
        let at_1 = Additions::for_image(BASE, TABLE, 1);
        assert!(at_1.is_empty());
        assert!(!at_1.knows(0x0300) && !at_1.knows(0x0301));
        assert!(at_1.knows(0x0100), "a BASE tag is known to every image");
        assert!(
            !at_1.knows(0x0102),
            "a tag neither BASE nor ADDED is not known"
        );
        let at_2 = Additions::for_image(BASE, TABLE, 2);
        assert_eq!(at_2.len(), 1);
        assert!(at_2.knows(0x0300) && !at_2.knows(0x0301));
        assert_eq!(at_2.iter().collect::<Vec<_>>(), [TABLE[0]]);
        let at_3 = Additions::for_image(BASE, TABLE, 3);
        assert!(at_3.knows(0x0300) && at_3.knows(0x0301));
        // Every kind but the plane, auth, hook and transport is at revision 1 with every item BASE:
        // no image is sent an addition.
        for kind in [KindCode::Store, KindCode::Secret, KindCode::Export] {
            assert_eq!(revision_of(kind), 1, "{}", kind.word());
            assert!(added_of(kind).is_empty(), "{}", kind.word());
            assert!(additions_of(kind, revision_of(kind)).is_empty());
        }
        // The plane is at revision 6: UP_ORIGIN_PATH (since 2), W_PROVIDER (since 3),
        // F_MEMBER_REFUSAL / CH_WATCH / F_ASK_PENDING / single-ask tags (since 4),
        // D_ANSWER_SLAB (since 5), and verify-on-call manifest items (since 6).
        let origin = Added {
            tag: crate::plane::tag::UP_ORIGIN_PATH,
            since: 2,
            absent: Absent::NotStated,
        };
        assert_eq!(revision_of(KindCode::Plane), 6);
        assert_eq!(crate::plane::W_PROVIDER_SINCE, 3);
        assert_eq!(crate::plane::F_MEMBER_REFUSAL_SINCE, 4);
        assert_eq!(crate::plane::CH_WATCH_SINCE, 4);
        assert_eq!(crate::plane::F_ASK_PENDING_SINCE, 4);
        assert_eq!(crate::plane::RQ_INLINE_TARGET_SINCE, 4);
        assert_eq!(crate::plane::FB_VERIFY_MANIFEST_SINCE, 6);
        assert_eq!(crate::plane::SIGHT_RAW_JSON_SINCE, 6);
        assert_eq!(crate::plane::SIGHT_STALE_SINCE, 6);
        for (revision, states) in [
            (1, false),
            (2, false),
            (3, true),
            (4, true),
            (5, true),
            (6, true),
        ] {
            let at = additions_of(KindCode::Plane, revision);
            assert_eq!(at.revision(), revision);
            assert_eq!(at.revision() >= crate::plane::W_PROVIDER_SINCE, states);
            assert_eq!(
                at.revision() >= crate::plane::F_MEMBER_REFUSAL_SINCE,
                revision >= 4
            );
            assert_eq!(at.revision() >= crate::plane::CH_WATCH_SINCE, revision >= 4);
            assert_eq!(
                at.revision() >= crate::plane::F_ASK_PENDING_SINCE,
                revision >= 4
            );
            assert_eq!(
                at.revision() >= crate::plane::RQ_INLINE_TARGET_SINCE,
                revision >= 4
            );
            assert_eq!(
                at.revision() >= crate::plane::FB_VERIFY_MANIFEST_SINCE,
                revision >= 6
            );
        }
        // Auth is at revision 2: rev 2 added tags reach an image built at 2 and never
        // one built at 1 (admitted all the same, floor 1); added constants are judged by revision.
        let auth_expected: Vec<Added> = crate::auth::tag::ADDED_LIST
            .iter()
            .map(|&tag| Added {
                tag,
                since: 2,
                absent: Absent::NotStated,
            })
            .collect();
        assert_eq!(revision_of(KindCode::Auth), 2);
        assert_eq!(crate::auth::STYLE_CHALLENGE_SINCE, 2);
        assert_eq!(crate::auth::STYLE_OUTBOUND_CHALLENGE_SINCE, 2);
        assert_eq!(crate::auth::FB_SETTLE_SINCE, 2);
        assert_eq!(added_of(KindCode::Auth), auth_expected.as_slice());
        let auth_1 = additions_of(KindCode::Auth, 1);
        assert!(auth_1.is_empty() && !auth_1.knows(crate::auth::tag::L_CHALLENGE));
        let auth_2 = additions_of(KindCode::Auth, 2);
        assert_eq!(auth_2.iter().collect::<Vec<_>>(), auth_expected);
        assert_eq!(auth_2.strict_unknown().count(), 0);
        // The hook is at revision 2: PRIOR_TAIL and RSP_HEADER reach an image built at 2 and never one built at
        // 1 (admitted all the same, floor 1); STAGE_SEND and the send/output facts are judged by the image's
        // revision (STAGE_SEND_SINCE).
        let tail = Added {
            tag: crate::hook::tag::PRIOR_TAIL,
            since: 2,
            absent: Absent::NotStated,
        };
        let rsp_header = Added {
            tag: crate::hook::tag::RSP_HEADER,
            since: 2,
            absent: Absent::NotStated,
        };
        assert_eq!(revision_of(KindCode::Hook), 2);
        assert_eq!(crate::hook::STAGE_SEND_SINCE, 2);
        assert_eq!(added_of(KindCode::Hook), &[tail, rsp_header]);
        let hook_1 = additions_of(KindCode::Hook, 1);
        assert!(hook_1.is_empty() && !hook_1.knows(tail.tag) && !hook_1.knows(rsp_header.tag));
        let hook_2 = additions_of(KindCode::Hook, 2);
        assert_eq!(hook_2.iter().collect::<Vec<_>>(), [tail, rsp_header]);
        assert_eq!(hook_2.strict_unknown().count(), 0);
        assert_eq!(Additions::NONE.revision(), 0);
        let single_ask_added = [
            origin,
            Added {
                tag: crate::plane::tag::D_SINGLE_ASK,
                since: 4,
                absent: Absent::NotStated,
            },
            Added {
                tag: crate::plane::tag::UP_BODY_UNCHANGED,
                since: 4,
                absent: Absent::NotStated,
            },
            Added {
                tag: crate::plane::tag::CL_BODY_UNCHANGED,
                since: 4,
                absent: Absent::NotStated,
            },
            Added {
                tag: crate::plane::tag::CANDIDATE_TARGET,
                since: 4,
                absent: Absent::NotStated,
            },
            Added {
                tag: crate::plane::tag::FINISH_CLOSED,
                since: 4,
                absent: Absent::NotStated,
            },
            Added {
                tag: crate::plane::tag::D_ANSWER_SLAB,
                since: 5,
                absent: Absent::NotStated,
            },
            Added {
                tag: crate::plane::tag::TR_MANIFEST_DOC,
                since: 6,
                absent: Absent::NotStated,
            },
            Added {
                tag: crate::plane::tag::TR_MANIFEST_ITEM,
                since: 6,
                absent: Absent::NotStated,
            },
        ];
        assert_eq!(added_of(KindCode::Plane), &single_ask_added);
        let at_1 = additions_of(KindCode::Plane, 1);
        assert!(at_1.is_empty() && !at_1.knows(origin.tag));
        let at_2 = additions_of(KindCode::Plane, 2);
        assert_eq!(at_2.iter().collect::<Vec<_>>(), [origin]);
        assert!(at_2.knows(origin.tag));
        assert!(!at_2.knows(crate::plane::tag::D_SINGLE_ASK));
        assert_eq!(at_2.when_absent(origin.tag), Absent::NotStated);
        assert_eq!(at_2.strict_unknown().count(), 0);
        let at_4 = additions_of(KindCode::Plane, 4);
        assert_eq!(at_4.iter().collect::<Vec<_>>(), single_ask_added[..6]);
        assert!(at_4.knows(crate::plane::tag::FINISH_CLOSED));
        assert!(!at_4.knows(crate::plane::tag::D_ANSWER_SLAB));
        let at_5 = additions_of(KindCode::Plane, 5);
        assert_eq!(at_5.iter().collect::<Vec<_>>(), single_ask_added[..7]);
        assert!(at_5.knows(crate::plane::tag::D_ANSWER_SLAB));
        assert!(!at_5.knows(crate::plane::tag::TR_MANIFEST_DOC));
        let at_6 = additions_of(KindCode::Plane, 6);
        assert_eq!(at_6.iter().collect::<Vec<_>>(), single_ask_added);
        assert!(at_6.knows(crate::plane::tag::TR_MANIFEST_DOC));
        assert!(at_6.knows(crate::plane::tag::TR_MANIFEST_ITEM));
        let tr_slab = Added {
            tag: crate::transport::tag::D_ANSWER_SLAB,
            since: 2,
            absent: Absent::NotStated,
        };
        assert_eq!(revision_of(KindCode::Transport), 2);
        assert_eq!(added_of(KindCode::Transport), &[tr_slab]);
        let tr_1 = additions_of(KindCode::Transport, 1);
        assert!(tr_1.is_empty() && !tr_1.knows(tr_slab.tag));
        let tr_2 = additions_of(KindCode::Transport, 2);
        assert!(tr_2.knows(tr_slab.tag));
    }

    /// d2A R2 (15:28): `knows` answers true only for a BASE tag of the image's own kind. A tag the kind
    /// never declared (another kind's, or a number no one holds) is neither BASE nor ADDED for it: the
    /// image does not know it, so core never sends it.
    #[test]
    fn knows_answers_true_only_for_the_kinds_base_tags() {
        for (kind, base) in [
            (KindCode::Store, crate::kinds::store::store::tag::LIST),
            (KindCode::Secret, crate::secret::tag::LIST),
            (KindCode::Auth, crate::auth::tag::LIST),
            (KindCode::Hook, crate::hook::tag::LIST),
            (KindCode::Export, crate::export::tag::LIST),
            (KindCode::Plane, crate::plane::tag::LIST),
            (KindCode::Transport, crate::transport::tag::LIST),
        ] {
            let set = additions_of(kind, revision_of(kind));
            for &tag in base {
                assert!(set.knows(tag), "{}: BASE tag {tag:#06x}", kind.word());
            }
            let never = (0x0100u16..=0x4FFF)
                .find(|t| !base.contains(t) && !added_of(kind).iter().any(|a| a.tag == *t))
                .expect("a kind declares fewer tags than its ranges hold");
            assert!(
                !set.knows(never),
                "{}: tag {never:#06x} is not the kind's: it is not known",
                kind.word()
            );
        }
    }

    /// INTERFACE-MOVE R4: the common record tags (0x00xx: D_ENDPOINT_PATH, PAIR, the describe items) are
    /// understood by every image of every kind, so `knows` answers true for them. A consumer that asked
    /// `knows` before sending a common record would otherwise stop sending them.
    #[test]
    fn knows_answers_true_for_a_common_record_tag() {
        use crate::records::tag;
        for kind in [
            KindCode::Store,
            KindCode::Secret,
            KindCode::Auth,
            KindCode::Hook,
            KindCode::Export,
            KindCode::Plane,
            KindCode::Transport,
        ] {
            let set = additions_of(kind, revision_of(kind));
            for common in [tag::D_ENDPOINT_PATH, tag::PAIR, tag::D_METRIC] {
                assert!(
                    set.knows(common),
                    "{}: common tag {common:#06x} is known to every image",
                    kind.word()
                );
            }
        }
    }

    /// INTERFACE-MOVE R4a (2A-move 20:22): `COMMON` names each live common tag once, no retired number
    /// (0x000A, 0x0048, 0x004A, 0x004B, 0x004D) and nothing outside the common range 0x0000..=0x00FF.
    #[test]
    fn common_lists_each_live_common_tag_once_and_no_retired_or_kind_tag() {
        const RETIRED: [u16; 5] = [0x000A, 0x0048, 0x004A, 0x004B, 0x004D];
        for (i, &t) in COMMON.iter().enumerate() {
            assert!(
                t <= 0x00FF,
                "COMMON[{i}] = {t:#06x} is outside the common range"
            );
            assert!(
                !RETIRED.contains(&t),
                "COMMON[{i}] = {t:#06x} is a retired common number"
            );
            assert!(
                !COMMON[..i].contains(&t),
                "COMMON[{i}] = {t:#06x} is listed twice"
            );
        }
    }
}
