// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The vocabularies two or three kinds share (interface revision C.5), each a **versioned module**. They are
//! part of the generic contract (one alphabet, SDK-CRATE-DESIGN §4a): their items render into the generic
//! section, `include/busbar/generic.h`, so each module's `FP` is `fp::GENERIC_FP`.
//!
//! Some record sets cross between kinds through the engine: request and response heads (plane and
//! transport), verified identity (written by auth, read by plane and hook), the conversation (plane to
//! hook), the route record (plane, export, hook). A kind contract states which vocabulary versions it uses
//! (a `USES_*` line in its `consts`, rendered in the kind's section by the vocabulary's name). Editing a
//! vocabulary in place moves the generic section and `GENERIC_FP`, never a kind fingerprint; a vocabulary has
//! no pin line of its own in `crates/busbar-plugin-sdk/abi.pin`. Changing a vocabulary is a new module beside
//! the old one (`head2` beside `head1`); each kind adopts it in its own next version (its `USES_*` line moves
//! its fingerprint). A module is deleted only when no supported kind version uses it.
//!
//! `net1` (the network steps OPEN, STARTTLS, WRITE, READ, CLOSE, FETCH), `records1` (the record store step)
//! and `custody1` (the secret step) name the step sets of `crate::need` as they stand; their definitions
//! have not been lifted out of that file's block yet (see the revision's notes).

/// A vocabulary module's body: its items unchanged. The abi-canon renderer writes them into the generic section
/// (`BBC_GENERIC_VOCAB_<MODULE>_*`), whose FNV is `crate::fp::GENERIC_FP`.
macro_rules! vocab {
    ($($item:tt)*) => {
        $($item)*
    };
}

/// Every vocabulary module with its fingerprint (`GENERIC_FP` for each), in declaration order
/// (`tests/abi_frozen.rs` checks this list against every `vocab!` module of this file and that the generic
/// section renders each; no module has a pin line of its own).
pub const PINNED: [(&str, u64); 5] = [
    ("head1", head1::FP),
    ("identity1", identity1::FP),
    ("conversation1", conversation1::FP),
    ("net1", net1::FP),
    ("route1", route1::FP),
];

/// Head records, version 1: HTTP-like request and response heads, shared by plane and transport.
pub mod head1 {
    /// The fingerprint covering this vocabulary: GENERIC_FP (one alphabet; its items are in the generic section).
    pub const FP: u64 = crate::fp::GENERIC_FP;
    use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

    vocab! {
    /// The head tags (generic range; `records::tag` re-exports them under their frozen paths).
    pub mod tag {
        pub const H_METHOD: u16 = 0x0020; // TEXT shape
        pub const H_PATH: u16 = 0x0021; // TEXT shape, path + query as received
        pub const H_AUTHORITY: u16 = 0x0022; // TEXT shape
        pub const H_SCHEME: u16 = 0x0023; // TEXT shape
        pub const H_STATUS: u16 = 0x0024; // Pod U32Rec
        /// Engine-written only, last in a ROLE_CLIENT `emit` head: H_BUDGET_NS = the request's remaining
        /// deadline in ns at the emit (≥ 1; absent = no deadline); H_BODY_LEN = the body's total length when
        /// the engine holds it before the head goes (absent = streamed). Anywhere else a plugin sees neither.
        pub const H_BUDGET_NS: u16 = 0x0025;
        pub const H_BODY_LEN: u16 = 0x0026; // Pod U64Rec each
        /// Engine-written only, in a ROLE_CLIENT `emit` head, beside H_BUDGET_NS and H_BODY_LEN (a plane
        /// never receives a client head, so it never sees them). SealedPairRec + the name. A header whose
        /// value the engine holds sealed: the transport is told the name and the value's length, never the
        /// value. The record's position among the head's H_SEALED_* records, from 0, is its slot; the
        /// transport marks where the bytes go with a transport WIRE_SEALED for that slot, and the engine
        /// writes them there. A transport that declares FB_CLIENT accepts these and covers every slot.
        pub const H_SEALED_PAIR: u16 = 0x0027;
        /// The same for a query pair `name=<slot k, len bytes>` the transport appends to H_PATH's target,
        /// in record order, before any fragment. The name is percent-encoded by the engine.
        pub const H_SEALED_QUERY: u16 = 0x0028;
    }

    /// The fixed part of H_SEALED_PAIR and H_SEALED_QUERY. Tail = the name, `name_len` bytes. `len` = the
    /// sealed value's length in bytes as it will stand on the wire. No value bytes, ever.
    #[repr(C)]
    #[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
    pub struct SealedPairRec {
        pub name_len: u32,
        pub len: u32,
    }
    }
    impl crate::records::Pod for SealedPairRec {}
}

/// Verified identity, version 1: written by auth, read by plane (`PlaneReq.identity`) and hook. One
/// ID_SUBJECT (text), then ID_GROUP* (text), then ID_CLAIM* (pair shape).
pub mod identity1 {
    /// The fingerprint covering this vocabulary: GENERIC_FP (one alphabet; its items are in the generic section).
    pub const FP: u64 = crate::fp::GENERIC_FP;
    vocab! {
    pub mod tag {
        pub const ID_SUBJECT: u16 = 0x0050;
        pub const ID_GROUP: u16 = 0x0051;
        pub const ID_CLAIM: u16 = 0x0052;
    }
    }
}

/// The protocol-neutral conversation, version 1: produced by planes and read by hooks (and the REWRITE a hook
/// returns, consumed by the plane). UTF-8 JSON, exactly this shape:
/// `{"system": string?, "messages": [{"role": string, "content": string | array}], "<extra>": [object]?}`.
/// At most ONE per request answer, never beside a plane CONTENT; a second is a plane fault. Its size is held by
/// the plane's whole-answer limit (`request_body_max_bytes` bounds what it carries), not by 4 MiB. A hook's
/// REWRITE is held to the same whole-answer limit.
pub mod conversation1 {
    /// The fingerprint covering this vocabulary: GENERIC_FP (one alphabet; its items are in the generic section).
    pub const FP: u64 = crate::fp::GENERIC_FP;
    vocab! {
    pub mod tag {
        pub const CONVERSATION: u16 = 0x0030;
    }
    }
}

/// The network steps, version 1 (OPEN, STARTTLS, WRITE, READ, CLOSE, FETCH): store, auth, export, hook,
/// secret. The step numbers and records are `crate::need`'s; this module names the set and its one addition.
pub mod net1 {
    /// The fingerprint covering this vocabulary: GENERIC_FP (one alphabet; its items are in the generic section).
    pub const FP: u64 = crate::fp::GENERIC_FP;
    pub use crate::need::op::{CLOSE, FETCH, OPEN, READ, STARTTLS, WRITE};
    vocab! {
    /// FETCH flag: "status only, discard the body". The engine reads and discards the response body and
    /// answers the status and headers with an empty body, whatever the body's size. A sink whose receiver
    /// answers a large body is thereby delivered once, not resent for ever against the answer limit.
    pub const FETCH_STATUS_ONLY: u32 = 1 << 24;
    }
}

/// The route records, version 1: what a plugin declares to mount a route. Used by plane, export and hook
/// routes (export and hook: no ROUTE_* class bit, who within public, principal, operator, scope none,
/// money none).
///
/// **Per route: one route item and one admission item, every field stated, no default.** A route without
/// its admission item, a zero or unknown value in a stated field, or a breach of a load rule below refuses
/// the plugin at load, naming the route. That is what makes an unadmitted route impossible to mount: it
/// cannot be declared.
pub mod route1 {
    /// The fingerprint covering this vocabulary: GENERIC_FP (one alphabet; its items are in the generic section).
    pub const FP: u64 = crate::fp::GENERIC_FP;
    use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

    vocab! {
    /// The body of a route describe item (the plane's D_ROUTE). Tail = the path pattern text
    /// (`/v1/items`, `/events`, `{*rest}` wildcard). `flags` = the route's class: no bit (a data
    /// route) or exactly one ROUTE_* bit. `auth` = 0 in a plugin's describe (1.6.0: who may call is the
    /// route's caller class, D_ROUTE_CALLER); [`check`] reads it as the WHO_* admission bits core
    /// derived from that class.
    #[repr(C)]
    #[derive(Clone, Copy, PartialEq, Eq, Debug, FromBytes, IntoBytes, Immutable, KnownLayout)]
    pub struct RouteRec {
        pub route: u32,
        pub methods: u32,
        pub flags: u32,
        pub auth: u32,
    }
    /// The body of a route admission item (the plane's D_ROUTE_ADMISSION): exactly one per route item,
    /// keyed by `route`. Tail = the kind the walk is judged under (declared by the plane), present
    /// exactly when `scope` holds SCOPE_WALK. The kinds of SCOPE_SELECTED are the route's resource item.
    /// A record never grows: a new field is a new vocabulary version.
    #[repr(C)]
    #[derive(Clone, Copy, PartialEq, Eq, Debug, FromBytes, IntoBytes, Immutable, KnownLayout)]
    pub struct RouteAdmissionRec {
        /// The route item this admits.
        pub route: u32,
        /// What the key is judged against: SCOPE_NONE, said outright; or SCOPE_WALK, SCOPE_SELECTED or both.
        pub scope: u32,
        /// Whether money moves: MONEY_NONE or MONEY_UNIT.
        pub money: u32,
        /// Whether the route keeps state per caller: CALLERS_SHARED or CALLERS_DISTINCT.
        pub callers: u32,
    }

    /// RouteRec.flags, the class: none of these is a data route; at most one may be set.
    pub const ROUTE_CATALOG: u32 = 1;
    pub const ROUTE_ADMIN: u32 = 2;
    pub const ROUTE_LINE: u32 = 4;
    pub const ROUTE_RECOVERY: u32 = 8;
    pub const ROUTE_UPGRADE: u32 = 16;
    pub const ROUTE_ALL: u32 = 31;

    /// The admission bits [`check`] judges (core-derived from a route's caller class; a plugin never
    /// states them: [`check_caller`] and [`write_route`] judge a route by its class).
    pub const WHO_PRINCIPAL: u32 = 1;
    pub const WHO_OPTIONAL: u32 = 2;
    pub const WHO_PUBLIC: u32 = 4;
    pub const WHO_TICKET: u32 = 8;
    pub const WHO_SIGNED_INGRESS: u32 = 16;
    pub const WHO_OPERATOR: u32 = 32;
    pub const WHO_ALL: u32 = 63;
    /// The members of "who" that yield a principal (a route on which money moves admits only these).
    pub const WHO_YIELDS_PRINCIPAL: u32 = WHO_PRINCIPAL | WHO_TICKET;

    pub const SCOPE_NONE: u32 = 1;
    pub const SCOPE_WALK: u32 = 2;
    pub const SCOPE_SELECTED: u32 = 4;

    pub const MONEY_NONE: u32 = 1;
    pub const MONEY_UNIT: u32 = 2;

    pub const CALLERS_SHARED: u32 = 1;
    pub const CALLERS_DISTINCT: u32 = 2;

    /// The longest challenge text (the `WWW-Authenticate` parameter a protocol's specification requires).
    pub const CHALLENGE_MAX: usize = 256;
    }
    impl crate::records::Pod for RouteRec {}
    impl crate::records::Pod for RouteAdmissionRec {}

    /// What the declaring image has, as far as the route rules need to know.
    #[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
    pub struct Has {
        /// The image declares `render`.
        pub render: bool,
        /// The image declares `select_resources`.
        pub select_resources: bool,
        /// The image declares `upstream`.
        pub upstream: bool,
        /// How many resource kinds the route names for SCOPE_SELECTED.
        pub selected_kinds: usize,
        /// Whether the admission item carried a walk kind (a non-empty tail).
        pub walk_kind: bool,
        /// The bit of GET in the route's method mask (an upgrade route is GET only); 0 = not checked here.
        pub method_get: u32,
    }

    /// Why a route refuses its plugin at load. The loader's text names the route and this.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum RouteFault {
        /// The route has no admission item.
        NoAdmission,
        /// A field is zero (not stated) or holds a value this version does not define: its name.
        Field(&'static str),
        /// More than one ROUTE_* class bit.
        ClassNotAlone,
        /// SCOPE_NONE together with a walk or a selection.
        ScopeNoneWithOthers,
        /// A public or optional caller on a route with a scope or with money.
        OpenCallerScopedOrBilled,
        /// A catalog route that is not exactly: the walk, no money, and an image with `render`.
        Catalog,
        /// SCOPE_SELECTED without `select_resources` or without a named kind.
        Selected,
        /// SCOPE_WALK without `upstream` or without the kind the walk is judged under.
        Walk,
        /// A walk kind stated without SCOPE_WALK.
        WalkKindWithoutWalk,
        /// Money on a route some member of whose "who" yields no principal.
        MoneyWithoutPrincipal,
        /// WHO_OPERATOR and ROUTE_ADMIN do not go together (each requires the other).
        OperatorAdmin,
        /// An upgrade route whose methods are not exactly GET.
        UpgradeNotGet,
    }

    /// The load rules of one route (`DESIGN-inbound-admission.md` C5). The engine's loader and the
    /// conformance suite call this one function, so they cannot disagree on what may be mounted.
    pub const fn check(
        route: &RouteRec,
        admission: Option<&RouteAdmissionRec>,
        has: Has,
    ) -> Result<(), RouteFault> {
        let Some(adm) = admission else {
            return Err(RouteFault::NoAdmission);
        };
        if adm.route != route.route {
            return Err(RouteFault::Field("route"));
        }
        if route.methods == 0 {
            return Err(RouteFault::Field("methods"));
        }
        if route.flags & !ROUTE_ALL != 0 {
            return Err(RouteFault::Field("flags"));
        }
        if route.flags.count_ones() > 1 {
            return Err(RouteFault::ClassNotAlone);
        }
        if route.auth == 0 || route.auth & !WHO_ALL != 0 {
            return Err(RouteFault::Field("auth"));
        }
        if adm.scope == 0 || adm.scope & !(SCOPE_NONE | SCOPE_WALK | SCOPE_SELECTED) != 0 {
            return Err(RouteFault::Field("scope"));
        }
        if adm.money != MONEY_NONE && adm.money != MONEY_UNIT {
            return Err(RouteFault::Field("money"));
        }
        if adm.callers != CALLERS_SHARED && adm.callers != CALLERS_DISTINCT {
            return Err(RouteFault::Field("callers"));
        }
        let none = adm.scope & SCOPE_NONE != 0;
        let walk = adm.scope & SCOPE_WALK != 0;
        let selected = adm.scope & SCOPE_SELECTED != 0;
        if none && (walk || selected) {
            return Err(RouteFault::ScopeNoneWithOthers);
        }
        if route.auth & (WHO_PUBLIC | WHO_OPTIONAL) != 0 && !(none && adm.money == MONEY_NONE) {
            return Err(RouteFault::OpenCallerScopedOrBilled);
        }
        let listed = walk && !selected && adm.money == MONEY_NONE && has.render;
        if route.flags == ROUTE_CATALOG && !listed {
            return Err(RouteFault::Catalog);
        }
        if selected && !(has.select_resources && has.selected_kinds > 0) {
            return Err(RouteFault::Selected);
        }
        if walk && !(has.upstream && has.walk_kind) {
            return Err(RouteFault::Walk);
        }
        if !walk && has.walk_kind {
            return Err(RouteFault::WalkKindWithoutWalk);
        }
        if adm.money == MONEY_UNIT && route.auth & !WHO_YIELDS_PRINCIPAL != 0 {
            return Err(RouteFault::MoneyWithoutPrincipal);
        }
        if (route.auth & WHO_OPERATOR != 0) != (route.flags == ROUTE_ADMIN) {
            return Err(RouteFault::OperatorAdmin);
        }
        if route.flags == ROUTE_UPGRADE && has.method_get != 0 {
            let allowed = if has.method_get == crate::codes::route::METHOD_GET {
                crate::codes::route::METHOD_GET | crate::codes::route::METHOD_CONNECT
            } else {
                has.method_get
            };
            if route.methods & !allowed != 0 {
                return Err(RouteFault::UpgradeNotGet);
            }
        }
        Ok(())
    }

    /// The WHO_* bits [`check`] judges a class under: only the load rules' view (who may be scoped or
    /// billed, who is an operator), never what core admits (core derives its own admission from the
    /// class, `busbar_ports::plane::route_who_of`). Private: a plugin states a class, never a mask.
    const fn judged_who(class: u32, flags: u32) -> u32 {
        if class == crate::plane::CALLER_ANYONE {
            WHO_OPTIONAL
        } else if class == crate::plane::CALLER_PUBLIC {
            WHO_PUBLIC
        } else if flags & ROUTE_ADMIN != 0 && class == crate::plane::CALLER_HOLDER {
            WHO_OPERATOR
        } else {
            WHO_PRINCIPAL
        }
    }

    /// The load rules of one route as a plugin states it (1.6.0): `route.auth` is 0 and the route's
    /// callers are `caller_class` (CALLER_HOLDER, CALLER_ANYONE, CALLER_SIGNED or CALLER_PUBLIC).
    /// A nonzero `auth` is `Field("auth")`, any other class `Field("caller")`; then [`check`]'s rules
    /// under the class: ANYONE and PUBLIC only on a route that judges no scope and moves no money, a
    /// ROUTE_ADMIN route only for HOLDER (`OperatorAdmin`). The loader, the conformance suite and
    /// [`write_route`] call this one function.
    pub const fn check_caller(
        route: &RouteRec,
        admission: Option<&RouteAdmissionRec>,
        caller_class: u32,
        has: Has,
    ) -> Result<(), RouteFault> {
        if route.auth != 0 {
            return Err(RouteFault::Field("auth"));
        }
        if caller_class < crate::plane::CALLER_HOLDER || caller_class > crate::plane::CALLER_PUBLIC
        {
            return Err(RouteFault::Field("caller"));
        }
        let judged = RouteRec {
            route: route.route,
            methods: route.methods,
            flags: route.flags,
            auth: judged_who(caller_class, route.flags),
        };
        check(&judged, admission, has)
    }

    /// Why [`write_route`] wrote nothing.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum WriteFault {
        /// The route breaks a load rule: the loader would refuse it.
        Rule(RouteFault),
        /// The caller class is not CALLER_HOLDER, CALLER_ANYONE, CALLER_SIGNED or CALLER_PUBLIC.
        Caller,
        /// The describe answer has no room.
        Full,
    }

    /// Writes one plane route in the one legal shape: D_ROUTE (the record with `auth` 0, then `path`),
    /// D_ROUTE_ADMISSION (`admission`, then `walk_kind`) and D_ROUTE_CALLER (`caller_class`). The route is
    /// judged by [`check_caller`] first (whatever `route.auth` holds, the record is written with 0), so a
    /// plane cannot write a route the loader refuses; on a rule or caller fault nothing is written.
    pub fn write_route<W: crate::records::Writer>(
        out: &mut W,
        route: &RouteRec,
        path: &str,
        admission: &RouteAdmissionRec,
        walk_kind: &str,
        caller_class: u32,
        has: Has,
    ) -> Result<(), WriteFault> {
        use crate::plane::{CALLER_HOLDER, CALLER_PUBLIC, RouteCallerRec, tag};
        if !(CALLER_HOLDER..=CALLER_PUBLIC).contains(&caller_class) {
            return Err(WriteFault::Caller);
        }
        check_caller(
            &RouteRec { auth: 0, ..*route },
            Some(admission),
            caller_class,
            Has {
                walk_kind: !walk_kind.is_empty(),
                ..has
            },
        )
        .map_err(WriteFault::Rule)?;
        if path.is_empty() {
            return Err(WriteFault::Rule(RouteFault::Field("path")));
        }
        let declared = RouteRec { auth: 0, ..*route };
        let caller = RouteCallerRec {
            route: route.route,
            class: caller_class,
        };
        let full = |_| WriteFault::Full;
        out.put_pod_tail(tag::D_ROUTE, &declared, path.as_bytes())
            .map_err(full)?;
        out.put_pod_tail(tag::D_ROUTE_ADMISSION, admission, walk_kind.as_bytes())
            .map_err(full)?;
        out.put_pod(tag::D_ROUTE_CALLER, &caller).map_err(full)
    }

    /// Why a route's money-units item (the plane's D_ROUTE_CHARGES) refuses its plugin at load.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum ChargesFault {
        /// The body is shorter than the route id, or a name's length byte runs past the body.
        Body,
        /// The route states no MONEY_UNIT admission: a route that moves no money charges nothing.
        NotMoneyUnit,
        /// A name is empty, not text, or not one of the plane's declared usage classes.
        Undeclared,
        /// A name is stated twice.
        Repeated,
    }

    /// The names of a D_ROUTE_CHARGES body after its route id, in the order the plane wrote them.
    #[derive(Clone, Copy, Debug)]
    pub struct ChargeNames<'a>(&'a [u8]);

    impl<'a> Iterator for ChargeNames<'a> {
        type Item = Result<&'a str, ChargesFault>;

        fn next(&mut self) -> Option<Self::Item> {
            let (&len, rest) = self.0.split_first()?;
            let Some((name, rest)) = rest.split_at_checked(usize::from(len)) else {
                self.0 = &[];
                return Some(Err(ChargesFault::Body));
            };
            self.0 = rest;
            Some(core::str::from_utf8(name).map_err(|_| ChargesFault::Undeclared))
        }
    }

    /// Validates a route's declared money-unit charges: requires `money == Some(MONEY_UNIT)` and distinct declared class names.
    pub fn charges<'a>(
        body: &'a [u8],
        money: Option<u32>,
        declared: &dyn Fn(&str) -> bool,
    ) -> Result<(u32, ChargeNames<'a>), ChargesFault> {
        let (route, tail) = body.split_at_checked(4).ok_or(ChargesFault::Body)?;
        let route = u32::from_le_bytes([route[0], route[1], route[2], route[3]]);
        if money != Some(MONEY_UNIT) {
            return Err(ChargesFault::NotMoneyUnit);
        }
        let names = ChargeNames(tail);
        for (at, name) in names.enumerate() {
            let name = name?;
            if name.is_empty() || !declared(name) {
                return Err(ChargesFault::Undeclared);
            }
            if names.take(at).any(|earlier| earlier == Ok(name)) {
                return Err(ChargesFault::Repeated);
            }
        }
        Ok((route, names))
    }

    /// The body of one route's D_ROUTE_CHARGES item: `route`, then each of `names` as one length
    /// byte and its text. `None`: a name is longer than a length byte can state.
    pub fn charges_body(route: u32, names: &[&str]) -> Option<Vec<u8>> {
        let mut body = Vec::with_capacity(4 + names.iter().map(|n| 1 + n.len()).sum::<usize>());
        body.extend_from_slice(&route.to_le_bytes());
        for name in names {
            body.push(u8::try_from(name.len()).ok()?);
            body.extend_from_slice(name.as_bytes());
        }
        Some(body)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// The classes the charges tests' plane declares.
        fn declared(class: &str) -> bool {
            matches!(class, "input" | "output" | "per_request")
        }

        #[test]
        fn a_route_charges_only_declared_classes_once_and_only_where_money_moves() {
            let body = charges_body(7, &["input", "per_request"]).unwrap();
            let (route, names) = charges(&body, Some(MONEY_UNIT), &declared).unwrap();
            assert_eq!(route, 7);
            assert_eq!(
                names.collect::<Result<Vec<_>, _>>(),
                Ok(vec!["input", "per_request"])
            );
            // A counted unit: the route states the item with no name.
            let none = charges_body(7, &[]).unwrap();
            let (_, names) = charges(&none, Some(MONEY_UNIT), &declared).unwrap();
            assert_eq!(names.count(), 0);
            // Charges on a route that moves no money, or states no admission, refuse the image.
            assert_eq!(
                charges(&body, Some(MONEY_NONE), &declared).err(),
                Some(ChargesFault::NotMoneyUnit)
            );
            assert_eq!(
                charges(&none, None, &declared).err(),
                Some(ChargesFault::NotMoneyUnit)
            );
            // A class the plane never declared, an empty name, a repeat and a short body.
            for (names, fault) in [
                (&["input", "images"][..], ChargesFault::Undeclared),
                (&[""][..], ChargesFault::Undeclared),
                (&["output", "output"][..], ChargesFault::Repeated),
            ] {
                let body = charges_body(7, names).unwrap();
                assert_eq!(
                    charges(&body, Some(MONEY_UNIT), &declared).err(),
                    Some(fault)
                );
            }
            assert_eq!(
                charges(&[7, 0, 0], Some(MONEY_UNIT), &declared).err(),
                Some(ChargesFault::Body)
            );
            assert_eq!(
                charges(&[7, 0, 0, 0, 9, b'i'], Some(MONEY_UNIT), &declared).err(),
                Some(ChargesFault::Body)
            );
        }

        const DATA: RouteRec = RouteRec {
            route: 1,
            methods: 2,
            flags: 0,
            auth: WHO_PRINCIPAL,
        };
        const BILLED: RouteAdmissionRec = RouteAdmissionRec {
            route: 1,
            scope: SCOPE_WALK,
            money: MONEY_UNIT,
            callers: CALLERS_SHARED,
        };
        const PLANE: Has = Has {
            render: true,
            select_resources: false,
            upstream: true,
            selected_kinds: 0,
            walk_kind: true,
            method_get: 1,
        };

        #[test]
        fn a_route_mounts_only_with_its_admission_and_every_field_stated() {
            assert_eq!(check(&DATA, Some(&BILLED), PLANE), Ok(()));
            assert_eq!(check(&DATA, None, PLANE), Err(RouteFault::NoAdmission));
            for (field, adm) in [
                ("scope", RouteAdmissionRec { scope: 0, ..BILLED }),
                ("money", RouteAdmissionRec { money: 0, ..BILLED }),
                (
                    "callers",
                    RouteAdmissionRec {
                        callers: 0,
                        ..BILLED
                    },
                ),
                ("route", RouteAdmissionRec { route: 9, ..BILLED }),
            ] {
                assert_eq!(
                    check(&DATA, Some(&adm), PLANE),
                    Err(RouteFault::Field(field))
                );
            }
            assert_eq!(
                check(&RouteRec { auth: 0, ..DATA }, Some(&BILLED), PLANE),
                Err(RouteFault::Field("auth"))
            );
        }

        /// A catalog route is exactly the walk: one that also judges selected resources is refused.
        #[test]
        fn fix1_a_catalog_route_judges_no_selected_resource() {
            let catalog = RouteRec {
                flags: ROUTE_CATALOG,
                ..DATA
            };
            let free = RouteAdmissionRec {
                money: MONEY_NONE,
                ..BILLED
            };
            let both = RouteAdmissionRec {
                scope: SCOPE_WALK | SCOPE_SELECTED,
                ..free
            };
            let has = Has {
                select_resources: true,
                selected_kinds: 1,
                ..PLANE
            };
            assert_eq!(check(&catalog, Some(&free), has), Ok(()));
            assert_eq!(check(&catalog, Some(&both), has), Err(RouteFault::Catalog));
            assert_eq!(check(&DATA, Some(&both), has), Ok(()));
        }

        #[test]
        fn the_load_rules_refuse_what_they_name() {
            let bare = Has {
                walk_kind: false,
                ..PLANE
            };
            let public = RouteRec {
                auth: WHO_PUBLIC,
                ..DATA
            };
            let open = RouteAdmissionRec {
                scope: SCOPE_NONE,
                money: MONEY_NONE,
                ..BILLED
            };
            assert_eq!(check(&public, Some(&open), bare), Ok(()));
            assert_eq!(
                check(
                    &public,
                    Some(&RouteAdmissionRec {
                        money: MONEY_UNIT,
                        ..open
                    }),
                    bare
                ),
                Err(RouteFault::OpenCallerScopedOrBilled)
            );
            let catalog = RouteRec {
                flags: ROUTE_CATALOG,
                ..DATA
            };
            let free = RouteAdmissionRec {
                money: MONEY_NONE,
                ..BILLED
            };
            assert_eq!(check(&catalog, Some(&free), PLANE), Ok(()));
            assert_eq!(
                check(&catalog, Some(&BILLED), PLANE),
                Err(RouteFault::Catalog)
            );
            assert_eq!(
                check(
                    &DATA,
                    Some(&RouteAdmissionRec {
                        scope: SCOPE_SELECTED,
                        ..BILLED
                    }),
                    bare
                ),
                Err(RouteFault::Selected)
            );
            assert_eq!(check(&DATA, Some(&BILLED), bare), Err(RouteFault::Walk));
            assert_eq!(
                check(
                    &RouteRec {
                        auth: WHO_PRINCIPAL | WHO_SIGNED_INGRESS,
                        ..DATA
                    },
                    Some(&BILLED),
                    PLANE
                ),
                Err(RouteFault::MoneyWithoutPrincipal)
            );
            assert_eq!(
                check(
                    &RouteRec {
                        auth: WHO_OPERATOR,
                        ..DATA
                    },
                    Some(&free),
                    PLANE
                ),
                Err(RouteFault::OperatorAdmin)
            );
            assert_eq!(
                check(
                    &RouteRec {
                        flags: ROUTE_UPGRADE,
                        ..DATA
                    },
                    Some(&free),
                    PLANE
                ),
                Err(RouteFault::UpgradeNotGet)
            );
            assert_eq!(
                check(
                    &RouteRec {
                        flags: ROUTE_LINE | ROUTE_ADMIN,
                        ..DATA
                    },
                    Some(&free),
                    PLANE
                ),
                Err(RouteFault::ClassNotAlone)
            );
        }
    }
}
