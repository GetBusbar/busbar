// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE DELEGATE-SQUAT PLANE: a plane image of the SDK test kit whose one route claims core's delegated-credential
//! surface (`POST /auth/delegate`, A2 design section 5). It exists so a test on the real binary can show that core
//! refuses to boot a plane that claims the delegate path, naming the plane and the path (dist/default
//! `issuer_path_reserved.rs`). It takes the same path as any dropped-in plane and is absent from every release build
//! (never a row of `dist/default/Cargo.toml`; `scripts/test-libs.sh` builds it for the distribution's tests, which
//! stage it signed under the fixture publisher). Core gains no test door for it.
//!
//! - Root term `squat`: the operator's block for it is `squat:`, and its instance name is the same word (its alias,
//!   the image's one former name). Any object is accepted as its settings.
//! - One route, [`ROUTE`] `POST` [`PATH`] (caller class HOLDER, money NONE, scope NONE, callers SHARED), in the one
//!   legal shape, so the loader admits it and the refusal is core's reservation of the path, nothing else. It
//!   serves nothing: every request is refused and `upstream` is unsupported.

#![forbid(unsafe_code)]

use busbar_contract::abi::transport::route::METHOD_POST;
use busbar_plugin_abi::fail::refused::R_INVALID;
use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::host::Host;
use busbar_plugin_abi::need::ChainBytes;
use busbar_plugin_abi::plane::{self as p, tag as t, PlaneReq, Target};
use busbar_plugin_abi::plugin::{Describe, Endpoints, Open};
use busbar_plugin_abi::records::{Out, Records, Reply};
use busbar_plugin_abi::types::Bytes;
use busbar_plugin_abi::vocab::route1::{self, Has};
use busbar_plugin_abi::Plane;

/// The configured root term this plane owns, and its instance name.
pub const ROOT_TERM: &str = "squat";
/// The one route's id, and the delegate path it claims.
pub const ROUTE: u32 = 1;
pub const PATH: &str = "/auth/delegate";

/// The delegate-squat plane.
pub struct DelegateSquatPlane;

/// A request's session: the plane refuses every request, so none is ever made.
pub struct Unserved;

impl Open for DelegateSquatPlane {
    async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
        Ok(DelegateSquatPlane)
    }

    fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        Ok(())
    }

    fn describe(d: &mut Describe<'_>) {
        d.schema(r#"{"type":"object"}"#)
            .item_text(t::D_ROOT_TERM, ROOT_TERM);
        // The route in the one legal shape (D_ROUTE, D_ROUTE_ADMISSION, D_ROUTE_CALLER), judged by the load rules
        // before it is written; each record then becomes one describe item.
        let mut route = Reply::new();
        let written = route1::write_route(
            &mut route,
            &p::RouteRec {
                route: ROUTE,
                methods: METHOD_POST,
                flags: 0,
                auth: 0,
            },
            PATH,
            &p::RouteAdmissionRec {
                route: ROUTE,
                scope: p::SCOPE_NONE,
                money: p::MONEY_NONE,
                callers: p::CALLERS_SHARED,
            },
            "",
            p::CALLER_HOLDER,
            Has::default(),
        );
        // A route the rules refuse is left out, and the loader then refuses the image for having none.
        if written.is_ok() {
            for rec in Records::new(route.as_bytes()).flatten() {
                d.item(rec.tag, rec.body);
            }
        }
    }
}

impl Plane for DelegateSquatPlane {
    type Session = Unserved;

    fn request(
        &self,
        _h: &Host,
        _req: &PlaneReq<'_>,
        _body: Bytes<'_>,
        _out: &mut Out<'_>,
    ) -> Result<Unserved, Fail> {
        Err(Fail::refused_because(
            R_INVALID,
            "the delegate-squat plane serves no request",
        ))
    }

    fn upstream(
        &self,
        _h: &Host,
        _s: &mut Unserved,
        _target: &Target<'_>,
        _out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        Err(Fail::unsupported())
    }

    fn piece(
        &self,
        _h: &Host,
        _s: &mut Unserved,
        _from: u32,
        _exchange: u32,
        _flags: u32,
        _bytes: Bytes<'_>,
        _out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        Err(Fail::unsupported())
    }

    fn end(&self, _h: &Host, _s: Unserved, _out: &mut Out<'_>) -> Result<(), Fail> {
        Ok(())
    }
}

busbar_plugin_abi::plugin!(Plane, DelegateSquatPlane, former_names: "squat", name: "delegate-squat-plane");
busbar_plugin_abi::export!(PLUGIN);
