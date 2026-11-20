// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE RECORDING PLANE: a plane image of the SDK test kit that writes down exactly the settings core hands it,
//! so a test on the real binary can read what a plane was given (OWED-095 F:154: a credential reaches a plane as
//! its reference, never its bytes). It takes the same path as any dropped-in plane and is absent from every
//! release build (never a row of `dist/default/Cargo.toml`; `scripts/test-libs.sh` builds it for the
//! distribution's tests, which stage it signed under the fixture publisher). Core gains no test door for it.
//!
//! - Root term `recording`: the operator's block for it is `recording:`, and its instance name is the same word
//!   (its alias, the image's one former name).
//! - Every `open` (the boot's, and every reload's: `open` runs on every load path) appends the settings bytes it
//!   was handed, unchanged, as one line to `<capture_to>/<phase>.open`. `capture_to` (an existing directory) and
//!   `phase` (a lower-case word) are its own settings; `check` refuses settings that state neither.
//! - It declares two secret positions, [`VAULT_TOKEN`] and [`VAULT_API_KEY`] (D_SECRET_PATH: core binds each to
//!   an opaque handle), and one reference-capable plain position, [`DECLARED_REF`] (D_REF_PATH: core resolves a
//!   reference there to its plain value). Nothing else in its block is a declared position.
//! - One route, [`ROUTE`] `POST` [`PATH`] (caller class HOLDER, money NONE, scope NONE, callers SHARED), which it
//!   refuses: the image records, it serves nothing. It never forwards: `upstream` is unsupported.

#![forbid(unsafe_code)]

use std::io::Write as _;
use std::path::PathBuf;

use busbar_contract::abi::transport::route::METHOD_POST;
use busbar_contract::json::JsonValueTrait as _;
use busbar_plugin_abi::fail::refused::{R_CONFIG, R_INVALID};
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
pub const ROOT_TERM: &str = "recording";
/// The one route's id and path.
pub const ROUTE: u32 = 1;
pub const PATH: &str = "/recording";
/// The settings naming where each open is recorded.
pub const CAPTURE_TO: &str = "/capture_to";
pub const PHASE: &str = "/phase";
/// The declared secret positions (D_SECRET_PATH).
pub const VAULT_TOKEN: &str = "/vault/token";
pub const VAULT_API_KEY: &str = "/vault/api_key";
/// The declared reference-capable plain position (D_REF_PATH).
pub const DECLARED_REF: &str = "/declared_ref";
/// The record file of one phase: `<phase>` followed by this.
pub const OPEN_SUFFIX: &str = ".open";

/// The recording plane.
pub struct RecordingPlane;

/// A request's session: the plane refuses every request, so none is ever made.
pub struct Unserved;

/// Where one open is recorded: `<capture_to>/<phase>.open`.
fn record_file(config: &[u8]) -> Result<PathBuf, Fail> {
    let refused = |why: &'static str| Fail::refused_because(R_CONFIG, why);
    let doc = busbar_contract::json::parse_value(config)
        .map_err(|_| refused("the settings are not one JSON document"))?;
    let text = |pointer: &str| {
        busbar_contract::json::pointer(&doc, pointer)
            .and_then(|value| value.as_str())
            .map(str::to_owned)
    };
    let dir = text(CAPTURE_TO)
        .filter(|dir| !dir.is_empty())
        .ok_or_else(|| refused("`capture_to` names no directory"))?;
    let phase = text(PHASE)
        .filter(|phase| {
            !phase.is_empty()
                && phase
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
        })
        .ok_or_else(|| refused("`phase` is not a lower-case word"))?;
    Ok(PathBuf::from(dir).join(format!("{phase}{OPEN_SUFFIX}")))
}

/// Append the handed bytes, unchanged, as one line of the phase's record (compact JSON holds no newline).
fn record(config: &[u8]) -> Result<(), Fail> {
    let file = record_file(config)?;
    let mut line = Vec::with_capacity(config.len() + 1);
    line.extend_from_slice(config);
    line.push(b'\n');
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&file)
        .and_then(|mut out| out.write_all(&line))
        .map_err(|_| Fail::refused_because(R_CONFIG, "the open could not be recorded"))
}

impl Open for RecordingPlane {
    async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        record(&config.to_vec())?;
        Ok(RecordingPlane)
    }

    fn check(_h: &Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        record_file(config).map(|_| ())
    }

    fn describe(d: &mut Describe<'_>) {
        d.schema(r#"{"type":"object"}"#)
            .secret_path(VAULT_TOKEN)
            .secret_path(VAULT_API_KEY)
            .ref_path(DECLARED_REF)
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

impl Plane for RecordingPlane {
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
            "the recording plane serves no request",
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

busbar_plugin_abi::plugin!(Plane, RecordingPlane, former_names: "recording", name: "recording-plane");
busbar_plugin_abi::export!(PLUGIN);
