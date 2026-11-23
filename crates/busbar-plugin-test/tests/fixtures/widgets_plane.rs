// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE WIDGETS PLANE (GENERIC-UNITS f): a plane image of the SDK test kit that ledgers two made-up units, so a
//! test proves a unit core has never heard of is priced, limited and budgeted under its own name. It takes the same
//! path as any dropped-in plane and is absent from every release build (never a row of `dist/default/Cargo.toml`;
//! `scripts/test-libs.sh` builds it, `test_widgets_plane`, and a distribution test stages it signed under the
//! fixture publisher). In-process, a test includes this file with `#[path]` and admits [`PLUGIN`] through the
//! facade's `Harness`. Core gains no test door for it.
//!
//! - Root term and walk kind [`ROOT_TERM`]: the operator's block is `widgetry:`, its far ends under
//!   `widgetry.members.<name>` (D_UPSTREAM_PATH) and its groups under `widgetry.groups.<name>` (D_GROUP_PATH); a
//!   key reaches the group [`GROUP`] with `allowed_widgetry: [assembly]`.
//! - Two usage classes, both UNIT_COUNT: [`WIDGETS`] (expected 1 per request when no EXPECT is stated) and
//!   [`GADGETS`] (no default expectation: settle-only). No legacy name: the describe states no D_LEGACY_CLASS.
//! - One route, [`ROUTE`] `POST` [`PATH`]: caller class HOLDER, money UNIT, scope WALK (kind [`ROOT_TERM`]),
//!   callers SHARED, charging both classes (D_ROUTE_CHARGES).
//! - `request`: N is the decimal value of the request header [`COUNT_HEADER`] (absent or not a number: refused
//!   R_INVALID). The answer is FORWARD to [`GROUP`] with EXPECT [`WIDGETS`] = N.
//! - `upstream`: `POST` [`PATH`] on the HTTP carrier with no credential, [`COUNT_HEADER`]: N, the client's body.
//! - The far end's 2xx head becomes the client's head (status as given), its body the client's body, and at its
//!   end the plane states USAGE [`WIDGETS`] = N (reported) before END. A 5xx head asks core to retry
//!   (ATTEMPT RETRY, server class); any other status reaches the client with no usage.
//!
//! The sum [`WIDGET_POINTS`] = [`WIDGETS`] + [`GADGETS`] is not stated by the image: the interface has no sum item
//! yet. A test process installs it with `sums::install_widget_points` (test builds only); the image states it
//! once the describe item is live, and the helper goes.

#![forbid(unsafe_code)]

use busbar_contract::abi::transport::route::METHOD_POST;
use busbar_plugin_abi::fail::refused::R_INVALID;
use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::host::Host;
use busbar_plugin_abi::need::ChainBytes;
use busbar_plugin_abi::plane::{self as p, tag as t, PlaneReq, Target};
use busbar_plugin_abi::plugin::{Describe, Endpoints, Open};
use busbar_plugin_abi::records::{tag as head, Out, Records, Reply, U32Rec, Writer};
use busbar_plugin_abi::types::Bytes;
use busbar_plugin_abi::vocab::route1::{self, Has};
use busbar_plugin_abi::Plane;

/// The configured root term this plane owns, the walk kind its route is judged under, and the instance name a
/// test opens it as (an operator's block `widgetry:` names the instance by the same word).
pub const ROOT_TERM: &str = "widgetry";
/// The instance name the sum helper declares the sum for: the root term, as a booted node names the instance.
pub const INSTANCE: &str = ROOT_TERM;
/// The group of far ends every request names (W_MEMBER).
pub const GROUP: &str = "assembly";
/// The one route's id and path; the far end is sent the same path.
pub const ROUTE: u32 = 1;
pub const PATH: &str = "/widgets";
/// The request header whose decimal value is the request's count of [`WIDGETS`].
pub const COUNT_HEADER: &str = "x-widgets";
/// The two usage classes.
pub const WIDGETS: &str = "widgets";
pub const GADGETS: &str = "gadgets";
/// The sum of both classes a test installs (`sums::install_widget_points`).
pub const WIDGET_POINTS: &str = "widget_points";
/// The amount of [`WIDGETS`] one request is expected to use when the plane states no EXPECT.
pub const WIDGETS_EXPECTED: f64 = 1.0;
/// The status of a far-end head that asks core for another attempt.
const SERVER_ERROR: core::ops::RangeInclusive<u32> = 500..=599;
/// A successful far-end head.
const SUCCESS: core::ops::RangeInclusive<u32> = 200..=299;

/// The widgets plane.
pub struct WidgetsPlane;

/// One request: its count of widgets, its body for the far end, and how the far end answered.
pub struct Order {
    widgets: u64,
    body: Vec<u8>,
    /// The client response has begun (RESPOND written).
    responded: bool,
    /// The far end answered 2xx: its end reports the usage.
    succeeded: bool,
}

/// The decimal count the request header states.
fn requested_widgets(req: &PlaneReq<'_>) -> Result<u64, Fail> {
    let refused = || Fail::refused_because(R_INVALID, "x-widgets states no decimal count");
    let value = req
        .headers
        .get()
        .iter()
        .find(|pair| pair.name.get().eq_ignore_ascii_case(COUNT_HEADER))
        .map(|pair| pair.value.get())
        .ok_or_else(refused)?;
    std::str::from_utf8(value)
        .ok()
        .filter(|text| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|text| text.parse::<u64>().ok())
        .ok_or_else(refused)
}

/// One whole count of `class`, as a USAGE or EXPECT body states it.
fn count_of(
    class: &str,
    amount: u64,
    source: u32,
    tag: u16,
    out: &mut Out<'_>,
) -> Result<(), Fail> {
    out.put_pod_tail(
        tag,
        &p::UsageRec {
            amount,
            scale: 0,
            source,
        },
        class.as_bytes(),
    )?;
    Ok(())
}

/// The status of a far-end head piece.
fn head_status(bytes: &[u8]) -> Result<u32, Fail> {
    Records::new(bytes)
        .flatten()
        .find(|rec| rec.tag == head::H_STATUS)
        .and_then(|rec| rec.pod::<U32Rec>().ok())
        .map(|status| status.value)
        .ok_or_else(|| Fail::refused_because(R_INVALID, "the far end's head states no status"))
}

impl Open for WidgetsPlane {
    async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
        Ok(WidgetsPlane)
    }

    fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        Ok(())
    }

    fn describe(d: &mut Describe<'_>) {
        d.schema(r#"{"type":"object"}"#)
            .item_text(t::D_ROOT_TERM, ROOT_TERM)
            .upstream_path("/members/*")
            .item_text(t::D_GROUP_PATH, "/groups/*");
        let mut items = Reply::new();
        // The two classes (D_USAGE_CLASS): counts, widgets expected once per request, gadgets settle-only.
        let classes = [(WIDGETS, WIDGETS_EXPECTED), (GADGETS, f64::NAN)];
        let declared = classes.iter().try_for_each(|(class, expected_units)| {
            let rec = p::UsageClassRec {
                unit: p::UNIT_COUNT,
                _r: 0,
                expected_units: *expected_units,
            };
            items.put_pod_tail(t::D_USAGE_CLASS, &rec, class.as_bytes())
        });
        // The route in the one legal shape (D_ROUTE, D_ROUTE_ADMISSION, D_ROUTE_CALLER), judged by the load rules
        // before it is written, then the classes it charges (D_ROUTE_CHARGES).
        let written = route1::write_route(
            &mut items,
            &p::RouteRec {
                route: ROUTE,
                methods: METHOD_POST,
                flags: 0,
                auth: 0,
            },
            PATH,
            &p::RouteAdmissionRec {
                route: ROUTE,
                scope: p::SCOPE_WALK,
                money: p::MONEY_UNIT,
                callers: p::CALLERS_SHARED,
            },
            ROOT_TERM,
            p::CALLER_HOLDER,
            Has {
                upstream: true,
                ..Has::default()
            },
        );
        let charged = route1::charges_body(ROUTE, &[WIDGETS, GADGETS])
            .map(|body| items.put(t::D_ROUTE_CHARGES, &body).is_ok());
        // A describe that did not encode whole is left without its route, and the loader then refuses the image.
        if declared.is_ok() && written.is_ok() && charged == Some(true) {
            for rec in Records::new(items.as_bytes()).flatten() {
                d.item(rec.tag, rec.body);
            }
        }
    }
}

impl Plane for WidgetsPlane {
    type Session = Order;

    fn request(
        &self,
        _h: &Host,
        req: &PlaneReq<'_>,
        body: Bytes<'_>,
        out: &mut Out<'_>,
    ) -> Result<Order, Fail> {
        if req.route != ROUTE {
            return Err(Fail::refused_because(R_INVALID, "no such route"));
        }
        let widgets = requested_widgets(req)?;
        out.put_pod(t::FORWARD, &p::Forward { flags: 0, _r: 0 })?;
        out.put_fact_text(p::W_MEMBER, GROUP)?;
        count_of(WIDGETS, widgets, p::SRC_ESTIMATED, t::EXPECT, out)?;
        Ok(Order {
            widgets,
            body: body.get().to_vec(),
            responded: false,
            succeeded: false,
        })
    }

    fn upstream(
        &self,
        _h: &Host,
        s: &mut Order,
        _target: &Target<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        s.responded = false;
        s.succeeded = false;
        out.put_pod(
            t::UP_CARRIER,
            &p::UpCarrier {
                carrier: busbar_ports::plane::core_carrier::HTTP,
                outbound: p::OUTBOUND_NONE,
            },
        )?;
        out.put_text(head::H_METHOD, "POST")?;
        out.put_text(head::H_PATH, PATH)?;
        out.put_pair(head::PAIR, COUNT_HEADER, s.widgets.to_string().as_bytes())?;
        out.put(t::UP_BODY, &s.body)?;
        Ok(())
    }

    fn piece(
        &self,
        _h: &Host,
        s: &mut Order,
        from: u32,
        exchange: u32,
        flags: u32,
        bytes: Bytes<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if from != p::FROM_UPSTREAM || exchange != 0 {
            return Ok(());
        }
        if flags & p::P_HEAD != 0 {
            let status = head_status(bytes.get())?;
            if SERVER_ERROR.contains(&status) {
                out.put_pod(
                    t::ATTEMPT,
                    &p::AttemptRec {
                        verdict: p::ATT_RETRY,
                        class: p::FC_SERVER,
                        retry_after_s: 0,
                    },
                )?;
                return Ok(());
            }
            out.put_pod(t::RESPOND, &p::Respond { status, flags: 0 })?;
            s.responded = true;
            s.succeeded = SUCCESS.contains(&status);
        }
        if !s.responded {
            return Ok(());
        }
        if flags & p::P_BODY != 0 && !bytes.get().is_empty() {
            out.put(t::BODY, bytes.get())?;
        }
        if flags & p::P_END != 0 {
            if s.succeeded {
                count_of(WIDGETS, s.widgets, p::SRC_REPORTED, t::USAGE, out)?;
            }
            out.put(t::END, b"")?;
        }
        Ok(())
    }

    fn end(&self, _h: &Host, _s: Order, _out: &mut Out<'_>) -> Result<(), Fail> {
        Ok(())
    }
}

busbar_plugin_abi::plugin!(Plane, WidgetsPlane, name: "widgets-plane");
busbar_plugin_abi::export!(PLUGIN);

/// The sum the image cannot state yet, for a test process (never built into the image).
#[cfg(test)]
pub mod sums {
    use busbar_kernel::governance::units::{install_unit_sums, SumFault, UnitSum};

    use super::{GADGETS, INSTANCE, WIDGETS, WIDGET_POINTS};

    /// Install [`WIDGET_POINTS`] = [`WIDGETS`] + [`GADGETS`] as the sum of the plane instance [`INSTANCE`], in this
    /// process's list of units. Installing it again is a no-op.
    pub fn install_widget_points() -> Result<(), SumFault> {
        install_unit_sums(vec![UnitSum {
            name: WIDGET_POINTS.into(),
            plane: INSTANCE.into(),
            fallback: false,
            classes: Box::new([WIDGETS.into(), GADGETS.into()]),
        }])
    }
}
