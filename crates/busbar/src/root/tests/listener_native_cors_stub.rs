// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The rig's CORS responder (A4 design 6): a scripted auth image that only answers, the first
//! member of `listener_native_auth`'s data chain `[cors-stub, keys]`.

use std::sync::Arc;

use busbar_plugin_abi::host_side::caller::BoxFut;
use busbar_ports::{CallCx, PortError};

use busbar_kernel::plane_driver::port_intents::Namespace;

use super::refused;

/// The origin the rig's CORS responder allows, and the name of that responder in the data chain.
pub(super) const APP_ORIGIN: &str = "https://app.example";
pub(super) const CORS_STUB: &str = "cors-stub";

/// A4 design 6: a scripted responder image (D_RESPONDER = OPTIONS), the first member of the rig's data
/// chain `[cors-stub, keys]`. It answers as `busbar-auth-cors` is specified to: no `Origin`, or one it does
/// not allow, is NOT_MINE; the allowed origin is echoed exactly with `vary: origin`; a preflight
/// (OPTIONS with `access-control-request-method`) from it is answered `RSP_STATUS 204`. It never
/// identifies and reads no credential, so every other case of this file sees today's answers.
struct CorsStub;

impl busbar_ports::auth::AuthPort for CorsStub {
    fn facts(&self) -> u64 {
        0
    }
    fn cred_headers(&self) -> &[Box<str>] {
        &[]
    }
    fn issued_kind(&self) -> Option<&str> {
        None
    }
    fn responder(&self) -> Option<u32> {
        Some(busbar_contract::route::method_bit("OPTIONS"))
    }
    fn verify<'a>(
        &'a self,
        _: CallCx,
        req: &busbar_ports::auth::AuthIn<'_>,
        _: Option<&[u8]>,
    ) -> busbar_ports::auth::Verify<'a> {
        use busbar_plugin_abi::auth::tag;
        use busbar_plugin_abi::records::{Records, Reply, U32Rec, Writer};
        use busbar_ports::auth::{decode_respond_ok, Verify, VerifyAnswer};
        let field = |name: &str| {
            req.headers
                .iter()
                .find(|pair| pair.name.get().eq_ignore_ascii_case(name))
                .map(|pair| pair.value.get())
        };
        if field("origin") != Some(APP_ORIGIN.as_bytes()) {
            return Verify::Done(Ok(VerifyAnswer::NotMine));
        }
        let preflight = req.method == "OPTIONS" && field("access-control-request-method").is_some();
        let mut w = Reply::new();
        let written = w
            .put_pair(
                tag::RSP_FIELD,
                "access-control-allow-origin",
                APP_ORIGIN.as_bytes(),
            )
            .and_then(|()| {
                if preflight {
                    w.put_pair(
                        tag::RSP_FIELD,
                        "access-control-allow-methods",
                        b"GET, POST, DELETE",
                    )?;
                    w.put_pair(
                        tag::RSP_FIELD,
                        "vary",
                        b"origin, access-control-request-method",
                    )?;
                    w.put_pod(tag::RSP_STATUS, &U32Rec { value: 204, _r: 0 })
                } else {
                    w.put_pair(tag::RSP_FIELD, "vary", b"origin")
                }
            });
        let status_allowed = busbar_contract::route::method_bit(req.method)
            & busbar_contract::route::method_bit("OPTIONS")
            != 0;
        Verify::Done(Ok(
            match written
                .ok()
                .and_then(|()| decode_respond_ok(Records::new(w.as_bytes()), status_allowed).ok())
            {
                Some(responded) => VerifyAnswer::Responded(responded),
                None => VerifyAnswer::NotMine,
            },
        ))
    }
    fn login<'a>(
        &'a self,
        _: CallCx,
        _: busbar_ports::auth::LoginIn<'a>,
    ) -> BoxFut<'a, Result<busbar_ports::auth::LoginAnswer, PortError>> {
        Box::pin(async { Err(refused()) })
    }
    fn outbound<'a>(
        &'a self,
        _: CallCx,
        _: &'a busbar_ports::auth::UpstreamIn<'a>,
    ) -> BoxFut<'a, Result<busbar_ports::auth::OutboundAnswer, PortError>> {
        Box::pin(async { Err(refused()) })
    }
    fn refresh<'a>(&'a self, _: CallCx) -> BoxFut<'a, Result<Option<u32>, PortError>> {
        Box::pin(async { Ok(None) })
    }
    fn serve<'a>(
        &'a self,
        _: CallCx,
        _: &'a busbar_ports::auth::ServeIn<'a>,
    ) -> BoxFut<'a, Result<busbar_ports::auth::ServeOut, PortError>> {
        Box::pin(async { Err(refused()) })
    }
}

/// The rig's opened responder instance, as the auth loader opens one for `identity-providers.cors-stub`.
pub(super) fn cors_stub() -> busbar_kernel::auth::native_chain::OpenedAuth {
    busbar_kernel::auth::native_chain::OpenedAuth {
        who: Namespace {
            plugin: "cors-stub".into(),
            name: CORS_STUB.into(),
            instance: 41,
            slot: 4,
        },
        port: Arc::new(CorsStub),
        methods: busbar_plugin_abi::auth::M_VERIFY,
        out_of_process: false,
        limits: busbar_plugin_abi::host_side::caller::InstanceLimits::default(),
    }
}
