// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Credential intents run after monetary admission. Only the original physical binding
//! carries the verified bearer and accepted socket. An instance cannot supply either one.

use busbar_plugin_abi::need::{credential, need_status as status};
use busbar_plugin_abi::records::Reply;
use busbar_ports::codec::plane::credential_answer;
use busbar_ports::plane::PlanePort;

use super::port_intents::{Intent, Lent};
use crate::auth::native_data::NativeDataPending;
use crate::governance::delegate_mint::{CallerOrigin, DelegateRequest, MintCaller, MintRefusal};
use crate::governance::delegate_revoke::RevokeRefusal;
use crate::governance::delegate_token::MintedDelegate;

pub(super) struct BoundCredential<'a> {
    pub data: &'a NativeDataPending,
    pub port: &'a dyn PlanePort,
}

impl BoundCredential<'_> {
    fn declares(&self, kind: &str) -> bool {
        self.port.checked_kinds().iter().any(|k| k.as_ref() == kind)
            || self.port.routes().iter().any(|route| {
                route.resource_kinds.iter().any(|k| k.as_ref() == kind)
                    || self
                        .port
                        .route_admission(route.route)
                        .is_some_and(|(_, _, _, walk)| !walk.is_empty() && walk == kind)
            })
    }

    async fn perform(&self, flags: u32, argument: &[u8]) -> Result<Option<MintedDelegate>, u32> {
        let core = self.data.credential_key().ok_or(status::DENIED)?;
        let instance = self.data.context().instance();
        let app = self.data.binding().handle().load();
        let policy = &app.mint_policy;
        if !policy
            .delegated
            .as_ref()
            .is_some_and(|d| d.instances.contains(instance))
        {
            return Err(status::DENIED);
        }
        let gov = app.governance.as_deref().ok_or(status::UNAVAILABLE)?;
        let material = gov.signing_material().ok_or(status::UNAVAILABLE)?;
        let keyset = material.delegates().ok_or(status::UNAVAILABLE)?;
        let now = crate::store::now();
        let current = core.standing_in(&app, now).map_err(|_| status::DENIED)?;
        let authority = core.authority();
        match flags {
            credential::MINT => {
                let request: DelegateRequest =
                    busbar_contract::json::parse(argument).map_err(|_| status::INVALID)?;
                if current.as_ref() != authority.original_key().as_ref()
                    || !request.scopes.keys().all(|kind| self.declares(kind))
                {
                    return Err(status::DENIED);
                }
                #[cfg_attr(
                    not(test),
                    expect(
                        clippy::disallowed_macros,
                        reason = "once per delegate mint the plane asks for, sized by the configured instance name"
                    )
                )]
                #[cfg_attr(
                    not(test),
                    expect(
                        clippy::disallowed_methods,
                        reason = "once per delegate mint the plane asks for, sized by the configured instance name"
                    )
                )]
                let via = format!("plugin:{instance}");
                // Only core-signed bbk_/bbd_ bearers produce CoreKey. A proven sender-constraint
                // presentation is an issuer identity and never reaches this point.
                let caller = MintCaller {
                    authority: Some(authority),
                    origin: CallerOrigin::Direct,
                    sender_constrained: false,
                    via: Some(&via),
                };
                gov.mint_delegate(keyset, policy, &caller, &request, now)
                    .map(Some)
                    .map_err(|why| match why {
                        MintRefusal::TooLarge
                        | MintRefusal::RateLimited
                        | MintRefusal::RateTableFull => status::LIMIT,
                        MintRefusal::RandomUnavailable => status::UNAVAILABLE,
                        _ => status::DENIED,
                    })
            }
            credential::REVOKE => {
                let id = std::str::from_utf8(argument).map_err(|_| status::INVALID)?;
                gov.revoke_delegate(keyset, policy, authority, id, now)
                    .await
                    .map(|()| None)
                    .map_err(|why| match why {
                        RevokeRefusal::NotFound => status::ABSENT,
                        RevokeRefusal::ForeignAuthority => status::DENIED,
                        RevokeRefusal::RateLimited => status::LIMIT,
                        RevokeRefusal::Store(_) => status::UNAVAILABLE,
                    })
            }
            _ => Err(status::INVALID),
        }
    }
}

pub(super) async fn answers(
    bound: Option<&BoundCredential<'_>>,
    intents: &[Intent],
    lent: &Lent,
) -> Option<Reply> {
    let mut reply = None;
    for intent in intents {
        let Intent::Credential {
            check,
            flags,
            argument,
        } = intent
        else {
            continue;
        };
        let result = match bound {
            Some(bound) => bound.perform(*flags, lent.bytes(*argument)).await,
            None => Err(status::DENIED),
        };
        let reply = reply.get_or_insert_with(Reply::new);
        let written = match result {
            Ok(Some(minted)) => {
                let written = credential_answer(
                    reply,
                    *check,
                    status::OK,
                    minted.exp,
                    Some((minted.id.as_str(), minted.token.as_str())),
                );
                // The token is wiped as it drops (`SecureString`), the moment its answer is written.
                drop(minted);
                written
            }
            Ok(None) => credential_answer(reply, *check, status::OK, 0, None),
            Err(status) => credential_answer(reply, *check, status, 0, None),
        };
        debug_assert!(written.is_ok(), "credential answers fit a Reply");
    }
    reply
}
