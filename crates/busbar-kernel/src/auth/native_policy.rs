// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The existing data and operator authorization decisions at the native auth boundary.
//! Policy is complete before verification, and is checked before a replay claim is consumed.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use busbar_plugin_abi::fail::refused::R_POLICY;
use busbar_ports::auth::{AuthIn, Identity};

use super::chain_run::IdentityPolicy;
use super::{AdminAuthChain, ChainVerdict, Principal};

pub(crate) enum Surface {
    Data,
    Operator {
        chain: Arc<AdminAuthChain>,
        principal: Box<str>,
        cap: Option<busbar_contract::authz::Scope>,
    },
}

/// One configured provider, runtime reservation and serving generation. The native identity's
/// groups feed the same binding table as the existing ingress; no claim grants authority itself.
///
/// Built once per chain build, off the request path (`off_path::auth::chain`, `data` and
/// `operator`).
pub struct BindingsPolicy {
    pub(crate) instance: u64,
    /// The configured provider name, made shared once at build: a verdict under it copies nothing.
    pub(crate) provider: busbar_contract::kept::Text,
    pub(crate) epoch: u64,
    pub(crate) current_epoch: Arc<AtomicU64>,
    pub(crate) bindings: crate::config::RoleBindings,
    pub(crate) surface: Surface,
}

impl BindingsPolicy {
    fn verdict(&self, identity: &Identity) -> ChainVerdict {
        ChainVerdict::Identified {
            module: self.provider.clone(),
            principal: Principal {
                id: identity.subject().to_owned(),
                name: None,
                roles: identity.groups().map(str::to_owned).collect(),
                ttl_secs: identity.cache_s().map(u64::from),
            },
            resolved: None,
            signed_authority: None,
        }
    }
}

impl IdentityPolicy for BindingsPolicy {
    fn epoch(&self) -> u64 {
        self.epoch
    }

    fn authorize(&self, instance: u64, identity: &Identity, req: &AuthIn<'_>) -> Result<(), u32> {
        if instance != self.instance
            || self.current_epoch.load(Ordering::Acquire) != self.epoch
            || identity.subject().is_empty()
            || identity
                .expires_at_s()
                .is_some_and(|until| req.now_s >= until)
        {
            return Err(R_POLICY);
        }
        let verdict = self.verdict(identity);
        let admitted = match &self.surface {
            Surface::Data => super::resolve_identity_from_bindings(&self.bindings, verdict).is_ok(),
            Surface::Operator {
                chain,
                principal,
                cap,
            } => {
                let door = super::admin_door_from_bindings(
                    &self.bindings,
                    &chain.operator,
                    principal,
                    verdict,
                    *cap,
                    crate::admin::seam::admin_verb_rung,
                );
                super::admin_door_admits(&door, req.method, req.path)
            }
        };
        admitted.then_some(()).ok_or(R_POLICY)
    }
}

/// The immutable policies of an effective chain. Each policy is bound to one reserved instance;
/// an instance outside this chain can never borrow another provider's bindings.
pub struct ChainPolicy {
    epoch: u64,
    policies: Vec<BindingsPolicy>,
}

impl ChainPolicy {
    pub fn new(epoch: u64, policies: Vec<BindingsPolicy>) -> Self {
        Self { epoch, policies }
    }
}

impl IdentityPolicy for ChainPolicy {
    fn epoch(&self) -> u64 {
        self.epoch
    }

    fn authorize(&self, instance: u64, identity: &Identity, req: &AuthIn<'_>) -> Result<(), u32> {
        self.policies
            .iter()
            .find(|policy| policy.instance == instance && policy.epoch == self.epoch)
            .ok_or(R_POLICY)?
            .authorize(instance, identity, req)
    }
}

#[cfg(test)]
#[path = "tests/native_policy_tests.rs"]
mod tests;
