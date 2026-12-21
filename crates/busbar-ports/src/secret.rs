// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Host-side secret port and `SugarDecl` descriptor.

use std::sync::Arc;

use busbar_contract::secure::SecureVec;
use busbar_plugin_sdk::host_side::caller::BoxFut;

use crate::{CallCx, PortError};

pub struct SecretAnswer {
    pub value: SecureVec,
    pub lease_s: Option<u64>,
}

pub trait SecretPort: Send + Sync + 'static {
    fn resolve<'a>(
        &'a self,
        cx: CallCx,
        reference: &'a [u8],
    ) -> BoxFut<'a, Result<SecretAnswer, PortError>>;
}

/// Core-internal `D_SUGAR` entry tagged with its declaring plugin's verified identity.
#[derive(Clone)]
pub struct SugarDecl {
    pub identity: Arc<str>,
    pub role: u32,
    pub alias: bool,
    pub word: Box<str>,
    pub key: Box<str>,
    pub shown: Box<str>,
    pub names: Box<str>,
}
