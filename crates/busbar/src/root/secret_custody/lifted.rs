// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Authenticate a migrated credential after its admitted file source grants the read.

use busbar_contract::plugin_settings::sugar_words::SUGAR_ROLE_PATH;
use busbar_contract::secret_ref::Sugars;
use busbar_contract::secure::SecureJson;
use busbar_kernel::governance::at_rest::lifted;
use busbar_plugin_sdk::host_side::caller::BoxFut;
use busbar_ports::secret::{SecretAnswer, SecretPort};
use busbar_ports::{CallCx, PortError};
use std::path::{Path, PathBuf};
use std::sync::Arc;

struct ManagedFilePort {
    source: Arc<dyn SecretPort>,
    setting: String,
}

pub(in crate::root) fn for_source(
    port: Arc<dyn SecretPort>,
    identity: &str,
    sugars: &Sugars,
) -> Arc<dyn SecretPort> {
    let Some(owner) = sugars
        .with_role(SUGAR_ROLE_PATH)
        .filter(|s| s.plugin == identity)
    else {
        return port;
    };
    Arc::new(ManagedFilePort {
        source: port,
        setting: owner.setting.clone(),
    })
}

fn denied() -> PortError {
    PortError::Refused {
        code: busbar_plugin_sdk::fail::refused::R_DENIED,
        text: "cannot authenticate the migrated credential".into(),
        error: None,
    }
}

impl SecretPort for ManagedFilePort {
    fn resolve<'a>(
        &'a self,
        cx: CallCx,
        reference: &'a [u8],
    ) -> BoxFut<'a, Result<SecretAnswer, PortError>> {
        Box::pin(async move {
            let mut answer = self.source.resolve(cx, reference).await?;
            let settings = SecureJson::parse(reference).map_err(|_| denied())?;
            let Some(locator) = settings.view().get(&self.setting).and_then(|v| v.as_text()) else {
                return Ok(answer);
            };
            let path = Path::new(locator.expose());
            if path.extension().and_then(|s| s.to_str()) != Some(lifted::EXTENSION) {
                return Ok(answer);
            }
            let key = std::env::var_os(lifted::KEY_ENV)
                .map(PathBuf::from)
                .ok_or_else(denied)?;
            let path = path.to_path_buf();
            let encrypted = answer.value;
            answer.value =
                tokio::task::spawn_blocking(move || lifted::open(&path, &encrypted, &key))
                    .await
                    .map_err(|_| denied())?
                    .map_err(|_| denied())?
                    .into_bytes();
            Ok(answer)
        })
    }
}
