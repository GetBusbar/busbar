// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

#![forbid(unsafe_code)]

use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::need::ChainBytes;
use busbar_plugin_sdk::plugin::{Endpoints, Open};
use busbar_plugin_sdk::Secret;

pub struct Fixture;
impl Secret for Fixture {
    async fn resolve(
        &self,
        _host: &'static Host,
        _reference: ChainBytes,
    ) -> Result<busbar_plugin_sdk::records::Reply, Fail> {
        panic!("pack must never resolve a secret")
    }
}
impl Open for Fixture {
    async fn open(_host: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
        panic!("pack must never open a plugin instance")
    }

    fn check(_host: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        panic!("pack must never check plugin configuration")
    }

    /// Pack describes the image (T107-S2: it signs the image's own Statement rendering), and so does
    /// admission: the fixture answers the default describe, the secret kind's required methods only.
    fn describe(describe: &mut busbar_plugin_sdk::plugin::Describe<'_>) {
        let _ = describe;
    }
}

busbar_plugin_sdk::plugin!(Secret, Fixture, name: "native-pack-fixture", former_names: "old-native,native");
busbar_plugin_sdk::export!(PLUGIN);
